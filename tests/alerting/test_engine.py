from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from logsphere.alerting.engine import StateView, decide, is_breach, one_line, render_notification

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def view(state="NORMAL", **kw):
    base = dict(
        state=state, since=T0, pending_since=None, incident_id=None,
        incident_notified=False, last_fire_notified_at=None,
    )
    base.update(kw)
    return StateView(**base)


def step(current, breach, at, *, for_seconds=0, cooldown=0):
    return decide(
        current, breach=breach, now=at, for_seconds=for_seconds,
        cooldown_seconds=cooldown, new_incident_id="inc-" + str(int((at - T0).total_seconds())),
    )


def as_view(o):
    return StateView(o.state, o.since, o.pending_since, o.incident_id, o.incident_notified, o.last_fire_notified_at)


def test_normal_fires_immediately_without_for():
    o = step(view(), True, T0)
    assert (o.state, o.notify) == ("FIRING", "FIRING") and o.incident_notified


def test_pending_then_firing_after_for_seconds():
    o = step(view(), True, T0, for_seconds=120)
    assert (o.state, o.notify) == ("PENDING", None)
    v = as_view(o)
    o = step(v, True, T0 + timedelta(seconds=119), for_seconds=120)
    assert o.state == "PENDING"
    o = step(v, True, T0 + timedelta(seconds=120), for_seconds=120)
    assert (o.state, o.notify) == ("FIRING", "FIRING")


def test_pending_that_clears_never_notifies():
    v = as_view(step(view(), True, T0, for_seconds=60))
    o = step(v, False, T0 + timedelta(seconds=30), for_seconds=60)
    assert (o.state, o.notify) == ("NORMAL", None)


def test_one_incident_one_fire_and_one_resolve_however_long_it_lasts():
    v = as_view(step(view(), True, T0))
    notified = 0
    for i in range(1, 500):
        o = step(v, True, T0 + timedelta(seconds=30 * i))
        notified += o.notify is not None
        assert o.state == "FIRING" and o.incident_id == v.incident_id
        v = as_view(o)
    assert notified == 0
    o = step(v, False, T0 + timedelta(days=1))
    assert (o.state, o.notify) == ("RESOLVED", "RESOLVED")
    assert step(as_view(o), False, T0 + timedelta(days=1, seconds=30)).state == "NORMAL"


def test_cooldown_suppresses_flapping_fire_and_its_resolve():
    v = as_view(step(view(), True, T0, cooldown=600))
    v = as_view(step(v, False, T0 + timedelta(seconds=60), cooldown=600))  # resolved, notified
    o = step(v, True, T0 + timedelta(seconds=120), cooldown=600)
    assert o.state == "FIRING" and o.notify is None and o.suppressed and not o.incident_notified
    v = as_view(o)
    o = step(v, False, T0 + timedelta(seconds=180), cooldown=600)
    assert (o.state, o.notify) == ("RESOLVED", None)  # no unmatched "resolved"
    # after the cooldown a new incident notifies again
    o = step(as_view(o), True, T0 + timedelta(seconds=700), cooldown=600)
    assert o.notify == "FIRING"


def test_resolved_with_breach_starts_a_new_incident():
    v = view("RESOLVED", incident_id="old", incident_notified=True)
    o = step(v, True, T0)
    assert o.state == "FIRING" and o.incident_id != "old"


@pytest.mark.parametrize(
    "op,count,limit,expected",
    [
        ("greater_than", 5, 5, False), ("greater_than", 6, 5, True),
        ("greater_than_or_equal", 5, 5, True), ("less_than", 5, 5, False),
        ("less_than", 4, 5, True), ("less_than_or_equal", 5, 5, True), ("equals", 5, 5, True),
        ("equals", 4, 5, False),
    ],
)
def test_threshold_operators(op, count, limit, expected):
    assert is_breach("threshold", op, limit, count) is expected


def test_no_logs_breaches_only_at_zero():
    assert is_breach("no_logs", "x", 0, 0) and not is_breach("no_logs", "x", 0, 1)


def test_notification_text_has_no_line_breaks_and_no_log_content():
    subject, body, payload = render_notification(
        transition="FIRING", rule_name="evil\r\nBcc: x@y.z", rule_kind="threshold", severity="critical",
        window_seconds=60, value=7, threshold_operator="greater_than", threshold_value=5,
        condition={"field": "level", "operator": "equals", "value": "ERROR"},
        incident_id="i", alert_id="a", project_id="p", at=T0,
    )
    assert "\n" not in subject and "\r" not in subject
    assert payload["observed_count"] == 7 and "message" not in payload
    assert one_line("a\x00b\tc", 10) == "a b c"
