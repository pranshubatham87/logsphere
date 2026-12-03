"""Round 2 review of runtime wiring and deploy/. Tests whose name starts with test_fails FAIL today."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

import pytest

from logsphere import runtime
from logsphere.common.config import Settings

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = (ROOT / "deploy" / "compose.yaml").read_text(encoding="utf-8")  # PyYAML is not installed


def settings_for(tmp_path) -> Settings:
    return Settings(
        _env_file=None, env="test", secret_key="k" * 40,
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'meta.db'}",
        store_sqlite_path=str(tmp_path / "logs.db"),
        broker_sqlite_path=str(tmp_path / "broker.db"),
    )


def test_fails_a_deployment_can_switch_on_mfa_for_admins_and_email_verification():
    """ControlOptions.require_mfa_for_admins and require_email_verification exist, but runtime
    builds ControlOptions from three Settings fields only, so neither can be enabled in a
    deployed system: both features are dead code outside tests."""
    names = " ".join(Settings.model_fields)
    assert "mfa" in names and "verification" in names


async def test_fails_query_and_alerting_authorizers_receive_the_control_plane_options(tmp_path, monkeypatch):
    """SqlProjectAuthorizer applies require_mfa_for_admins only when it is given the options
    ('Pass the control plane's options'). runtime builds it bare, so even if the option were
    on, an admin without MFA is blocked on the control plane yet fully served by query/alerting."""
    seen: list[dict] = []

    class Spy(runtime.SqlProjectAuthorizer):
        def __init__(self, *args, **kwargs):
            seen.append(kwargs)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(runtime, "SqlProjectAuthorizer", Spy)
    for service in ("query", "alerting"):
        async with runtime.api_application(service, settings_for(tmp_path)):
            pass
    assert len(seen) == 2 and all(k.get("options") is not None for k in seen), seen


async def test_worker_stops_everything_when_one_background_task_dies(tmp_path, monkeypatch):
    """Sound: a crashing evaluator brings the worker down promptly and nothing is left running."""

    async def boom(*args, **kwargs):
        await asyncio.sleep(0.2)
        raise RuntimeError("evaluator died")

    monkeypatch.setattr(runtime, "run_evaluator", boom)
    stop = asyncio.Event()
    before = {t for t in asyncio.all_tasks()}
    with pytest.raises(RuntimeError, match="evaluator died"):
        await asyncio.wait_for(runtime.run_worker(settings_for(tmp_path), stop), 30)
    await asyncio.sleep(0)
    leaked = [t for t in asyncio.all_tasks() - before if not t.done()]
    assert leaked == []


# ---------------------------------------------------------------------------- deploy


def _service_block(name: str) -> str:
    start = COMPOSE.index(f"\n  {name}:\n")
    nxt = re.search(r"\n  [a-z-]+:\n", COMPOSE[start + 1 :])
    return COMPOSE[start : start + 1 + nxt.start()] if nxt else COMPOSE[start:]


def test_fails_compose_runs_the_alerting_api():
    """README lists an `alerting` service on port 8003 and the dashboard proxies /alerts to it,
    but compose.yaml has no service that runs it: alert rules cannot be managed in the stack."""
    assert re.search(r'command:\s*\["alerting"', COMPOSE), "no service runs `python -m logsphere alerting`"


def test_fails_worker_can_reach_smtp_and_webhook_receivers():
    """The notification worker lives in the worker container. Its only network, `backend`, is
    declared internal (no route out), so every webhook and every email alert fails with
    Unavailable and ends dead-lettered. It needs a non-internal network."""
    worker = _service_block("worker")
    own = re.search(r"networks:\s*\[([^\]]*)\]", worker)
    inherited = re.search(r"x-logsphere: &logsphere.*?networks:\s*\[([^\]]*)\]", COMPOSE, re.S)
    networks = {n.strip() for n in (own or inherited).group(1).split(",")}
    internal = set(re.findall(r"\n  (\w+):\n    internal: true", COMPOSE))
    assert networks - internal, f"worker networks {networks} are all internal ({internal})"


def test_fails_compose_forwards_smtp_and_public_url_settings():
    """Without LOGSPHERE_SMTP_HOST and LOGSPHERE_PUBLIC_BASE_URL in the containers, password
    reset, invitations, verification mail and email alerts are silently dropped."""
    assert "LOGSPHERE_SMTP_HOST" in COMPOSE and "LOGSPHERE_PUBLIC_BASE_URL" in COMPOSE
