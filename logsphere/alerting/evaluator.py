"""Periodic alert evaluation.

Time semantics (event time, not ingestion time)
-----------------------------------------------
A rule with window W is evaluated over the half open interval [end - W, end) where
end = now - evaluation_delay. Logs are counted by their event ``timestamp``, which is what the
LogStore filters on. A log that is produced inside the window but ingested after the
evaluation ran is invisible to that evaluation (ingestion lag); it is counted by later
evaluations as long as the window still covers its timestamp. ``evaluation_delay_seconds``
(default 15) shifts the window into the past to absorb normal pipeline lag. Lag longer than the
delay (a processing backlog) lowers counts: threshold rules can resolve too early and no_logs
rules can fire although the service is sending. The evaluator has no view of broker lag through
the ports, so this is a documented limit, not something it can detect.

Bucket alignment
----------------
LogStore.aggregate buckets are aligned to the Unix epoch, not to the window. The evaluator asks
for one interval equal to the window and sums every returned bucket. The range predicate of the
query ([start, end)) is applied before bucketing, so the sum is the exact number of matching
logs in the window however the window straddles bucket boundaries (it just comes back as one
or two partial buckets). Never read a single bucket as "the count".

Safety
------
* One rule is evaluated by one instance at a time: the instance claims alert_state with a
  fencing token and lease (conditional UPDATE). Results are written only while that token is
  still current; a PATCH or DELETE of the rule clears the token, which discards in-flight work.
* State change, history and outbox rows are written in ONE transaction, so a crash can neither
  lose a notification nor send one for a state that was not saved. Replays hit the unique
  idempotency key.
* A failed evaluation (store or database outage, timeout, rejected query) never changes the
  state: no false resolve, no false fire. It only records a short error category and backs off.
* Rules of projects that are not active (or unknown to the directory) are not evaluated.
* Work per cycle is bounded (max_rules_per_cycle, concurrency, query timeout).
* Leases compare timestamps taken by the evaluator hosts; keep clocks within a few seconds
  (lease_seconds is much larger than that).
"""

from __future__ import annotations

import asyncio
import contextlib
import random
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import and_, or_, select, update

from logsphere.alerting import metrics
from logsphere.alerting.engine import StateView, decide, is_breach
from logsphere.alerting.outbox import enqueue_for_rule
from logsphere.alerting.tables import AlertHistory, AlertRule, AlertState
from logsphere.common.config import Settings
from logsphere.contracts.errors import LogSphereError, Unavailable
from logsphere.contracts.models import ProjectStatus
from logsphere.contracts.ports import LogStore, ProjectDirectory
from logsphere.contracts.query import Filter, LogQuery
from logsphere.control_plane.db import Database

logger = structlog.get_logger("logsphere.alerting.evaluator")

DEFAULT_EVALUATION_DELAY_SECONDS = 15.0
# The "already seen this cycle" list goes into a NOT IN clause; stay far below the 32k bind
# parameter limit of SQLite and drivers. The rest is picked up next cycle.
MAX_SEEN_PER_CYCLE = 5_000


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class Job:
    """A claimed rule: a snapshot taken after the claim, plus the fencing token."""

    rule_id: uuid.UUID
    tenant_id: uuid.UUID
    project_id: uuid.UUID
    version: int
    kind: str
    window_seconds: int
    condition: dict[str, Any]
    threshold_operator: str
    threshold_value: float
    armed_at: datetime
    token: str
    claimed_at: datetime


@dataclass
class CycleStats:
    claimed: int = 0
    evaluated: int = 0
    transitions: int = 0
    errors: int = 0
    lost_leases: int = 0
    skipped_inactive: int = 0
    warming_up: int = 0
    projects_unavailable: int = 0


class _EvaluationError(Exception):
    def __init__(self, category: str) -> None:
        super().__init__(category)
        self.category = category


class AlertEvaluator:
    def __init__(
        self,
        database: Database,
        store: LogStore,
        directory: ProjectDirectory,
        *,
        interval_seconds: float = 30.0,
        instance_id: str | None = None,
        clock: Callable[[], datetime] = _utcnow,
        lease_seconds: float = 60.0,
        max_rules_per_cycle: int = 200,
        concurrency: int = 8,
        evaluation_delay_seconds: float = DEFAULT_EVALUATION_DELAY_SECONDS,
        query_timeout_seconds: float = 10.0,
        inactive_recheck_seconds: float | None = None,
        max_backoff_seconds: float = 300.0,
    ) -> None:
        if lease_seconds <= query_timeout_seconds:
            raise ValueError("lease_seconds must exceed query_timeout_seconds")
        if max_rules_per_cycle < 1 or concurrency < 1:
            raise ValueError("limits must be positive")
        self._db = database
        self._store = store
        self._directory = directory
        self._interval = timedelta(seconds=interval_seconds)
        self._instance = (instance_id or uuid.uuid4().hex)[:64]
        self._clock = clock
        self._lease = timedelta(seconds=lease_seconds)
        self._max_rules = max_rules_per_cycle
        self._concurrency = concurrency
        self._delay = timedelta(seconds=evaluation_delay_seconds)
        self._query_timeout = query_timeout_seconds
        self._recheck = timedelta(seconds=inactive_recheck_seconds or interval_seconds * 10)
        self._max_backoff = max_backoff_seconds
        self._interval_seconds = interval_seconds

    # ------------------------------------------------------------------ cycle

    async def run_once(self) -> CycleStats:
        """Evaluate every due rule, at most max_rules_per_cycle. Raises Unavailable when the
        metadata database cannot be used at all."""
        stats = CycleStats()
        seen: set[uuid.UUID] = set()
        projects: dict[uuid.UUID, Any] = {}
        while stats.claimed < self._max_rules and len(seen) < MAX_SEEN_PER_CYCLE:
            now = self._clock()
            limit = min(self._concurrency, self._max_rules - stats.claimed)
            candidates = await self._due(now, seen, limit)
            if not candidates:
                break
            seen.update(rule_id for rule_id, *_ in candidates)
            active = await self._filter_active(candidates, projects, now, stats)
            jobs = await self._claim(active, now)
            stats.claimed += len(jobs)
            if jobs:
                await asyncio.gather(*(self._evaluate(job, stats) for job in jobs))
        return stats

    async def _due(
        self, now: datetime, seen: set[uuid.UUID], limit: int
    ) -> list[tuple[uuid.UUID, uuid.UUID, uuid.UUID]]:
        statement = (
            select(AlertRule.id, AlertRule.tenant_id, AlertRule.project_id)
            .join(AlertState, AlertState.rule_id == AlertRule.id)
            .where(
                AlertRule.deleted_at.is_(None),
                AlertRule.enabled.is_(True),
                AlertState.next_eval_at <= now,
                or_(AlertState.lease_expires_at.is_(None), AlertState.lease_expires_at <= now),
            )
            .order_by(AlertState.next_eval_at, AlertRule.id)
            .limit(limit)
        )
        if seen:
            statement = statement.where(AlertRule.id.notin_(seen))
        async with self._db.read() as session:
            return [tuple(row) for row in (await session.execute(statement)).all()]  # type: ignore[misc]

    async def _filter_active(
        self,
        candidates: list[tuple[uuid.UUID, uuid.UUID, uuid.UUID]],
        projects: dict[uuid.UUID, Any],
        now: datetime,
        stats: CycleStats,
    ) -> list[uuid.UUID]:
        active: list[uuid.UUID] = []
        inactive: list[uuid.UUID] = []
        for rule_id, tenant_id, project_id in candidates:
            if project_id not in projects:
                try:
                    projects[project_id] = await self._directory.get_project_state(
                        tenant_id, project_id
                    )
                except Unavailable:
                    projects[project_id] = "unavailable"
                except Exception as exc:  # a directory bug must not stop other projects
                    logger.error("directory_failed", error_type=type(exc).__name__)
                    projects[project_id] = "unavailable"
            state = projects[project_id]
            if state == "unavailable":
                # Not evaluated now and no state change: the rule is picked up next cycle.
                stats.projects_unavailable += 1
            elif state is None or state.status is not ProjectStatus.ACTIVE:
                inactive.append(rule_id)
            else:
                active.append(rule_id)
        if inactive:
            stats.skipped_inactive += len(inactive)
            metrics.EVALUATIONS.labels("skipped").inc(len(inactive))
            with contextlib.suppress(Unavailable):
                async with self._db.transaction() as session:
                    await session.execute(
                        update(AlertState)
                        .where(
                            AlertState.rule_id.in_(inactive),
                            or_(
                                AlertState.lease_expires_at.is_(None),
                                AlertState.lease_expires_at <= now,
                            ),
                        )
                        .values(next_eval_at=now + self._recheck)
                    )
                    # Marks the rules so that a no_logs rule restarts its warm-up window when the
                    # project is active again (see _claim): nothing was ingested meanwhile.
                    await session.execute(
                        update(AlertState)
                        .where(AlertState.rule_id.in_(inactive))
                        .values(last_error="project_inactive")
                    )
        return active

    async def _claim(self, rule_ids: list[uuid.UUID], now: datetime) -> list[Job]:
        """Claim with a conditional UPDATE: of two instances racing for a rule, one gets rowcount 1."""
        jobs: list[Job] = []
        if not rule_ids:
            return jobs
        async with self._db.transaction() as session:
            for rule_id in rule_ids:
                token = str(uuid.uuid4())
                result = await session.execute(
                    update(AlertState)
                    .where(
                        AlertState.rule_id == rule_id,
                        AlertState.next_eval_at <= now,
                        or_(
                            AlertState.lease_expires_at.is_(None),
                            AlertState.lease_expires_at <= now,
                        ),
                    )
                    .values(
                        lease_token=token,
                        lease_owner=self._instance,
                        lease_expires_at=now + self._lease,
                    )
                )
                if result.rowcount != 1:
                    continue
                rule = await session.get(AlertRule, rule_id)
                if rule is None or rule.deleted_at is not None or not rule.enabled:
                    # Raced with a delete or disable: give the claim back.
                    await session.execute(
                        update(AlertState)
                        .where(AlertState.rule_id == rule_id, AlertState.lease_token == token)
                        .values(lease_token=None, lease_owner=None, lease_expires_at=None)
                    )
                    continue
                armed_at = rule.armed_at
                state = await session.get(AlertState, rule_id)
                if rule.kind == "no_logs" and state is not None and state.last_error == "project_inactive":
                    armed_at = now
                    rule.armed_at = now
                jobs.append(
                    Job(
                        rule_id=rule.id,
                        tenant_id=rule.tenant_id,
                        project_id=rule.project_id,
                        version=rule.version,
                        kind=rule.kind,
                        window_seconds=rule.window_seconds,
                        condition=dict(rule.condition_json),
                        threshold_operator=rule.threshold_operator,
                        threshold_value=rule.threshold_value,
                        armed_at=armed_at,
                        token=token,
                        claimed_at=now,
                    )
                )
        return jobs

    # --------------------------------------------------------------- one rule

    async def _evaluate(self, job: Job, stats: CycleStats) -> None:
        try:
            count = await self._count(job)
        except _EvaluationError as exc:
            stats.errors += 1
            metrics.EVALUATIONS.labels("error").inc()
            await self._record_error(job, exc.category)
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # never let one rule stop the cycle
            logger.error("evaluation_crashed", rule_id=str(job.rule_id), error_type=type(exc).__name__)
            stats.errors += 1
            metrics.EVALUATIONS.labels("error").inc()
            await self._record_error(job, "internal_error")
            return
        if count is None:
            stats.warming_up += 1
            await self._finish_without_result(job)
            return
        try:
            outcome = await self._apply(job, count)
        except Unavailable:
            # The lease simply expires and the rule is evaluated again later.
            stats.errors += 1
            metrics.EVALUATIONS.labels("error").inc()
            logger.warning("evaluation_not_saved", rule_id=str(job.rule_id))
            return
        if outcome is None:
            stats.lost_leases += 1
            metrics.EVALUATIONS.labels("lost_lease").inc()
            return
        stats.evaluated += 1
        metrics.EVALUATIONS.labels("ok").inc()
        if outcome:
            stats.transitions += 1

    async def _count(self, job: Job) -> float | None:
        """Number of matching logs in the window, or None when a no_logs rule has too little history."""
        end = job.claimed_at - self._delay
        start = end - timedelta(seconds=job.window_seconds)
        if job.kind == "no_logs" and job.armed_at + timedelta(seconds=job.window_seconds) > end:
            return None
        try:
            state = await self._directory.get_project_state(job.tenant_id, job.project_id)
        except Unavailable:
            raise _EvaluationError("directory_unavailable") from None
        if state is None or state.status is not ProjectStatus.ACTIVE:
            raise _EvaluationError("project_inactive")
        if job.window_seconds > state.retention_days * 86_400:
            # Expired rows would look like "no logs" and fire a no_logs rule falsely.
            raise _EvaluationError("window_exceeds_retention")
        try:
            query = LogQuery(
                tenant_id=job.tenant_id,
                project_id=job.project_id,
                start=start,
                end=end,
                filters=(Filter.model_validate(job.condition),),
                timeout_seconds=self._query_timeout,
            )
        except ValueError:
            raise _EvaluationError("query_invalid") from None
        try:
            buckets = await asyncio.wait_for(
                self._store.aggregate(query, job.window_seconds, None), self._query_timeout + 2
            )
        except TimeoutError:
            raise _EvaluationError("store_timeout") from None
        except Unavailable:
            raise _EvaluationError("store_unavailable") from None
        except LogSphereError:
            raise _EvaluationError("query_rejected") from None
        # Sum all buckets: see "Bucket alignment" in the module docstring.
        return float(sum(bucket.count for bucket in buckets))

    async def _apply(self, job: Job, count: float) -> bool | None:
        """Save the result. Returns True if the state changed, False if not, None if the lease was lost."""
        now = self._clock()
        async with self._db.transaction() as session:
            state = (
                await session.execute(
                    select(AlertState)
                    .where(
                        AlertState.rule_id == job.rule_id,
                        AlertState.lease_token == job.token,
                        AlertState.lease_expires_at > now,
                    )
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if state is None:
                return None
            rule = await session.get(AlertRule, job.rule_id)
            if (
                rule is None
                or rule.deleted_at is not None
                or not rule.enabled
                or rule.version != job.version
            ):
                return None
            breach = is_breach(job.kind, job.threshold_operator, job.threshold_value, count)
            before = StateView(
                state=state.state,
                since=state.since,
                pending_since=state.pending_since,
                incident_id=state.incident_id,
                incident_notified=state.incident_notified,
                last_fire_notified_at=state.last_fire_notified_at,
            )
            outcome = decide(
                before,
                breach=breach,
                now=now,
                for_seconds=rule.for_seconds,
                cooldown_seconds=rule.cooldown_seconds,
                new_incident_id=str(uuid.uuid4()),
            )
            changed = outcome.state != before.state
            if changed:
                session.add(
                    AlertHistory(
                        rule_id=rule.id,
                        tenant_id=rule.tenant_id,
                        project_id=rule.project_id,
                        at=now,
                        kind="transition",
                        from_state=before.state,
                        to_state=outcome.state,
                        value=count,
                        incident_id=outcome.incident_id,
                        detail={
                            "window_seconds": rule.window_seconds,
                            "notification": "suppressed_by_cooldown"
                            if outcome.suppressed
                            else ("queued" if outcome.notify else "none"),
                        },
                    )
                )
                metrics.TRANSITIONS.labels(outcome.state).inc()
            if outcome.notify and outcome.incident_id:
                await enqueue_for_rule(
                    session,
                    rule,
                    transition=outcome.notify,
                    incident_id=outcome.incident_id,
                    value=count,
                    now=now,
                )
            state.state = outcome.state
            state.since = outcome.since
            state.pending_since = outcome.pending_since
            state.incident_id = outcome.incident_id
            state.incident_notified = outcome.incident_notified
            state.last_fire_notified_at = outcome.last_fire_notified_at
            state.last_value = count
            state.last_evaluated_at = now
            state.last_error = None
            state.error_count = 0
            state.next_eval_at = now + self._interval
            state.lease_token = None
            state.lease_owner = None
            state.lease_expires_at = None
            return changed

    async def _finish_without_result(self, job: Job) -> None:
        now = self._clock()
        with contextlib.suppress(Unavailable):
            async with self._db.transaction() as session:
                await session.execute(
                    update(AlertState)
                    .where(AlertState.rule_id == job.rule_id, AlertState.lease_token == job.token)
                    .values(
                        next_eval_at=now + self._interval,
                        last_error=None,
                        lease_token=None,
                        lease_owner=None,
                        lease_expires_at=None,
                    )
                )

    async def _record_error(self, job: Job, category: str) -> None:
        """State stays as it was. Only the error category and the next try are saved."""
        now = self._clock()
        try:
            async with self._db.transaction() as session:
                state = (
                    await session.execute(
                        select(AlertState).where(
                            AlertState.rule_id == job.rule_id, AlertState.lease_token == job.token
                        )
                    )
                ).scalar_one_or_none()
                if state is None:
                    return
                failures = state.error_count + 1
                delay = min(self._max_backoff, self._interval_seconds * (2 ** min(failures, 6)))
                state.error_count = failures
                state.last_error = category[:64]
                state.next_eval_at = now + timedelta(seconds=delay * random.uniform(0.75, 1.0))
                state.lease_token = None
                state.lease_owner = None
                state.lease_expires_at = None
        except Unavailable:
            logger.warning("evaluation_error_not_saved", rule_id=str(job.rule_id))

    # ------------------------------------------------------------------- loop

    async def run_forever(self, stop: asyncio.Event) -> None:
        tick = min(self._interval_seconds, 5.0)
        failures = 0
        while not stop.is_set():
            try:
                await self.run_once()
                failures = 0
            except asyncio.CancelledError:
                raise
            except Unavailable:
                failures += 1
                logger.warning("alert_cycle_unavailable", failures=failures)
            except Exception as exc:
                failures += 1
                logger.error("alert_cycle_failed", error_type=type(exc).__name__)
            pause = tick if failures == 0 else min(30.0, tick * (2 ** min(failures, 5)))
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), pause)


async def run_evaluator(
    settings: Settings,
    stop: asyncio.Event,
    *,
    database: Database | None = None,
    store: LogStore | None = None,
    directory: ProjectDirectory | None = None,
    evaluation_delay_seconds: float = DEFAULT_EVALUATION_DELAY_SECONDS,
    instance_id: str | None = None,
) -> None:
    """Run until stop is set. Anything not passed in is created from settings and closed here."""
    owned: list[Any] = []
    try:
        if database is None:
            database = Database(settings.database_url)
            owned.append(database)
        if store is None:
            from logsphere.storage import create_log_store

            store = create_log_store(settings)
            owned.append(store)
        if directory is None:
            from logsphere.control_plane.providers import SqlProjectDirectory

            directory = SqlProjectDirectory(database)
        evaluator = AlertEvaluator(
            database,
            store,
            directory,
            interval_seconds=settings.alert_evaluation_interval_seconds,
            evaluation_delay_seconds=evaluation_delay_seconds,
            instance_id=instance_id,
        )
        await evaluator.run_forever(stop)
    finally:
        for resource in reversed(owned):
            with contextlib.suppress(Exception):
                await resource.close()
