"""Application wiring shared by the control plane modules."""

from __future__ import annotations

import asyncio
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import structlog
from fastapi import Request
from prometheus_client import Counter

from logsphere.common.config import Settings
from logsphere.common.smtp import MailError
from logsphere.contracts.errors import Unavailable
from logsphere.control_plane.db import Database
from logsphere.control_plane.mailer import Mailer
from logsphere.control_plane.pat_usage import LastUsedTracker
from logsphere.control_plane.security import PasswordService, SecretBox, SecretHasher

logger = structlog.get_logger("logsphere.control_plane")

MAIL_FAILURES = Counter(
    "logsphere_control_mail_failures_total", "Mail that was not sent", ["reason"]
)

Clock = Callable[[], datetime]


def utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class Limit:
    attempts: int
    window: timedelta


@dataclass(frozen=True)
class ControlOptions:
    access_token_ttl: timedelta = timedelta(minutes=15)
    # Absolute lifetime of a login; refreshing does not extend it.
    session_ttl: timedelta = timedelta(days=30)
    max_sessions_per_user: int = 20
    max_rotations_per_session: int = 10_000
    reset_token_ttl: timedelta = timedelta(minutes=30)
    invitation_ttl: timedelta = timedelta(days=7)

    login_per_client: Limit = Limit(100, timedelta(minutes=15))
    login_per_client_and_email: Limit = Limit(10, timedelta(minutes=15))
    login_per_email: Limit = Limit(50, timedelta(minutes=15))
    register_per_client: Limit = Limit(20, timedelta(hours=1))
    forgot_per_client: Limit = Limit(30, timedelta(hours=1))
    forgot_per_email: Limit = Limit(5, timedelta(hours=1))
    reset_per_client: Limit = Limit(30, timedelta(minutes=15))
    # Mail to the owner of an address that someone tried to register again.
    account_exists_mail_per_email: Limit = Limit(5, timedelta(hours=1))
    invitations_per_organization: Limit = Limit(50, timedelta(hours=1))

    argon2_time_cost: int = 3
    argon2_memory_cost: int = 65_536
    argon2_parallelism: int = 4
    argon2_workers: int = 2

    max_organizations_per_user: int = 20
    max_pending_invitations: int = 100
    max_environments_per_project: int = 20
    max_active_keys_per_project: int = 20
    max_mapping_versions: int = 1_000
    max_saved_queries_per_project: int = 500

    mail_timeout_seconds: float = 10.0
    max_pending_mail: int = 100
    # Transient failures (Unavailable, timeouts) are retried inside the job, which keeps
    # its slot in the bounded queue meanwhile. Permanent refusals are not retried.
    mail_max_attempts: int = 3
    mail_retry_base_seconds: float = 0.5
    # Absolute base of the links in mail, e.g. "https://app.example.com". Without it the
    # LOGSPHERE_PUBLIC_BASE_URL environment variable is consulted (see mailer.create_mailer).
    public_base_url: str = ""

    # Email verification. Off by default: nothing changes for existing flows.
    require_email_verification: bool = False
    email_verification_ttl: timedelta = timedelta(days=2)
    verification_request_per_user: Limit = Limit(5, timedelta(hours=1))
    verification_per_client: Limit = Limit(30, timedelta(minutes=15))

    # TOTP multi-factor authentication.
    mfa_issuer: str = "LogSphere"
    mfa_challenge_ttl: timedelta = timedelta(minutes=5)
    mfa_challenge_max_attempts: int = 5
    mfa_recovery_codes: int = 10
    # When on, owners and admins without MFA can only use the account and MFA routes.
    require_mfa_for_admins: bool = False
    mfa_attempts_per_user: Limit = Limit(10, timedelta(minutes=15))
    mfa_attempts_per_client: Limit = Limit(100, timedelta(minutes=15))
    mfa_enroll_per_user: Limit = Limit(10, timedelta(hours=1))

    # Personal access tokens.
    max_pats_per_user_and_org: int = 50
    pat_max_ttl: timedelta = timedelta(days=366)
    # last_used_at is written at most this often per token (and never on the request path).
    pat_last_used_granularity: timedelta = timedelta(minutes=5)
    max_pending_pat_touches: int = 64

    deletion_grace_seconds: float = 24 * 3600.0
    deletion_poll_seconds: float = 60.0


@dataclass
class ControlPlane:
    db: Database
    settings: Settings
    options: ControlOptions
    secrets: SecretHasher
    passwords: PasswordService
    mailer: Mailer
    clock: Clock = utcnow
    _pending_mail: int = field(default=0, init=False)
    secret_box: SecretBox = field(init=False)
    pat_usage: LastUsedTracker = field(init=False)

    def __post_init__(self) -> None:
        self.secret_box = SecretBox(self.settings.secret_key.get_secret_value())
        self.pat_usage = LastUsedTracker(
            self.db,
            granularity=self.options.pat_last_used_granularity,
            max_pending=self.options.max_pending_pat_touches,
            clock=self.clock,
        )

    def _mail_job_timeout(self) -> float:
        options = self.options
        backoff = options.mail_retry_base_seconds * (2**options.mail_max_attempts) * 1.5
        # The extra attempt of slack covers the database work that precedes the send.
        return options.mail_timeout_seconds * (options.mail_max_attempts + 1) + backoff

    async def deliver(self, kind: str, send: Callable[[], Awaitable[None]]) -> bool:
        """Send with bounded retries. True if sent.

        Transient failures are retried with exponential backoff and jitter; a permanent
        refusal (MailError) is not. Other exceptions propagate to run_mail_job. Only the
        mail kind and exception type are logged: messages can contain the token.
        """
        options = self.options
        attempts = max(1, options.mail_max_attempts)
        for attempt in range(attempts):
            try:
                await asyncio.wait_for(send(), options.mail_timeout_seconds)
                return True
            except MailError:
                MAIL_FAILURES.labels("permanent").inc()
                logger.warning("mail_refused", kind=kind)
                return False
            except (Unavailable, TimeoutError, OSError) as exc:
                logger.warning(
                    "mail_attempt_failed", kind=kind, attempt=attempt + 1,
                    error_type=type(exc).__name__,
                )
                if attempt + 1 < attempts:
                    delay = options.mail_retry_base_seconds * (2**attempt)
                    await asyncio.sleep(delay * (0.5 + random.random()))
        MAIL_FAILURES.labels("exhausted").inc()
        logger.error("mail_delivery_failed", kind=kind, attempts=attempts)
        return False

    async def run_mail_job(self, job: Callable[[], Awaitable[None]]) -> None:
        """Run after the response. Bounded in number and time; never raises."""
        if self._pending_mail >= self.options.max_pending_mail:
            MAIL_FAILURES.labels("backlog_full").inc()
            logger.warning("mail_job_dropped", reason="backlog_full")
            return
        self._pending_mail += 1
        try:
            await asyncio.wait_for(job(), self._mail_job_timeout())
        except Exception as exc:
            # The message may contain the token, so only the type is logged.
            MAIL_FAILURES.labels("error").inc()
            logger.warning("mail_job_failed", error_type=type(exc).__name__)
        finally:
            self._pending_mail -= 1


@dataclass(frozen=True)
class RequestMeta:
    request_id: str
    client: str


def get_context(request: Request) -> ControlPlane:
    return request.app.state.control_plane


def get_meta(request: Request) -> RequestMeta:
    # Behind a proxy, run the server with trusted proxy headers or all clients share one address.
    client = request.client.host if request.client else "unknown"
    return RequestMeta(getattr(request.state, "request_id", ""), client)
