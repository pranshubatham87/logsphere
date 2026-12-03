from __future__ import annotations

from enum import StrEnum

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Env(StrEnum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="LOGSPHERE_",
        env_file=".env",
        extra="ignore",
        # Validation errors would otherwise print secrets into the startup log.
        hide_input_in_errors=True,
    )

    env: Env = Env.PRODUCTION  # fail safe: development must be asked for
    log_level: str = "INFO"

    # Signs user sessions and keys API-key hashes.
    secret_key: SecretStr = SecretStr("")

    database_url: str = "sqlite+aiosqlite:///./data/metadata.db"

    broker_backend: str = "sqlite"  # sqlite | kafka
    broker_sqlite_path: str = "./data/broker.db"
    broker_partitions: int = Field(default=8, ge=1, le=1024)
    broker_max_backlog_messages: int = Field(default=100_000, ge=1)
    broker_lease_seconds: float = Field(default=30.0, gt=0)
    # Largest part of the backlog one tenant may occupy while workers are behind.
    broker_max_tenant_share: float = Field(default=0.5, gt=0, le=1)
    kafka_bootstrap_servers: str = ""
    kafka_security_protocol: str = "PLAINTEXT"  # PLAINTEXT | SSL | SASL_PLAINTEXT | SASL_SSL
    kafka_sasl_mechanism: str = ""
    kafka_sasl_username: str = ""
    kafka_sasl_password: SecretStr = SecretStr("")
    kafka_ssl_cafile: str = ""

    store_backend: str = "sqlite"  # sqlite | clickhouse
    store_sqlite_path: str = "./data/logs.db"
    clickhouse_url: str = ""

    ratelimit_backend: str = "memory"  # memory | redis
    redis_url: str = ""

    # The upper bounds match what the processing layer can handle without dropping data.
    max_request_bytes: int = Field(default=1_048_576, ge=1024, le=8_388_608)
    max_event_bytes: int = Field(default=65_536, ge=256, le=131_072)
    max_events_per_batch: int = Field(default=500, ge=1)
    max_json_depth: int = Field(default=16, ge=2, le=64)

    # Absolute URL of the dashboard, used for links in emails.
    public_base_url: str = ""

    # Applied by the control plane and by every API that authorizes users.
    require_mfa_for_admins: bool = False
    require_email_verification: bool = False

    smtp_host: str = ""
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str = ""
    smtp_password: SecretStr = SecretStr("")
    smtp_from: str = ""
    smtp_starttls: bool = True
    smtp_timeout_seconds: float = Field(default=10.0, gt=0, le=60)

    alert_evaluation_interval_seconds: float = Field(default=30.0, ge=1)
    alert_max_rules_per_project: int = Field(default=50, ge=1)
    alert_max_window_seconds: int = Field(default=86_400, ge=60)
    webhook_timeout_seconds: float = Field(default=10.0, gt=0, le=60)

    usage_flush_interval_seconds: float = Field(default=5.0, gt=0)

    # Explicit consent to run production on single-host SQLite files (no redundancy).
    allow_single_node: bool = False

    # Maintenance, run by the worker process. The grace period must comfortably exceed
    # the time a processing worker may take between checking a project and writing.
    deletion_grace_seconds: float = Field(default=86_400.0, ge=0)
    deletion_poll_seconds: float = Field(default=60.0, gt=0)
    purge_interval_seconds: float = Field(default=3600.0, gt=0)
    dead_letter_retention_days: int = Field(default=14, ge=1)

    @model_validator(mode="after")
    def _safe_for_environment(self) -> Settings:
        if len(self.secret_key.get_secret_value()) < 32:
            raise ValueError("LOGSPHERE_SECRET_KEY must be at least 32 characters")
        if self.env is Env.PRODUCTION and self.ratelimit_backend == "memory":
            raise ValueError("production needs a shared rate limiter (ratelimit_backend=redis)")
        if self.broker_backend == "kafka" and not self.kafka_bootstrap_servers:
            raise ValueError("kafka_bootstrap_servers is required for the kafka broker")
        if self.store_backend == "clickhouse" and not self.clickhouse_url:
            raise ValueError("clickhouse_url is required for the clickhouse store")
        if self.ratelimit_backend == "redis" and not self.redis_url:
            raise ValueError("redis_url is required for the redis rate limiter")
        for name, value, allowed in (
            ("broker_backend", self.broker_backend, {"sqlite", "kafka"}),
            ("store_backend", self.store_backend, {"sqlite", "clickhouse"}),
            ("ratelimit_backend", self.ratelimit_backend, {"memory", "redis"}),
        ):
            if value not in allowed:
                raise ValueError(f"{name} must be one of {sorted(allowed)}")
        if self.env is Env.PRODUCTION:
            if self.deletion_grace_seconds < 60:
                raise ValueError("production needs deletion_grace_seconds of at least 60")
            single_node = [
                name
                for name, local in (
                    ("database_url", self.database_url.startswith("sqlite")),
                    ("broker_backend", self.broker_backend == "sqlite"),
                    ("store_backend", self.store_backend == "sqlite"),
                )
                if local
            ]
            if single_node and not self.allow_single_node:
                raise ValueError(
                    f"{', '.join(single_node)} use single-host SQLite; "
                    "set allow_single_node=true to accept that in production"
                )
        return self
