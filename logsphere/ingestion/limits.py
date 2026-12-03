"""Tunable limits of the ingestion API."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class IngestionLimits:
    # Authenticated ingestion requests being handled: in total, per client address
    # and per tenant.
    max_in_flight: int = 64
    max_in_flight_per_address: int = 32
    max_in_flight_per_tenant: int = 32
    body_timeout_seconds: float = 15.0
    verify_timeout_seconds: float = 5.0
    publish_timeout_seconds: float = 10.0
    limiter_timeout_seconds: float = 0.5
    # One key may use this share of its tenant's request rate.
    key_request_fraction: float = 0.8
    # Failed authentications an address may make before it is treated as suspect.
    auth_failures_per_second: float = 0.5
    auth_failure_burst: float = 20.0
    # Concurrent verifications of keys not recently seen to be valid.
    max_unverified_per_address: int = 64
    suspect_verifications_per_address: int = 2
    max_suspect_verifications: int = 16
    # How long a refused key is refused again without asking the verifier.
    rejected_key_cache_seconds: float = 30.0
    fallback_rate_fraction: float = 0.25
    max_key_length: int = 256
    max_fields_per_event: int = 1_000
    # OTLP: records in one request, and the decompression guards (gzip bombs).
    max_otlp_records_per_request: int = 10_000
    max_decompressed_factor: int = 4  # times max_request_bytes
    # Resource plus scope attributes copied into every event of a group.
    max_otlp_resource_bytes: int = 8_192
    # Encoded events of one request, in times max_request_bytes.
    max_otlp_event_bytes_factor: int = 8
    max_decompression_ratio: int = 100
