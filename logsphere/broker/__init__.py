"""Broker adapters. See logsphere.contracts.ports.Broker for the guarantees."""

from __future__ import annotations

from logsphere.broker.limits import broker_message_limit
from logsphere.common.config import Settings
from logsphere.contracts.ports import Broker

__all__ = ["broker_message_limit", "create_broker"]


def create_broker(settings: Settings) -> Broker:
    if settings.broker_backend == "kafka":
        # Imported here because aiokafka is an optional dependency.
        from logsphere.broker.kafka import KafkaBroker

        return KafkaBroker(
            settings.kafka_bootstrap_servers,
            max_backlog=settings.broker_max_backlog_messages,
            max_tenant_share=settings.broker_max_tenant_share,
            max_message_bytes=broker_message_limit(settings),
            security_protocol=settings.kafka_security_protocol,
            sasl_mechanism=settings.kafka_sasl_mechanism,
            sasl_username=settings.kafka_sasl_username,
            sasl_password=settings.kafka_sasl_password.get_secret_value(),
            ssl_cafile=settings.kafka_ssl_cafile,
        )
    from logsphere.broker.sqlite import SqliteBroker

    return SqliteBroker(
        settings.broker_sqlite_path,
        partitions=settings.broker_partitions,
        max_backlog=settings.broker_max_backlog_messages,
        lease_seconds=settings.broker_lease_seconds,
        max_tenant_share=settings.broker_max_tenant_share,
        max_message_bytes=broker_message_limit(settings),
    )
