"""Security settings reach every Kafka client and bad combinations fail early."""

import ssl

import pytest
from pydantic import SecretStr

from logsphere.broker import create_broker
from logsphere.broker.kafka import KafkaBroker, security_options
from logsphere.common.config import Settings

SECRET = "s3cret-password-value"


def settings(**changes) -> Settings:
    base = dict(
        env="development",
        secret_key="k" * 32,
        broker_backend="kafka",
        kafka_bootstrap_servers="broker:9092",
    )
    base.update(changes)
    return Settings(_env_file=None, **base)


def test_plaintext_is_the_default_and_adds_no_credentials():
    options = security_options()
    assert options == {"security_protocol": "PLAINTEXT"}


def test_sasl_plaintext_passes_credentials():
    options = security_options("SASL_PLAINTEXT", "scram-sha-256", "user", SECRET)
    assert options == {
        "security_protocol": "SASL_PLAINTEXT",
        "sasl_mechanism": "SCRAM-SHA-256",
        "sasl_plain_username": "user",
        "sasl_plain_password": SECRET,
    }


def test_ssl_verifies_certificate_and_host_name():
    context = security_options("SSL")["ssl_context"]
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


def test_sasl_ssl_has_both():
    options = security_options("SASL_SSL", "PLAIN", "u", SECRET)
    assert options["sasl_mechanism"] == "PLAIN" and "ssl_context" in options


def test_missing_ca_file_fails_at_construction_not_at_first_publish():
    with pytest.raises(OSError):
        security_options("SSL", cafile="/nonexistent/ca.pem")


@pytest.mark.parametrize(
    "args",
    [
        ("TLS",),  # unknown protocol
        ("SASL_SSL", "", "u", SECRET),  # no mechanism
        ("SASL_SSL", "GSSAPI", "u", SECRET),  # unsupported mechanism
        ("SASL_SSL", "PLAIN", "", SECRET),  # no user
        ("SASL_SSL", "PLAIN", "u", ""),  # no password
        ("PLAINTEXT", "PLAIN", "u", SECRET),  # credentials that would be ignored
    ],
)
def test_invalid_combinations_are_rejected_without_leaking_the_password(args):
    with pytest.raises(ValueError) as error:
        security_options(*args)
    assert SECRET not in str(error.value)


def test_ca_file_without_tls_is_rejected():
    with pytest.raises(ValueError):
        security_options("SASL_PLAINTEXT", "PLAIN", "u", SECRET, "ca.pem")


async def test_broker_gives_the_options_to_producer_consumer_and_admin():
    seen: dict[str, dict] = {}

    def recorder(name):
        def factory(**options):
            seen[name] = options
            raise RuntimeError("stop here")

        return factory

    broker = KafkaBroker(
        "broker:9093",
        security_protocol="SASL_PLAINTEXT",
        sasl_mechanism="PLAIN",
        sasl_username="u",
        sasl_password=SECRET,
        producer_factory=recorder("producer"),
        consumer_factory=recorder("consumer"),
        admin_factory=recorder("admin"),
    )
    for call in (broker._get_producer, broker._get_probe, broker._get_admin):
        with pytest.raises(RuntimeError):
            await call()
    with pytest.raises(Exception):
        await broker._session("g", "c")
    assert set(seen) == {"producer", "consumer", "admin"}
    for options in seen.values():
        assert options["security_protocol"] == "SASL_PLAINTEXT"
        assert options["sasl_plain_username"] == "u"
        assert options["sasl_plain_password"] == SECRET
        assert options["bootstrap_servers"] == "broker:9093"


def test_explicit_client_options_override_the_named_settings():
    broker = KafkaBroker("b:1", security_protocol="SSL", client_options={"security_protocol": "PLAINTEXT"})
    assert broker._common["security_protocol"] == "PLAINTEXT"


def test_create_broker_reads_every_kafka_security_setting():
    broker = create_broker(
        settings(
            kafka_security_protocol="SASL_PLAINTEXT",
            kafka_sasl_mechanism="SCRAM-SHA-512",
            kafka_sasl_username="svc",
            kafka_sasl_password=SecretStr(SECRET),
        )
    )
    assert isinstance(broker, KafkaBroker)
    assert broker._common["sasl_mechanism"] == "SCRAM-SHA-512"
    assert broker._common["sasl_plain_username"] == "svc"
    assert broker._common["sasl_plain_password"] == SECRET


def test_create_broker_rejects_a_half_configured_sasl_setup():
    with pytest.raises(ValueError):
        create_broker(settings(kafka_security_protocol="SASL_SSL", kafka_sasl_mechanism="PLAIN"))


def test_create_broker_default_is_plaintext():
    assert create_broker(settings())._common["security_protocol"] == "PLAINTEXT"
