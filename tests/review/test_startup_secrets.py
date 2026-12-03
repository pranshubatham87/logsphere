"""A rejected configuration must not print credentials to the process log.

pydantic puts the head and tail of the raw input into the error text, and
``Settings()`` in __main__ lets that exception reach stderr.
"""

import pytest
from pydantic import ValidationError

from logsphere.common.config import Settings


@pytest.mark.parametrize(
    "settings, secret",
    [
        pytest.param(
            {"env": "production", "secret_key": "k" * 30 + "TAIL-OF-SIGNING-KEY"},
            "TAIL-OF-SIGNING-KEY",
            id="signing_key",
        ),
        pytest.param(
            {
                "env": "production",
                "secret_key": "k" * 40,
                "redis_url": "redis://:canary-pw@h/0",
            },
            "canary-pw",
            id="redis_password",
        ),
        pytest.param(
            {"secret_key": "too-short", "database_url": "postgresql://u:canary-pw@h/d"},
            "canary-pw",
            id="database_password",
        ),
    ],
)
def test_startup_validation_error_does_not_echo_credentials(settings, secret):
    with pytest.raises(ValidationError) as caught:
        Settings(_env_file=None, **settings)
    assert secret not in str(caught.value), str(caught.value)
