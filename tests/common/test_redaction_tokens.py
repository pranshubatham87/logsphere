import pytest

from logsphere.common.redaction import redact_text

SECRET = "ZZsecretvaluepart1234567890"


@pytest.mark.parametrize("prefix", ["ls_ingest_ab12", "ls_mgmt_ab12", "ls_pat_ab12"])
def test_every_platform_credential_prefix_is_redacted_outside_a_header(prefix):
    text = f"debug: using credential {prefix}_{SECRET} for the call"
    assert SECRET not in redact_text(text)
    assert "debug: using credential" in redact_text(text)
