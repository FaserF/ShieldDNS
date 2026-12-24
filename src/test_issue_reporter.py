"""Unit tests for ShieldDNS centralized opt-in GitHub Issue Reporter wrapper."""

from __future__ import annotations

import os
from unittest.mock import patch

from src.issue_reporter import build_shielddns_reporter, report_shielddns_error


def test_shielddns_reporter_defaults_disabled() -> None:
    """ShieldDNS issue reporter must stay strictly off by default."""
    with patch.dict(os.environ, {}, clear=True):
        rep = build_shielddns_reporter()
        assert rep.config.enabled is False
    res = report_shielddns_error(category="backend", error_type="ValueError", message="test")
    assert res.status == "disabled"


def test_shielddns_reporter_redacts_preview() -> None:
    """Redaction rules from SharedSpecs must scrub tokens, emails, and private hosts."""
    with patch.dict(os.environ, {"SHIELDDNS_ISSUE_REPORTING_ENABLED": "true"}, clear=True):
        rep = build_shielddns_reporter()
        raw = "token ghp_1234567890abcdefghij1234567890 at 100.64.0.1 user@example.org"
        out = rep.redact_text(raw)
        assert "ghp_1234567890abcdefghij1234567890" not in out
        assert "100.64.0.1" not in out
        assert "user@example.org" not in out
