"""ShieldDNS wrapper around the centralized FaserF/repo-template issue reporter SDK.

Strict opt-in: disabled by default unless ``SHIELDDNS_ISSUE_REPORTING_ENABLED=true``.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from src.issue_reporter_shared.reporter import (
    GitHubIssueReporter,
    IssueEvent,
    IssueReporterConfig,
    IssueResult,
)

_SPECS_DIR = Path(__file__).resolve().parent / "issue_reporter_shared"


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def build_shielddns_reporter() -> GitHubIssueReporter:
    """Construct a ShieldDNS issue reporter configured strictly via env (default off)."""
    cfg = IssueReporterConfig(
        enabled=_env_bool("SHIELDDNS_ISSUE_REPORTING_ENABLED", False),
        repo=os.getenv("SHIELDDNS_GITHUB_REPO", "FaserF/ShieldDNS"),
        token=os.getenv("GITHUB_PAT", ""),
        app_name="ShieldDNS",
        app_version=os.getenv("SHIELDDNS_VERSION", "unknown"),
        report_backend=_env_bool("SHIELDDNS_ISSUE_REPORT_BACKEND", True),
        report_database=_env_bool("SHIELDDNS_ISSUE_REPORT_DB", True),
        report_frontend=_env_bool("SHIELDDNS_ISSUE_REPORT_UI", True),
        max_per_hour=max(1, int(os.getenv("SHIELDDNS_ISSUE_MAX_PER_HOUR", "5"))),
        specs_dir=_SPECS_DIR,
    )
    return GitHubIssueReporter(cfg)


shielddns_issue_reporter = build_shielddns_reporter()


def report_shielddns_error(
    *,
    category: str,
    error_type: str,
    message: str,
    stack_trace: str = "",
    context: dict[str, Any] | None = None,
) -> IssueResult:
    """Submit an error event through the centralized reporter if opt-in is enabled."""
    return shielddns_issue_reporter.submit_issue(
        IssueEvent(
            category=category,
            error_type=error_type,
            message=message,
            stack_trace=stack_trace,
            context=context or {},
        )
    )
