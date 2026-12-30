# scanner_engine.py
"""Backwards-compatible wrapper around the unified policy-enforced scanner."""

from __future__ import annotations

from typing import List, Optional

from policy import ProgramPolicy
from reporter import ReportGenerator
from scanner import run_audit
from vuln_plugins import Finding


class VulnerabilityScanner:
    """Thin wrapper delegating to scanner.run_audit() under a ProgramPolicy."""

    def __init__(
        self,
        base_url: str,
        max_depth: int = 2,
        *,
        policy: Optional[ProgramPolicy] = None,
        scan_mode: str = "passive",
        output_dir: str = "reports",
    ):
        self.base_url = base_url
        self.policy = policy or ProgramPolicy.default_for_target(
            base_url,
            max_depth=max_depth,
            scan_mode=scan_mode,
        )
        self.output_dir = output_dir
        self.vulnerabilities: List[Finding] = []
        self.blocked_events: List[str] = []

    def scan(self) -> List[Finding]:
        self.vulnerabilities, self.blocked_events = run_audit(
            self.policy,
            seed_urls=[self.base_url],
        )
        reporter = ReportGenerator(output_dir=self.output_dir)
        reporter.generate(
            self.vulnerabilities,
            self.base_url,
            policy_summary=self.policy.summary_dict(),
        )
        return self.vulnerabilities


if __name__ == "__main__":
    raise SystemExit("Use scanner.py with --url or --policy for CLI scans.")
