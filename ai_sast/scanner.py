"""
Stage 2: run Bandit from Python and turn its output into Finding objects.
"""

import json
import subprocess
import sys

from ai_sast.models import Finding


def run_bandit(target: str) -> list[Finding]:
    """Scan a folder or file with Bandit and return normalised findings."""

    # Run Bandit as "python -m bandit" so it always uses the bandit installed
    # in the current virtual environment. "-f json" gives machine-readable
    # output, and "-q" hides the progress banner.
    result = subprocess.run(
        [sys.executable, "-m", "bandit", "-r", target, "-f", "json", "-q"],
        capture_output=True,
        text=True,
    )

    # Bandit's exit codes: 0 = no issues, 1 = issues found, anything else = error.
    # So exit code 1 is NOT a failure for us.
    if result.returncode not in (0, 1):
        raise RuntimeError(f"Bandit failed:\n{result.stderr}")

    data = json.loads(result.stdout)

    findings = []
    for i, item in enumerate(data["results"], start=1):
        findings.append(
            Finding(
                id=f"F{i:02d}",
                tool="bandit",
                rule_id=item["test_id"],
                rule_name=item["test_name"],
                message=item["issue_text"],
                severity=item["issue_severity"],
                confidence=item["issue_confidence"],
                file=item["filename"],
                line=item["line_number"],
                code=item["code"].strip(),
                cwe=(item.get("issue_cwe") or {}).get("id"),
            )
        )
    return findings
