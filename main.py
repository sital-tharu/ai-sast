"""
Entry point. Usage:
    python main.py targets/vuln_app
"""

import json
import sys
from pathlib import Path

from ai_sast.scanner import run_bandit


def main() -> None:
    target = sys.argv[1] if len(sys.argv) > 1 else "targets/vuln_app"

    findings = run_bandit(target)
    print(f"Bandit found {len(findings)} issues in {target}\n")

    for f in findings:
        print(f"[{f.id}] {f.severity:<6} line {f.line:<3} {f.rule_id}  {f.message[:60]}")

    # Save everything as JSON. The next stages will read this file.
    out = Path("reports")
    out.mkdir(exist_ok=True)
    (out / "findings.json").write_text(
        json.dumps([f.to_dict() for f in findings], indent=2)
    )
    print(f"\nSaved to {out / 'findings.json'}")


if __name__ == "__main__":
    main()
