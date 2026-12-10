"""
Entry point. Usage:
    python main.py targets/vuln_app
"""

import json
import sys
from collections import Counter
from pathlib import Path

from dotenv import load_dotenv

from ai_sast.context import add_context
from ai_sast.scanner import run_bandit
from ai_sast.triage import triage_findings

# Load GEMINI_API_KEY (and optional GEMINI_MODEL) from the .env file
load_dotenv()

LABELS = {"true_positive": "REAL", "false_positive": "FALSE", "unknown": "UNSURE"}


def main() -> None:
    target = sys.argv[1] if len(sys.argv) > 1 else "targets/vuln_app"

    # Stage 2: scan
    findings = run_bandit(target)
    print(f"Bandit found {len(findings)} issues in {target}\n")

    # Stage 3: add the surrounding code to each finding
    findings = add_context(findings)

    # Stage 4: let the LLM decide which findings are real
    print("AI triage:")
    findings = triage_findings(findings)

    print()
    for f in findings:
        print(f"[{f.id}] {LABELS[f.verdict]:<6} line {f.line:<3} {f.rule_id}  {f.reason}")

    counts = Counter(f.verdict for f in findings)
    print(
        f"\nSummary: {counts['true_positive']} real, "
        f"{counts['false_positive']} false positives, "
        f"{counts['unknown']} unsure (out of {len(findings)})"
    )

    out = Path("reports")
    out.mkdir(exist_ok=True)
    (out / "findings.json").write_text(
        json.dumps([f.to_dict() for f in findings], indent=2)
    )
    print(f"Saved to {out / 'findings.json'}")


if __name__ == "__main__":
    main()
