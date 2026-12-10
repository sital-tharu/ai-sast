"""
Entry point. Usage:
    python main.py targets/vuln_app
"""

import json
import sys
from pathlib import Path

from ai_sast.context import add_context
from ai_sast.scanner import run_bandit


def main() -> None:
    target = sys.argv[1] if len(sys.argv) > 1 else "targets/vuln_app"

    # Stage 2: scan
    findings = run_bandit(target)
    print(f"Bandit found {len(findings)} issues in {target}\n")

    # Stage 3: add the surrounding code to each finding
    findings = add_context(findings)

    for f in findings:
        print(f"[{f.id}] {f.severity:<6} line {f.line:<3} {f.rule_id}  in {f.function}()")

    # Show one example so we can see what the LLM will receive
    example = next((f for f in findings if f.line == 48), findings[0])
    print(f"\nContext for {example.id} ({example.message[:45]}...):\n")
    print(example.context)

    out = Path("reports")
    out.mkdir(exist_ok=True)
    (out / "findings.json").write_text(
        json.dumps([f.to_dict() for f in findings], indent=2)
    )
    print(f"\nSaved to {out / 'findings.json'}")


if __name__ == "__main__":
    main()
