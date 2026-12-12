"""
Stage 5: fix suggestions (remediation).

For every finding triaged as a true positive, ask Gemini to rewrite the code
safely. Then we CHECK the answer ourselves instead of trusting it:
  1. Does the fixed code still parse as valid Python?  (ast.parse)
  2. What exactly changed?                             (a diff, via difflib)
A fix that doesn't even parse is flagged, never silently shown as "fixed".
"""

import ast
import difflib
import textwrap
import time

from pydantic import BaseModel, Field

from ai_sast.llm import ask
from ai_sast.models import Finding


class FixSuggestion(BaseModel):
    risk: str = Field(
        description="One sentence: what an attacker could do if this is not fixed."
    )
    fix_explanation: str = Field(
        description="One or two sentences: what the fix changes and why it is safe."
    )
    fixed_code: str = Field(
        description="The full corrected version of the code shown, with the same "
        "indentation, WITHOUT line numbers or >> markers. Change only what is "
        "needed to fix the vulnerability."
    )


SYSTEM_PROMPT = """You are a senior application security engineer writing \
fixes for confirmed vulnerabilities in Python code.

Rules for a good fix:
- Fix the root cause, not the symptom. Prefer safe APIs over filtering input:
  parameterised SQL queries, subprocess with an argument list and no shell,
  json instead of pickle, ast.literal_eval or a real parser instead of eval,
  secrets loaded from environment variables, debug mode off by default.
- Keep the behaviour the same for normal, valid input.
- Change as little as possible. Do not rename functions or reformat
  unrelated lines.
- Return the whole code block shown, corrected, with no line numbers."""


def _strip_line_numbers(context: str) -> str:
    """Turn our numbered context ('>>   48 | code') back into plain code."""
    return "\n".join(line.split(" | ", 1)[1] for line in context.splitlines())


def _is_valid_python(code: str) -> bool:
    """Deterministic check: does the fix at least parse?"""
    try:
        ast.parse(textwrap.dedent(code))
        return True
    except SyntaxError:
        return False


def _make_diff(original: str, fixed: str) -> str:
    diff = difflib.unified_diff(
        original.splitlines(),
        fixed.splitlines(),
        fromfile="original",
        tofile="fixed",
        lineterm="",
    )
    return "\n".join(diff)


def build_prompt(f: Finding) -> str:
    return f"""Confirmed vulnerability:
- Rule: {f.rule_id} ({f.rule_name}), CWE-{f.cwe}
- Why it is real: {f.reason}
- File: {f.file}, function {f.function}()

Code (the vulnerable line is marked with >>):
{f.context}

Write the fix."""


def suggest_fixes(findings: list[Finding], delay: float = 5.0) -> list[Finding]:
    """Ask for a fix for every true positive, then verify each fix."""
    real = [f for f in findings if f.verdict == "true_positive"]

    for i, f in enumerate(real, start=1):
        print(f"  Fixing {f.id} ({i}/{len(real)})...", flush=True)
        result = ask(build_prompt(f), SYSTEM_PROMPT, FixSuggestion)

        original = _strip_line_numbers(f.context)
        f.fix_risk = result.risk
        f.fix_explanation = result.fix_explanation
        f.fixed_code = result.fixed_code
        f.fix_valid = _is_valid_python(result.fixed_code)
        f.fix_diff = _make_diff(original, result.fixed_code)

        if i < len(real):
            time.sleep(delay)

    return findings
