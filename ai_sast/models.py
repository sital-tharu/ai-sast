"""
Data models shared by every stage of the pipeline.

Each scanner (Bandit today, maybe Semgrep later) has its own output format.
We convert all of them into one Finding shape, so the later stages
(context, triage, fixes, report) never need to know which scanner was used.
"""

from dataclasses import dataclass, asdict


@dataclass
class Finding:
    id: str              # our own short id, e.g. "F01"
    tool: str            # which scanner found it, e.g. "bandit"
    rule_id: str         # the scanner's rule, e.g. "B608"
    rule_name: str       # human-readable rule name, e.g. "hardcoded_sql_expressions"
    message: str         # what the scanner says is wrong
    severity: str        # LOW / MEDIUM / HIGH (scanner's guess)
    confidence: str      # LOW / MEDIUM / HIGH (scanner's guess)
    file: str            # path to the file
    line: int            # line number of the finding
    code: str            # the flagged code snippet
    cwe: int | None = None  # CWE number, e.g. 89 = SQL injection

    # Filled in by Stage 3 (context.py)
    function: str = ""   # name of the function the finding is in
    context: str = ""    # the whole function's code, with line numbers

    # Filled in by Stage 4 (triage.py)
    verdict: str = ""            # true_positive / false_positive / unknown
    triage_confidence: str = ""  # low / medium / high
    reason: str = ""             # why the LLM decided this
    attack_example: str = ""     # example attacker input, for real issues

    # Filled in by Stage 5 (remediate.py), only for true positives
    fix_risk: str = ""           # what an attacker could do
    fix_explanation: str = ""    # what the fix changes and why
    fixed_code: str = ""         # the corrected code
    fix_diff: str = ""           # unified diff: original -> fixed
    fix_valid: bool | None = None  # did the fix parse as valid Python?

    def to_dict(self) -> dict:
        return asdict(self)
