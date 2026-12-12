"""
Stage 3: pull the code context around each finding.

Bandit only keeps 3 lines per finding, which often cuts off the code that
proves a finding is safe (like an allow-list check a few lines above).
Here we use Python's own parser (the `ast` module) to find the whole
function that contains the flagged line, and hand that to the LLM instead.

This is a tiny version of Endor Labs' "code context graph": before any AI
runs, we use deterministic program analysis to decide what code it sees.
"""

import ast
from pathlib import Path

from ai_sast.models import Finding

# When the finding is not inside a function (an import, a global variable,
# an `if __name__ == "__main__":` block), we include neighbouring top-level
# statements that start/end within this many lines of the finding.
WINDOW = 5


def _enclosing_function(tree: ast.AST, line: int) -> ast.AST | None:
    """Return the innermost function that contains `line`, or None."""
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # Include decorators (like @app.route) so the LLM can see that
            # this function is a web endpoint that receives user input.
            start = min([node.lineno] + [d.lineno for d in node.decorator_list])
            if start <= line <= node.end_lineno:
                # Keep the smallest (innermost) match, for nested functions.
                if best is None or start >= best[0]:
                    best = (start, node)
    return best


def _module_block(tree: ast.Module, line: int) -> tuple[int, int]:
    """
    For code outside any function: return (start, end) covering the top-level
    statement that contains `line`, plus neighbouring top-level statements
    within WINDOW lines. Always whole statements, so the snippet is valid
    Python. Neighbouring functions/classes are skipped (they are separate units).
    """
    defs = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    body = tree.body

    # The top-level statement that contains the flagged line
    idx = next(
        (i for i, s in enumerate(body) if s.lineno <= line <= s.end_lineno), None
    )
    if idx is None:
        return line, line

    lo = hi = idx
    while lo > 0 and not isinstance(body[lo - 1], defs) and body[lo - 1].lineno >= line - WINDOW:
        lo -= 1
    while hi < len(body) - 1 and not isinstance(body[hi + 1], defs) and body[hi + 1].end_lineno <= line + WINDOW:
        hi += 1
    return body[lo].lineno, body[hi].end_lineno


def _number_lines(lines: list[str], start: int, flagged: int) -> str:
    """Add line numbers, and mark the flagged line with '>>'."""
    out = []
    for n, text in enumerate(lines, start=start):
        marker = ">>" if n == flagged else "  "
        out.append(f"{marker} {n:>4} | {text}")
    return "\n".join(out)


def add_context(findings: list[Finding]) -> list[Finding]:
    """Fill in `function` and `context` for every finding."""
    cache: dict[str, tuple[list[str], ast.AST]] = {}

    for f in findings:
        # Parse each file only once, even if it has many findings.
        if f.file not in cache:
            source = Path(f.file).read_text(encoding="utf-8")
            cache[f.file] = (source.splitlines(), ast.parse(source))
        lines, tree = cache[f.file]

        match = _enclosing_function(tree, f.line)
        if match:
            start, node = match
            end = node.end_lineno
            f.function = node.name
        else:
            # Module-level code: take whole top-level statements around it.
            start, end = _module_block(tree, f.line)
            f.function = "<module>"

        f.context = _number_lines(lines[start - 1:end], start, f.line)

    return findings
