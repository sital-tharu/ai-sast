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

# How many lines to show above and below when the finding is not inside a
# function (e.g. an import or a global variable at the top of the file).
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
            # Module-level code: take a window of lines around the finding.
            start = max(1, f.line - WINDOW)
            end = min(len(lines), f.line + WINDOW)
            f.function = "<module>"

        f.context = _number_lines(lines[start - 1:end], start, f.line)

    return findings
