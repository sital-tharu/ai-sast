# ai-sast: project notes for Claude Code

## What this project is
A small AI-powered SAST tool, built stage by stage as a **learning project**, modelled on Endor Labs AI SAST.
Pipeline: Bandit scans code -> attach full function context -> Gemini triages each finding (real / false positive / unknown) -> fix suggestions -> report.

## How to work with me (important)
- I'm a diploma CS student with intermediate Python, learning application security. Teach as you build.
- Build **one stage at a time**. Before writing code, explain in a few sentences what the stage does and why.
- Explain the reasoning alongside the code, not just the code. Keep explanations concise and natural.
- After each stage: tell me how to run it, what output to expect, and give the git commit command.
- End each stage with one short quiz question to check I understood.
- Don't jump ahead to later stages unless I ask.

## Environment
- Windows, Python venv at `..\.venv` (activate with `..\.venv\Scripts\activate`), run everything from the project root.
- LLM: Google AI Studio free tier via the `google-genai` SDK. Key in `.env` as `GEMINI_API_KEY`, model as `GEMINI_MODEL` (currently `gemini-3.5-flash`; `gemini-3.8-flash` gave 503 overloaded errors).
- Free tier has low rate limits: keep the delay between calls and the retry logic.
- Never commit `.env`.

## Code layout
- `ai_sast/models.py`: `Finding` dataclass, the one shape every stage uses
- `ai_sast/scanner.py`: runs Bandit (`python -m bandit ... -f json`), exit code 1 = issues found, not an error
- `ai_sast/context.py`: uses `ast` to attach the whole enclosing function (with decorators, line numbers, `>>` on the flagged line); at module level uses whole top-level statements within 5 lines
- `ai_sast/llm.py`: shared `ask(prompt, system, schema)`: Gemini structured output, temperature 0, retries on 429 and 5xx
- `ai_sast/triage.py`: `TriageResult` verdicts
- `ai_sast/remediate.py`: `FixSuggestion` for true positives, validated with `ast.parse`, diff with `difflib`
- `main.py`: runs the pipeline, saves `reports/findings.json`
- `list_models.py`: lists models the key can use
- `targets/vuln_app/app.py`: deliberately vulnerable Flask app; every route is labelled REAL or DECOY in comments

## Ground truth for targets/vuln_app (Bandit gives 12 findings)
- REAL (6): hardcoded `secret_key` (line 24), SQL injection (37), command injection (57), pickle.loads (72), eval (88), debug=True (93)
- NOISE (6): `import pickle` (14), `import subprocess` (16), allow-listed ORDER BY (48), fixed `shell=True` "uptime" (64, two findings), MD5 cache key (81)
- MISSED by Bandit: hardcoded `API_KEY` (line 23)

## Progress
- [x] Stage 1: project setup + vulnerable test app
- [x] Stage 2: run Bandit from Python, normalise to `Finding`
- [x] Stage 3: function-level context with `ast`
- [x] Stage 4: Gemini triage. 12/12 correct on label-free `targets/vuln_app_clean` (first run on labelled app leaked answers via comments)
- [x] Stage 5: fix suggestions (`remediate.py`) with deterministic checks: ast.parse validity + difflib diff. Shared Gemini logic moved to `llm.py`. Module-level context now uses whole top-level statements so every snippet parses.
- [ ] Stage 6: Markdown/HTML report and a proper CLI

## Ideas for later
- Measure accuracy automatically against the ground truth (precision / recall)
- Show the LLM module-level constants a function uses (e.g. the value of `ALLOWED_SORT_COLUMNS`)
- Catch secrets Bandit misses (like `API_KEY`)
- Add Semgrep as a second scanner
