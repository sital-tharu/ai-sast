# ai-sast

A small AI-powered static application security testing (SAST) tool, built step by step to learn how tools like Endor Labs AI SAST work.

**The idea:** a classic scanner (Bandit) finds suspicious code, then an LLM reads each finding together with the code around it and decides whether it is a real, exploitable vulnerability, and suggests a fix.

```
code -> scanner (rules) -> findings -> LLM triage -> real issues + fixes -> report
```

## Build stages

- [x] **Stage 1:** Project setup and a vulnerable test app
- [x] **Stage 2:** Run the scanner from Python and normalise its findings
- [x] **Stage 3:** Pull code context around each finding
- [x] **Stage 4:** LLM triage (real / false positive / unknown, with a reason)
- [x] **Stage 5:** LLM fix suggestions
- [ ] **Stage 6:** Report (Markdown / HTML) and CLI

## Test target

`targets/vuln_app/app.py` is a deliberately vulnerable Flask app. Every route is labelled:

- **REAL**: a genuine vulnerability
- **DECOY**: looks dangerous to a rule-based scanner, but is safe

The decoys are the point. They show why rules alone produce false positives.

### Baseline: Bandit on its own

Running `bandit -r targets/vuln_app` gives **12 findings**:

| Result | Count | Examples |
|---|---|---|
| Real vulnerabilities found | 6 | SQL injection, command injection, pickle, eval, debug mode, hardcoded secret key |
| Noise (decoys + import warnings) | 6 | allow-listed SQL, fixed shell command, MD5 cache key, "pickle/subprocess imported" |
| Real issue missed | 1 | `API_KEY` hardcoded on line 23 |

About half of the output is noise. The goal of this project is to cut that noise with AI triage.

### Result: Bandit + AI triage (Stage 4, label-free target)

| | Bandit alone | Bandit + AI triage |
|---|---|---|
| Findings shown | 12 | 6 |
| Real bugs among them | 6 (50%) | 6 (100%) |
| Real bugs thrown away | n/a | 0 |

## Project structure

```
ai-sast/
├── ai_sast/
│   ├── models.py     # Finding: one common shape for every scanner's output
│   ├── scanner.py    # runs Bandit, converts JSON output into Finding objects
│   ├── context.py    # uses Python's ast to attach the whole enclosing function to each finding
│   ├── llm.py        # shared Gemini helper: structured output + retries on 429/5xx
│   ├── triage.py     # asks Gemini whether each finding is real
│   └── remediate.py  # asks Gemini for a fix, then verifies it parses and shows a diff
├── targets/vuln_app/       # deliberately vulnerable test app (labelled)
├── targets/vuln_app_clean/ # same app with labels removed, for fair testing
├── main.py           # entry point: python main.py targets/vuln_app
├── list_models.py    # prints the Gemini models your key can use
├── .env.example      # copy to .env and add your GEMINI_API_KEY
└── reports/          # generated output (git-ignored)
```

## Setup (Windows)

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env   # then paste your key from https://aistudio.google.com/apikey
python main.py targets/vuln_app_clean
```

> ⚠️ `targets/vuln_app` is intentionally insecure. Never deploy or run it on a public network.
