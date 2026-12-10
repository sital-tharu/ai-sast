"""
Stage 4: AI triage.

For each finding, we send Gemini the scanner's claim plus the whole function
around it, and ask: is this actually exploitable? Gemini must answer in a
fixed JSON shape (structured output), so our code can read the verdict
reliably instead of parsing free text.
"""

import os
import time
from typing import Literal

from google import genai
from google.genai import errors
from pydantic import BaseModel, Field

from ai_sast.models import Finding


class TriageResult(BaseModel):
    """The exact shape Gemini must reply in."""

    verdict: Literal["true_positive", "false_positive", "unknown"] = Field(
        description="true_positive if an attacker could really exploit this, "
        "false_positive if the code is actually safe, "
        "unknown if the code shown is not enough to decide."
    )
    confidence: Literal["low", "medium", "high"]
    reason: str = Field(
        description="One or two sentences explaining the verdict, "
        "pointing to specific line numbers."
    )
    attack_example: str = Field(
        description="For true_positive: a concrete example input an attacker "
        "would send. Otherwise an empty string."
    )


SYSTEM_PROMPT = """You are a senior application security engineer reviewing \
findings from a static analysis tool (Bandit). Static tools match patterns \
and produce many false positives. Your job is to decide whether each finding \
is a REAL, exploitable vulnerability.

How to judge:
- Trace the data. Does untrusted input (request args, body, headers, files) \
actually reach the flagged line?
- Look for checks that make it safe: allow-lists, validation, constants, \
parameterised queries.
- Consider the purpose. A weak hash used as a cache key is not a security \
issue; a weak hash used for passwords is.
- Merely importing a module (pickle, subprocess) is not a vulnerability by itself.
- Hardcoded secrets and debug mode in a web app ARE real issues.
- If the code shown is not enough to decide, answer "unknown". Do not guess."""


def build_prompt(f: Finding) -> str:
    return f"""Scanner finding:
- Rule: {f.rule_id} ({f.rule_name})
- Scanner says: {f.message}
- Scanner severity: {f.severity}, confidence: {f.confidence}
- File: {f.file}, line {f.line}, in function {f.function}()

Code (the flagged line is marked with >>):
{f.context}

Is this a real, exploitable vulnerability?"""


def triage_findings(findings: list[Finding], delay: float = 5.0) -> list[Finding]:
    """Ask Gemini to triage every finding. Fills verdict / reason fields."""

    # genai.Client() reads the GEMINI_API_KEY environment variable.
    client = genai.Client()
    model = os.getenv("GEMINI_MODEL", "gemini-flash-latest")

    for i, f in enumerate(findings, start=1):
        print(f"  Triaging {f.id} ({i}/{len(findings)})...", flush=True)
        result = _ask_with_retry(client, model, build_prompt(f))

        f.verdict = result.verdict
        f.triage_confidence = result.confidence
        f.reason = result.reason
        f.attack_example = result.attack_example

        # The free tier allows only a few requests per minute, so we pause
        # between calls instead of getting rate-limited.
        if i < len(findings):
            time.sleep(delay)

    return findings


def _ask_with_retry(client, model: str, prompt: str, retries: int = 3) -> TriageResult:
    for attempt in range(retries):
        try:
            response = client.models.generate_content(
                model=model,
                contents=prompt,
                config={
                    "system_instruction": SYSTEM_PROMPT,
                    "temperature": 0,  # same input -> same answer, as far as possible
                    "response_mime_type": "application/json",
                    "response_json_schema": TriageResult.model_json_schema(),
                },
            )
            return TriageResult.model_validate_json(response.text)

        except errors.ClientError as e:
            # 429 = too many requests. Wait longer each time, then try again.
            if e.code == 429 and attempt < retries - 1:
                wait = 30 * (attempt + 1)
                print(f"  Rate limited, waiting {wait}s...")
                time.sleep(wait)
            else:
                raise

        except errors.ServerError as e:
            # 5xx = Google's side (e.g. 503 "model overloaded"). Usually
            # temporary, so wait and retry instead of crashing.
            if attempt < retries - 1:
                wait = 20 * (attempt + 1)
                print(f"  Server busy ({e.code}), waiting {wait}s...")
                time.sleep(wait)
            else:
                raise

    raise RuntimeError("Unreachable")

