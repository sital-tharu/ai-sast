"""
Shared Gemini helper used by every AI stage (triage, remediation, ...).

One function, ask(), that:
  - sends a prompt with a system instruction
  - forces the reply into a Pydantic schema (structured output)
  - retries on rate limits (429) and server errors (5xx)
Keeping this in one place means every stage gets the same retry logic.
"""

import os
import time
from typing import TypeVar

from google import genai
from google.genai import errors
from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)

_client = None


def get_client() -> genai.Client:
    """Create the Gemini client once and reuse it (it reads GEMINI_API_KEY)."""
    global _client
    if _client is None:
        _client = genai.Client()
    return _client


def get_model() -> str:
    return os.getenv("GEMINI_MODEL", "gemini-flash-latest")


def ask(prompt: str, system: str, schema: type[T], retries: int = 3) -> T:
    """Ask Gemini and return its reply parsed into `schema`."""
    client = get_client()

    for attempt in range(retries):
        try:
            response = client.models.generate_content(
                model=get_model(),
                contents=prompt,
                config={
                    "system_instruction": system,
                    "temperature": 0,
                    "response_mime_type": "application/json",
                    "response_json_schema": schema.model_json_schema(),
                },
            )
            return schema.model_validate_json(response.text)

        except errors.ClientError as e:
            # 429 = too many requests: wait longer each time, then retry.
            if e.code == 429 and attempt < retries - 1:
                wait = 30 * (attempt + 1)
                print(f"  Rate limited, waiting {wait}s...")
                time.sleep(wait)
            else:
                raise

        except errors.ServerError as e:
            # 5xx = Google's side (e.g. 503 overloaded). Usually temporary.
            if attempt < retries - 1:
                wait = 20 * (attempt + 1)
                print(f"  Server busy ({e.code}), waiting {wait}s...")
                time.sleep(wait)
            else:
                raise

    raise RuntimeError("Unreachable")
