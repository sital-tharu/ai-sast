"""
Helper: print the Gemini models your API key can use.
Pick a "flash" model from this list and put it in .env as GEMINI_MODEL.

    python list_models.py
"""

from dotenv import load_dotenv
from google import genai

load_dotenv()

# Keep the client in a variable. If it's created inline, Python can close it
# while the pager below is still fetching results.
client = genai.Client()

for m in client.models.list():
    if "generateContent" in (m.supported_actions or []):
        print(m.name.removeprefix("models/"))