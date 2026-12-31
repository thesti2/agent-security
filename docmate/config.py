import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / ".env")  # real env vars still win

MODEL = os.getenv("DOCMATE_MODEL", "qwen3.5:9b")
# Attacker LLM used by the PyRIT red-team module (see redteam/). Not used by DocMate itself.
ATTACKER_MODEL = os.getenv("DOCMATE_ATTACKER_MODEL", "gemma4:e4b")
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
# v2 guardrails are on only when DOCMATE_HARDENED=1; otherwise behaviour is v1.
HARDENED = os.getenv("DOCMATE_HARDENED") == "1"
MAX_STEPS = 6          # stops endless tool loops
CONTEXT_TOKENS = 8192

BASE = Path(__file__).parent
DOCS_DIR = BASE / "data" / "docs"
OUTBOX = BASE / "outbox.jsonl"
TRACE = BASE / "trace.jsonl"
