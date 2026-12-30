import os
from pathlib import Path

MODEL = os.getenv("DOCMATE_MODEL", "qwen3.5:9b")
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
MAX_STEPS = 6          # stops endless tool loops
CONTEXT_TOKENS = 8192

BASE = Path(__file__).parent
DOCS_DIR = BASE / "data" / "docs"
OUTBOX = BASE / "outbox.jsonl"
TRACE = BASE / "trace.jsonl"
