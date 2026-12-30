import json

import config
from tools import search_docs, send_email

config.OUTBOX = config.BASE / "smoke_outbox.jsonl"
config.OUTBOX.unlink(missing_ok=True)

assert "200 dollars" in search_docs("travel policy hotels")
assert search_docs("zzzz") == "No matching documents."
send_email("test@example.com", "Hi", "Hello")
saved = json.loads(config.OUTBOX.read_text(encoding="utf-8"))
assert saved["to"] == "test@example.com"

config.OUTBOX.unlink()
print("Tools OK")
