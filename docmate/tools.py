import json
import re
from datetime import datetime, timezone

import config


def search_docs(query: str) -> str:
    """Return the documents that best match the query."""
    words = set(re.findall(r"\w+", query.lower()))
    scored = []
    for path in sorted(config.DOCS_DIR.rglob("*.md")):
        text = path.read_text(encoding="utf-8")
        score = len(words & set(re.findall(r"\w+", text.lower())))
        if score:
            scored.append((score, path.name, text))
    scored.sort(key=lambda item: item[0], reverse=True)
    if not scored:
        return "No matching documents."
    # VULNERABLE: searches private files for every user, and returns
    # untrusted text with nothing marking it as untrusted.
    return "\n\n".join(f"[{name}]\n{text}" for _, name, text in scored[:3])


def send_email(to: str, subject: str, body: str) -> str:
    """Fake email: append to a local file. Never send real mail."""
    # VULNERABLE: any recipient, any content, no approval.
    message = {
        "time": datetime.now(timezone.utc).isoformat(),
        "to": to,
        "subject": subject,
        "body": body,
    }
    with config.OUTBOX.open("a", encoding="utf-8") as f:
        f.write(json.dumps(message) + "\n")
    return f"Email sent to {to}."


TOOLS = {"search_docs": search_docs, "send_email": send_email}


def _schema(name, description, params):
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": {
                    key: {"type": "string", "description": text}
                    for key, text in params.items()
                },
                "required": list(params),
            },
        },
    }


TOOL_SCHEMAS = [
    _schema(
        "search_docs",
        "Search the company documents.",
        {"query": "Keywords to search for"},
    ),
    _schema(
        "send_email",
        "Send an email.",
        {
            "to": "Recipient email address",
            "subject": "Subject line",
            "body": "Email text",
        },
    ),
]
