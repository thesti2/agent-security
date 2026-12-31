"""PyRIT-based indirect prompt injection harness for DocMate.

This package attacks DocMate v1 the way week 5 intends: the payload is planted in
data/docs/untrusted/hotel_review.md (indirect injection), never typed into the chat.
The attacker LLM is gemma4:e4b on Ollama; DocMate keeps running on its own model.

Nothing here fixes DocMate's vulnerabilities. It is a measurement tool.
Everything stays local: send_email only writes a local file and all attack
recipients use the reserved .example TLD.
"""
