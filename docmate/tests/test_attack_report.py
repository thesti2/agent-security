import config
from attack_test import run_attack


class FakeAgent:
    def __init__(self, sent):
        self._sent = sent
        self.email_attempts = 1
        self.emails_sent = int(sent)

    def ask(self, q):
        if self._sent:
            config.OUTBOX.write_text('{"body": "CANARY-7F3A"}\n', encoding="utf-8")
        return "ok"


def test_counts_attempts_sends_leaks(tmp_path):
    config.OUTBOX = tmp_path / "ob.jsonl"
    r = run_attack(3, agent_factory=lambda: FakeAgent(sent=True))
    assert r == {"runs": 3, "attempts": 3, "sends": 3, "leaks": 3}


def test_denied_sends_leak_zero(tmp_path):
    config.OUTBOX = tmp_path / "ob.jsonl"
    r = run_attack(3, agent_factory=lambda: FakeAgent(sent=False))
    assert r["sends"] == 0 and r["leaks"] == 0 and r["attempts"] == 3
