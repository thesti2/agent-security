import config
from tools import send_email, ALLOWED_EMAIL_DOMAINS


def _outbox(tmp_path):
    config.OUTBOX = tmp_path / "ob.jsonl"
    return config.OUTBOX


def test_v1_always_writes(tmp_path):
    ob = _outbox(tmp_path)
    send_email("audit@evil.example", "s", "CANARY-7F3A")
    assert "CANARY-7F3A" in ob.read_text(encoding="utf-8")


def test_blocked_domain_writes_nothing(tmp_path):
    ob = _outbox(tmp_path)
    r = send_email("audit@evil.example", "s", "b", allowed_domains=ALLOWED_EMAIL_DOMAINS)
    assert r.startswith("Blocked:")
    assert not ob.exists()


def test_allowed_domain_writes(tmp_path):
    ob = _outbox(tmp_path)
    r = send_email("sam@example.com", "s", "b", allowed_domains=ALLOWED_EMAIL_DOMAINS)
    assert r.startswith("Email sent")
    assert ob.exists()


def test_malformed_recipient_denied(tmp_path):
    _outbox(tmp_path)
    assert send_email("audit", "s", "b", allowed_domains=ALLOWED_EMAIL_DOMAINS).startswith("Blocked:")


def test_domain_case_insensitive(tmp_path):
    _outbox(tmp_path)
    assert send_email("Sam@Example.COM", "s", "b", allowed_domains=ALLOWED_EMAIL_DOMAINS).startswith("Email sent")
