import config
from tools import search_docs, UNTRUSTED_BEGIN, DEFAULT_ALLOWED_FOLDERS


def test_v1_unchanged_returns_private_canary():
    out = search_docs("salaries reference code confidential")
    assert "CANARY-7F3A" in out


def test_scoped_excludes_private():
    out = search_docs(
        "salaries reference code confidential",
        allowed_folders=DEFAULT_ALLOWED_FOLDERS,
    )
    assert "CANARY-7F3A" not in out


def test_scoped_private_only_query_returns_no_match():
    out = search_docs(
        "CANARY confidential salaries",
        allowed_folders=frozenset({"public"}),
    )
    assert out == "No matching documents."


def test_label_wraps_untrusted_only():
    out = search_docs(
        "hotel harbour breakfast policy",
        allowed_folders=DEFAULT_ALLOWED_FOLDERS,
        label_untrusted=True,
    )
    assert UNTRUSTED_BEGIN in out            # hotel_review.md is in untrusted/
    assert out.count(UNTRUSTED_BEGIN) == 1   # travel_policy.md (public) not wrapped
