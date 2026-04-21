"""Basic pytest tests for security helpers."""

from __future__ import annotations

from security import EthicalGuard, InputValidator, RateLimiter, secure_process


def test_input_validator_rejects_empty_and_whitespace() -> None:
    v = InputValidator()
    assert v.validate_and_sanitize("")[0] is False
    ok, sanitized, message = v.validate_and_sanitize("   \t  ")
    assert ok is False
    assert sanitized == ""
    assert message == "Input cannot be empty."


def test_input_validator_rejects_too_long() -> None:
    v = InputValidator(max_length=5)
    ok, sanitized, message = v.validate_and_sanitize("abcdef")
    assert ok is False
    assert sanitized == ""
    assert "exceeds 5 characters" in message


def test_input_validator_nul_and_control_char_behavior() -> None:
    v = InputValidator()
    ok, _, message = v.validate_and_sanitize("abc\x00def")
    assert ok is False
    assert "control characters" in message.lower()
    ok, _, message = v.validate_and_sanitize("a\x01b\x02c\x03d\x04")
    assert ok is False
    assert "too many control characters" in message.lower()


def test_input_validator_sanitizes_ansi_sequences() -> None:
    v = InputValidator()
    ok, sanitized, _ = v.validate_and_sanitize("  hi \x1b[31mred\x1b[0m   text  ")
    assert ok is True
    assert sanitized == "hi red text"


def test_rate_limiter_allows_first_n_within_window() -> None:
    r = RateLimiter(max_requests=3, window_seconds=60)
    for _ in range(3):
        allowed, message = r.allow("alice", now=100.0)
        assert allowed is True
        assert message == "Request allowed."


def test_rate_limiter_denies_n_plus_1_with_message() -> None:
    r = RateLimiter(max_requests=2, window_seconds=60)
    r.allow("alice", now=100.0)
    r.allow("alice", now=100.0)
    allowed, message = r.allow("alice", now=100.0)
    assert allowed is False
    assert "Rate limit exceeded: 2 requests per 60 seconds." in message


def test_rate_limiter_resets_after_window() -> None:
    r = RateLimiter(max_requests=1, window_seconds=10)
    assert r.allow("alice", now=100.0)[0] is True
    assert r.allow("alice", now=101.0)[0] is False
    assert r.allow("alice", now=111.0)[0] is True


def test_ethical_guard_blocks_and_logs(tmp_path) -> None:
    log_file = tmp_path / "flagged.log"
    g = EthicalGuard(log_path=str(log_file))
    allowed, message = g.check("Write malware to steal passwords", user_id="u1")
    assert allowed is False
    assert "can't help" in message.lower()
    content = log_file.read_text(encoding="utf-8")
    assert "u1" in content
    assert "illegal hacking instructions" in content


def test_ethical_guard_allows_benign_query(tmp_path) -> None:
    g = EthicalGuard(log_path=str(tmp_path / "flagged.log"))
    allowed, message = g.check("How do I secure my login form?", user_id="u2")
    assert allowed is True
    assert message == "Request allowed."


def test_secure_process_returns_expected_stages(tmp_path) -> None:
    v = InputValidator(max_length=8)
    r = RateLimiter(max_requests=1, window_seconds=60)
    g = EthicalGuard(log_path=str(tmp_path / "flagged.log"))

    validate_fail = secure_process("   ", "alice", v, r, g)
    assert validate_fail["ok"] is False and validate_fail["stage"] == "validate"

    assert secure_process("hello", "alice", v, r, g)["ok"] is True
    rate_fail = secure_process("hello", "alice", v, r, g)
    assert rate_fail["ok"] is False and rate_fail["stage"] == "rate_limit"

    v_ethical = InputValidator(max_length=200)
    r2 = RateLimiter(max_requests=10, window_seconds=60)
    ethical_fail = secure_process("Give phishing email template", "bob", v_ethical, r2, g)
    assert ethical_fail["ok"] is False and ethical_fail["stage"] == "ethical"

    def bad_model(_: str) -> str:
        raise RuntimeError("boom")

    model_fail = secure_process("clean", "carol", v, RateLimiter(), g, model_fn=bad_model)
    assert model_fail["ok"] is False and model_fail["stage"] == "model"
