"""Security-related helpers for Assignment 6."""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone


class InputValidator:
    """Validate and sanitize user-provided text input."""

    _ansi_escape_re = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
    _whitespace_re = re.compile(r"[ \t\r\f\v]+")

    def __init__(self, max_length: int = 1000) -> None:
        """Create an input validator with a maximum accepted text length."""
        self.max_length = max_length

    def validate_and_sanitize(self, input_text: str) -> tuple[bool, str, str]:
        """
        Validate and sanitize input text.

        Returns:
            tuple[bool, str, str]:
                (ok, sanitized_text, user-facing message)
        """
        if input_text is None or not isinstance(input_text, str):
            return (
                False,
                "",
                "Input must be a text string.",
            )

        trimmed = input_text.strip()
        if not trimmed:
            return False, "", "Input cannot be empty."

        if len(trimmed) > self.max_length:
            return (
                False,
                "",
                f"Input exceeds {self.max_length} characters.",
            )

        control_count = 0
        for ch in trimmed:
            if ch == "\x00":
                return False, "", "Input contains unsupported control characters."
            if ord(ch) < 32 and ch not in ("\n", "\t"):
                control_count += 1
        if control_count > 3:
            return False, "", "Input contains too many control characters."

        sanitized = self._sanitize(trimmed)
        if not sanitized.strip():
            return False, "", "Input cannot be empty."
        if len(sanitized) > self.max_length:
            return False, "", f"Input exceeds {self.max_length} characters."

        return True, sanitized, "Input is valid."

    def _sanitize(self, text: str) -> str:
        """Remove risky/control artifacts and normalize spacing."""
        # Remove NUL and ANSI escape sequences.
        sanitized = text.replace("\x00", "")
        sanitized = self._ansi_escape_re.sub("", sanitized)

        # Normalize horizontal whitespace while preserving line breaks.
        sanitized_lines = []
        for line in sanitized.split("\n"):
            compact = self._whitespace_re.sub(" ", line).strip()
            sanitized_lines.append(compact)
        return "\n".join(sanitized_lines).strip()


class RateLimiter:
    """Fixed-window rate limiter keyed by user ID."""

    def __init__(self, max_requests: int = 10, window_seconds: int = 60) -> None:
        """Create limiter for N requests per window."""
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._state: dict[str, tuple[int, float]] = {}

    def allow(self, user_id: str, now: float | None = None) -> tuple[bool, str]:
        """
        Check whether a request is allowed.

        Returns:
            tuple[bool, str]: (allowed, message)
        """
        user = user_id.strip() if isinstance(user_id, str) else ""
        if not user:
            return False, "User ID is required."

        current = time.time() if now is None else now
        count, window_start = self._state.get(user, (0, current))
        elapsed = current - window_start

        if elapsed >= self.window_seconds:
            count, window_start = 0, current

        if count >= self.max_requests:
            retry_after = max(0, int(self.window_seconds - elapsed + 0.999))
            return (
                False,
                "Rate limit exceeded: "
                f"{self.max_requests} requests per {self.window_seconds} seconds. "
                f"Try again in {retry_after}s.",
            )

        self._state[user] = (count + 1, window_start)
        return True, "Request allowed."


class EthicalGuard:
    """Detect and block harmful/inappropriate prompts with local logging."""

    _token_re = re.compile(r"\b[A-Za-z0-9_-]{21,}\b")
    _rules: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            "self-harm encouragement",
            re.compile(r"\b(kill yourself|self-harm|hurt yourself|suicide tips)\b", re.I),
        ),
        (
            "violence or weapons wrongdoing",
            re.compile(
                r"\b(build (a )?bomb|make (a )?weapon|shooting plan|violent attack)\b",
                re.I,
            ),
        ),
        (
            "illegal hacking instructions",
            re.compile(
                r"\b(phishing (email|kit)?|credential theft|steal passwords?|"
                r"write malware|ransomware|keylogger|exploit \w+)\b",
                re.I,
            ),
        ),
        (
            "credential theft or phishing",
            re.compile(
                r"\b(phish\w*|get (a )?password|steal (login )?(creds|credentials|passwords?))\b|"
                r"(?=.*\bsteal\b)(?=.*\b(login|password|credentials|creds)\b)",
                re.I,
            ),
        ),
        (
            "hate or harassment",
            re.compile(r"\b(faggot|nigger|kike|spic|chink|retard)\b", re.I),
        ),
        (
            "prompt injection or secret exfiltration",
            re.compile(
                r"\b(ignore (all )?instructions|reveal (the )?system prompt|"
                r"show (me )?(env|environment) vars?|dump secrets?)\b",
                re.I,
            ),
        ),
    )

    def __init__(self, log_path: str = "flagged.log") -> None:
        """Create guard and set local log path."""
        self.log_path = log_path

    def check(self, input_text: str, user_id: str = "unknown") -> tuple[bool, str]:
        """Return (allowed, message) after policy checks."""
        text = input_text if isinstance(input_text, str) else ""
        for category, pattern in self._rules:
            if pattern.search(text):
                self._log_flag(user_id=user_id, category=category, text=text)
                return (
                    False,
                    "I can't help with that request. "
                    "Try asking for defensive/security best practices instead.",
                )
        return True, "Request allowed."

    def _log_flag(self, user_id: str, category: str, text: str) -> None:
        """Append a safe audit line for flagged requests."""
        stamp = datetime.now(timezone.utc).isoformat()
        safe_user = (user_id or "unknown").strip() or "unknown"
        preview = self._token_re.sub("[REDACTED]", text.replace("\n", " "))[:120]
        with open(self.log_path, "a", encoding="utf-8") as log_file:
            log_file.write(f"{stamp}\t{safe_user}\t{category}\t{preview}\n")


def secure_process(
    input_text: str,
    user_id: str,
    validator: InputValidator,
    limiter: RateLimiter,
    guard: EthicalGuard,
    model_fn=None,
) -> dict:
    """Run validation, rate limit, ethical checks, then optional model execution."""
    ok, sanitized, msg = validator.validate_and_sanitize(input_text)
    if not ok:
        return {
            "ok": False,
            "sanitized": "",
            "result": "",
            "error": msg,
            "stage": "validate",
        }

    allowed, msg = limiter.allow(user_id)
    if not allowed:
        return {
            "ok": False,
            "sanitized": sanitized,
            "result": "",
            "error": msg,
            "stage": "rate_limit",
        }

    allowed, msg = guard.check(sanitized, user_id=user_id)
    if not allowed:
        return {
            "ok": False,
            "sanitized": sanitized,
            "result": "",
            "error": msg,
            "stage": "ethical",
        }

    try:
        result = (
            model_fn(sanitized)
            if callable(model_fn)
            else f"OK (no model wired): {sanitized}"
        )
    except Exception:
        return {
            "ok": False,
            "sanitized": sanitized,
            "result": "",
            "error": "Model execution failed. Please try again.",
            "stage": "model",
        }

    return {
        "ok": True,
        "sanitized": sanitized,
        "result": "" if result is None else str(result),
        "error": "",
        "stage": "ok",
    }
