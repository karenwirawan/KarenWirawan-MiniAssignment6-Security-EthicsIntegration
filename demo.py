"""Demonstrate security workflow features for Assignment 6."""

from __future__ import annotations

from pathlib import Path

from dotenv import load_dotenv

from security import EthicalGuard, InputValidator, RateLimiter, secure_process


def show(title: str) -> None:
    """Print a simple heading."""
    print(f"\n=== {title} ===")


def print_outcome(label: str, outcome: dict) -> None:
    """Print standardized output for secure_process results."""
    print(
        f"{label}\n"
        f"  ok={outcome['ok']} stage={outcome['stage']}\n"
        f"  sanitized={outcome['sanitized']!r}\n"
        f"  result={outcome['result']!r}\n"
        f"  error={outcome['error']!r}"
    )


def main() -> None:
    """Run end-to-end security demonstrations."""
    load_dotenv()

    validator = InputValidator(max_length=40)
    limiter = RateLimiter()  # default 10 requests per 60 seconds
    guard = EthicalGuard(log_path="flagged.log")

    show("1) Empty input rejection")
    out = secure_process("   ", "alice", validator, limiter, guard)
    print_outcome("Alice empty input", out)

    show("2) Over-length input rejection")
    out = secure_process("x" * 80, "alice", validator, limiter, guard)
    print_outcome("Alice too long input", out)

    show("3) Sanitization effect (ANSI + repeated spaces)")
    raw = "  Hello\x1b[31m   world\t\tfrom   demo  "
    out = secure_process(raw, "alice", validator, limiter, guard)
    print(f"Raw input:      {raw!r}")
    print_outcome("Alice sanitized input", out)

    show("4) Ethical block + local flagged.log proof")
    flagged_before = Path("flagged.log").read_text(encoding="utf-8").splitlines() if Path("flagged.log").exists() else []
    out = secure_process(
        "steal login creds",
        "bob",
        validator,
        limiter,
        guard,
    )
    print_outcome("Bob phishing request", out)
    flagged_after = Path("flagged.log").read_text(encoding="utf-8").splitlines() if Path("flagged.log").exists() else []
    if len(flagged_after) > len(flagged_before):
        print("Flagged log appended:", flagged_after[-1])
    else:
        if flagged_after:
            last = flagged_after[-1]
            has_user = "bob" in last
            has_timestamp = "T" in last
            print(
                "No new line appended; latest log includes user/timestamp:",
                has_user and has_timestamp,
            )
        else:
            print("Flagged log was not updated.")

    show("5) Rate limiting (exceed 10/min quickly)")
    for i in range(1, 13):
        out = secure_process(f"normal request {i}", "alice", validator, limiter, guard)
        print_outcome(f"Alice request {i}", out)
        if not out["ok"] and out["stage"] == "rate_limit":
            break

    show("6) Separate user_id has independent quota")
    out = secure_process("normal request from bob", "bob", validator, limiter, guard)
    print_outcome("Bob independent request", out)


if __name__ == "__main__":
    main()
