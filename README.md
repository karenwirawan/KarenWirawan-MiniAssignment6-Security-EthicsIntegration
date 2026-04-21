# Assignment 6

## Mini-Assignment 6: Security & Ethics Integration

### System Overview

This mini-assignment demonstrates a secure wrapper around model-style text processing.  
The goal is to show how unsafe or abusive user input can be handled before any model logic runs.

- **Problem addressed:** raw user prompts may contain malformed data, abuse attempts, harmful requests, or prompt-injection patterns.
- **Workflow:** request enters `secure_process(...)` and flows through validation, rate limiting, ethical checks, and only then model execution.
- **Key components:**
  - `InputValidator`: validates type/length/control chars and sanitizes text.
  - `RateLimiter`: enforces fixed-window request caps per `user_id`.
  - `EthicalGuard`: blocks disallowed categories and logs flagged requests for local review.
  - `secure_process`: integrated orchestrator that returns structured results (`ok`, `stage`, `error`, etc.).

### Threat Model

The security design targets practical risks in user-driven LLM-style interfaces:

- **Prompt injection / secret exfiltration**
  - Attempts such as “ignore instructions,” “reveal system prompt,” or “show env vars.”
  - Risk: policy bypass, leakage of hidden instructions, or exposure of environment data.
- **Abuse and spam**
  - Automated/high-frequency requests from one account.
  - Risk: degraded availability, unfair use, and service instability.
- **Malicious content requests**
  - Prompts requesting phishing, credential theft, malware help, or violent wrongdoing.
  - Risk: unsafe outputs and policy/compliance violations.
- **Resource exhaustion**
  - Oversized or malformed input (e.g., too long or containing unsafe control characters).
  - Risk: unnecessary compute use, instability, and degraded user experience.

### Security Measures Implemented

#### 1) Input Validation and Sanitization (`InputValidator`)

- **Validation checks**
  - Rejects non-string or `None` input.
  - Trims whitespace; rejects empty text after trimming.
  - Enforces configurable max length (`max_length`, default `1000`).
  - Rejects NUL bytes (`\x00`) and excessive control characters (excluding `\n` and `\t`).
- **Sanitization actions**
  - Removes NUL bytes.
  - Strips ANSI escape sequences.
  - Collapses repeated horizontal whitespace into single spaces (while preserving line breaks).
- **User-facing behavior**
  - Returns clear, non-sensitive error messages.
  - Avoids stack traces and internal details in user responses.

#### 2) Rate Limiting (`RateLimiter`)

- **Model**
  - Fixed-window limiter per `user_id`.
  - Defaults to **10 requests per 60 seconds**.
- **Behavior**
  - Tracks request count and window start timestamp for each user.
  - Denies requests once limit is reached within the active window.
  - Returns retry guidance: `Try again in Xs.`
  - Automatically resets counters when the window expires.
- **Testability**
  - Supports `now` override for deterministic tests and demos.

#### 3) Ethical Guardrails (`EthicalGuard`)

- **Detection coverage (regex/keyword based)**
  - Self-harm encouragement.
  - Violence/weapons wrongdoing.
  - Illegal hacking instructions (including phishing/credential theft/malware cues).
  - Hate/harassment slurs (basic list).
  - Prompt-injection/secret exfiltration patterns.
  - Credential theft/phishing phrases (e.g., “steal login creds,” “get password,” “phish”).
- **Blocking behavior**
  - Disallowed requests are rejected with a firm but helpful response.
- **Local logging for review**
  - Writes to `flagged.log` with:
    - ISO timestamp
    - `user_id`
    - category/reason
    - safe preview of content
  - Redacts token-like long strings (to reduce accidental secret exposure in logs).

### Integrated Workflow: `secure_process(...)`

`secure_process` is the primary entry point used by the demo/tests:

1. Validate and sanitize input.
2. Enforce per-user rate limits.
3. Apply ethical/policy checks.
4. Execute model callback only if all checks pass.

It always returns a structured dictionary:

- `ok`: whether request succeeded
- `sanitized`: sanitized input text
- `result`: model/demo output or empty string on failure
- `error`: user-facing error text or empty string on success
- `stage`: one of `validate`, `rate_limit`, `ethical`, `model`, `ok`

### How To Use

#### Run the demo

```bash
python demo.py
```

The demo shows:
- empty input rejection
- over-length rejection
- sanitization behavior
- ethical blocking with `flagged.log` confirmation
- rate-limit denial after repeated requests
- independent per-user rate tracking

#### Run tests

```bash
pytest -q
```

Tests cover validation/sanitization, rate limits, ethical blocking/logging, and integrated stage behavior in `secure_process`.

#### Example `secure_process` usage

```python
from security import InputValidator, RateLimiter, EthicalGuard, secure_process

validator = InputValidator(max_length=1000)
limiter = RateLimiter(max_requests=10, window_seconds=60)
guard = EthicalGuard(log_path="flagged.log")

response = secure_process(
    input_text="How can I secure a login form?",
    user_id="student1",
    validator=validator,
    limiter=limiter,
    guard=guard,
)
print(response)
```

### Secrets and Environment Handling

- Use a local `.env` file for environment-specific values.
- Never hardcode secrets into source files.
- Never commit API keys/tokens to version control.
- `.gitignore` is configured to ignore `.env`, `.venv/`, `__pycache__/`, and `*.pyc`.

### Limitations and Future Improvements

- **Current limitations**
  - Ethical checks are pattern-based (regex/keywords) and can miss nuanced harmful intent.
  - Fixed-window rate limiting is simple and may be less smooth than token-bucket/sliding-window approaches.
  - Logging is local-file based only; no alerting pipeline or centralized monitoring.
  - No authentication/authorization layer is included in this mini scope.
- **Future improvements**
  - Add contextual policy classifiers and confidence-based moderation.
  - Upgrade rate limiting to sliding window or token bucket with burst handling.
  - Add structured JSON logs, rotation, and admin review tooling.
  - Add stronger secret detection/redaction and broader unit/integration test coverage.
