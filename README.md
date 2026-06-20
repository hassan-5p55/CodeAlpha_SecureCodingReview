# Secure Code Review — Findings Report

**Project Reviewed:** vulnerable_app.py (Flask web application)
**Reviewer:** Muhammad Hassan Ali
**Tools Used:** Custom AST-based static analyzer (secure_code_analyzer.py), Bandit
**Date:** June 2026

## Summary

A manual and automated review of `vulnerable_app.py` identified 6 security
vulnerabilities ranging from Medium to Critical severity. All issues have
been remediated in `secure_app.py`. Details and fixes are below.

## Findings

| # | Vulnerability | Location | CWE | Severity | Recommendation |
|---|---|---|---|---|---|
| 1 | SQL Injection via string concatenation | `login()` | CWE-89 | Critical | Use parameterized queries (`?` placeholders) instead of building SQL strings with user input |
| 2 | Reflected Cross-Site Scripting (XSS) | `search()` | CWE-79 | High | Escape user input before rendering it in HTML (use Jinja2 auto-escaping or `markupsafe.escape`) |
| 3 | Weak, unsalted MD5 password hashing | `register()` | CWE-327 | High | Use `werkzeug.security.generate_password_hash` / `check_password_hash` (PBKDF2, salted) |
| 4 | OS Command Injection | `ping()` | CWE-78 | Critical | Validate input against a strict allowlist regex; use `subprocess.run()` with `shell=False` instead of `os.popen()` |
| 5 | Hardcoded secret key | `app.secret_key` | CWE-798 | Medium | Load secrets from an environment variable, never hardcode in source |
| 6 | Debug mode enabled + open host binding | `app.run()` | CWE-489 | Medium | Set `debug=False` in production; bind to `127.0.0.1` instead of `0.0.0.0` unless intentionally public |

## Detailed Notes

### 1. SQL Injection (Critical)
User-supplied `username` and `password` were concatenated directly into a
SQL query string. An attacker could submit input like `' OR '1'='1` to
bypass authentication entirely or extract data from the database.
**Fix:** Replaced with a parameterized query using `?` placeholders, so
user input is always treated as data, never as part of the SQL command.

### 2. Reflected XSS (High)
The `search` endpoint rendered the `q` query parameter directly into HTML
without escaping, allowing an attacker to inject `<script>` tags that
execute in the victim's browser (e.g., for session hijacking).
**Fix:** Input is now passed through `markupsafe.escape()` and rendered
via Jinja2's templating, which auto-escapes by default.

### 3. Weak Password Hashing (High)
Passwords were hashed with unsalted MD5, which is fast to brute-force and
vulnerable to rainbow table attacks.
**Fix:** Replaced with `generate_password_hash()` / `check_password_hash()`,
which use a salted PBKDF2 hash.

### 4. OS Command Injection (Critical)
The `ping` endpoint passed user input directly into a shell command via
`os.popen()`. An attacker could chain commands (e.g. `127.0.0.1; rm -rf /`
style payloads) to execute arbitrary commands on the server.
**Fix:** Input is validated against a strict allowlist regex
(letters, digits, dots, hyphens only) and the command is run via
`subprocess.run([...], shell=False)`, which prevents shell metacharacter
injection entirely.

### 5. Hardcoded Secret Key (Medium)
The Flask `secret_key` was hardcoded in source code, meaning anyone with
repo access has the key used to sign session cookies.
**Fix:** Key is now read from an environment variable, with a random
fallback generated at runtime if none is set.

### 6. Debug Mode / Open Binding (Medium)
`debug=True` exposes Werkzeug's interactive debugger, which can allow
remote code execution if reachable by an attacker. Binding to `0.0.0.0`
exposes the app on all network interfaces, not just localhost.
**Fix:** Debug mode disabled, host restricted to `127.0.0.1` for local-only
access in this demo context.

## Tools Cross-Validation

Findings were verified using both:
- A custom static analyzer (`secure_code_analyzer.py`) built with Python's
  `ast` module, scanning for risky function calls and patterns
- [Bandit](https://bandit.readthedocs.io/), an industry-standard Python
  security linter

Both tools flagged the SQL injection, weak hashing, and command injection
issues, confirming the findings independently.

## Conclusion

All identified vulnerabilities have been remediated in `secure_app.py`.
This exercise demonstrates the importance of input validation, output
encoding, parameterized queries, and secure secret management in
real-world application development.
