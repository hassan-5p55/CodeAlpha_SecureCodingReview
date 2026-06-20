# CodeAlpha_SecureCodingReview

**CodeAlpha Cybersecurity Internship — Task 3**

A secure code review project featuring an intentionally vulnerable Flask web application, a custom Python static analyzer to detect common security issues, and a fully remediated version of the application.

## Overview

This project demonstrates the secure code review process end-to-end:

1. An insecure Flask application (`vulnerable_app.py`) is built containing common real-world vulnerabilities.
2. A custom static analysis tool (`secure_code_analyzer.py`) scans Python source code using the `ast` module to flag risky patterns.
3. Findings are documented with CWE references and severity ratings (`REVIEW.md`).
4. A remediated version (`secure_app.py`) shows the fixed implementation.

## Vulnerabilities Identified

| # | Vulnerability | CWE | Severity |
|---|---|---|---|
| 1 | SQL Injection (string-concatenated query) | CWE-89 | Critical |
| 2 | Reflected Cross-Site Scripting (XSS) | CWE-79 | High |
| 3 | Weak, unsalted MD5 password hashing | CWE-327 | High |
| 4 | OS Command Injection via `os.popen` | CWE-78 | Critical |
| 5 | Hardcoded secret key | CWE-798 | Medium |
| 6 | Debug mode enabled / public bind in production | CWE-489 | Medium |

Full details, root causes, and remediation steps are in [`REVIEW.md`](./REVIEW.md).

## Tech Stack

- Python 3.8+
- Flask
- Werkzeug (`generate_password_hash` / `check_password_hash`)
- Python `ast` module (for static analysis)
- [Bandit](https://bandit.readthedocs.io/) (recommended for production-grade scanning)

## Installation

```bash
git clone https://github.com/<your-username>/CodeAlpha_SecureCodingReview.git
cd CodeAlpha_SecureCodingReview
pip install -r requirements.txt
```

## Usage

### Run the static analyzer
```bash
python secure_code_analyzer.py vulnerable_app.py
```

Example output:
```
Security Scan Report: vulnerable_app.py
============================================================
[Line 28] SQL string concat
   -> Possible SQL Injection (CWE-89).

[Line 47] hashlib.md5
   -> MD5 is broken - don't use for passwords (CWE-327).

[Line 56] os.popen
   -> Possible OS command injection (CWE-78).

Total findings: 3
```

### Cross-check with Bandit (industry-standard scanner)
```bash
pip install bandit
bandit -r vulnerable_app.py
```

### Run the vulnerable app (sandbox/learning only)
```bash
python vulnerable_app.py
```
> ⚠️ Do not deploy `vulnerable_app.py` to any publicly reachable environment. It exists purely for review/demonstration purposes.

### Run the secure version
```bash
python secure_app.py
```

## Key Fixes Applied

- Parameterized SQL queries instead of string concatenation
- Output escaping with Jinja2 to prevent XSS
- Passwords hashed with salted PBKDF2 (`werkzeug.security`)
- Command execution replaced with `subprocess.run(shell=False)` + strict input allowlisting
- Secret key loaded from an environment variable instead of hardcoded
- Debug mode disabled and bind restricted to localhost

## Project Structure

```
CodeAlpha_SecureCodingReview/
├── vulnerable_app.py        # Intentionally insecure sample app
├── secure_app.py             # Remediated version
├── secure_code_analyzer.py   # Custom static analyzer
├── REVIEW.md                 # Detailed findings & recommendations
├── requirements.txt
└── README.md
```

## Author

Muhammad Hassan Ali — Computer Engineering, NUST College of E&ME
CodeAlpha Cybersecurity Internship
