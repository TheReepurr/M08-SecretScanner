# Secret Scanner – Final Project

This project is a Python-based command‑line tool that scans files or entire directories for hardcoded secrets. It detects common API keys, tokens, passwords, and private key formats using regular expressions.

The tool is designed to help identify accidental credential exposure in source code or configuration files.

---

## Features

- Accepts a **file or directory** as input
- Uses **regex patterns** to detect secrets
- Includes **at least 5 patterns** from the public `odomojuli/regextokens` repository
- Outputs:
  - Filename
  - Line number
  - Type of secret
  - Matched string
- Logs activity to `secret_scanner.log`
- Simple CLI interface using `argparse`

---

## Secret Patterns Included

This scanner includes **7 patterns directly inspired by the regextokens GitHub repository**, including:

- GitHub Personal Access Token (`ghp_...`)
- GitHub Fine‑Grained PAT (`github_pat_...`)
- Google API Key (`AIza...`)
- Slack Token (`xoxb-`, `xoxp-`, etc.)
- Stripe Live Secret Key (`sk_live_...`)
- SendGrid API Key (`SG.xxxxx.yyyyy`)
- npm Token (`npm_...`)

Additional generic patterns detect:

- Password assignments
- Generic API/secret tokens

---

## How It Works

1. The script walks through a file or directory.
2. Each line is checked against all regex patterns.
3. When a match is found, it is added to the report.
4. A summary is printed to the console.
5. All activity is logged to `secret_scanner.log`.

---

## Usage

### Scan a single file
python3 secret_scanner.py path/to/file.py

### Scan a directory
python3 secret_scanner.py path/to/project/

### Example output
=== Secret Scan Report ===

[GitHub PAT] src/app.py (line 42): ghp_abcd1234abcd1234abcd1234abcd1234abcd
[Google API Key] config.js (line 10): AIzaSyAEXAMPLEKEY1234567890abcd12345

Total findings: 2

---

## Logging

A log file named `secret_scanner.log` is created automatically.  
It records:

- Start and end of scans
- Files scanned
- Errors reading files
- Number of findings

---

## Requirements

- Python 3.8+
- No external libraries required

---

## Notes

This tool is for educational purposes and demonstrates:

- Regex‑based secret detection
- CLI design with `argparse`
- Logging best practices
- File and directory traversal
