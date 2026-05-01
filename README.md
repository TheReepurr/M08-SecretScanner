# Python Hardcoded Secret Scanner

This project is a Python-based command-line tool that scans a file or directory for common hardcoded secret patterns such as API keys, passwords, tokens, and private keys.

It uses regular expressions to search source code and configuration files for strings that look like secrets. The output report includes the filename, line number, secret type, and matched string. By default, the console output masks the full secret to avoid exposing sensitive data during review.

## Features

- Accepts either a single file path or a directory path.
- Recursively scans directories.
- Uses regex patterns for common secret formats.
- Reports filename, line number, matched string, and secret type.
- Includes logging through Python's `logging` module.
- Provides a clear command-line interface using `argparse`.
- Can optionally write findings to a CSV file.
- Returns exit code `1` when findings are discovered, which is useful for CI/CD pipelines.

## Detection Logic

The scanner defines a list of named regex patterns in `SECRET_PATTERNS`. Each line of each scanned text file is checked against every pattern. When a regex matches, the scanner records:

- File path
- Line number
- Pattern name
- Matched string
- Line preview

The patterns are based on common token formats and the public `odomojuli/regextokens` reference list. The project includes more than the minimum five required patterns. Examples include:

| Pattern Name | Regex Purpose |
|---|---|
| GitHub Personal Access Token | Detects classic GitHub PATs beginning with `ghp_` |
| GitHub Fine-Grained PAT | Detects fine-grained GitHub PATs beginning with `github_pat_` |
| Google API Key | Detects Google keys beginning with `AIza` |
| Slack Token | Detects Slack OAuth-style tokens beginning with `xox...` |
| Stripe Live Secret Key | Detects live Stripe keys beginning with `sk_live_` |
| SendGrid API Key | Detects SendGrid keys beginning with `SG.` |
| Shopify Token | Detects Shopify access token prefixes such as `shpat_` |
| npm Access Token | Detects npm tokens beginning with `npm_` |
| Private Key Block | Detects PEM private key headers |
| Generic Password Assignment | Detects suspicious password assignments such as `password = "..."` |
| Generic API/Secret Token Assignment | Detects suspicious token or API key assignments |

## Why Regex Scanning Helps

Hardcoded secrets are dangerous because attackers can use them to access APIs, cloud accounts, databases, or private systems. Regex scanning does not prove a value is active or valid, but it helps identify strings that should be reviewed and removed from source code.

## Installation

This tool only uses the Python standard library. No external packages are required.

Recommended Python version:

```bash
python --version
```

Use Python 3.9 or newer.

## Usage

Scan a single file:

```bash
python secret_scanner.py path/to/file.py
```

Scan a directory recursively:

```bash
python secret_scanner.py path/to/project
```

Write findings to a CSV report:

```bash
python secret_scanner.py path/to/project --output findings.csv
```

Show the full matching line in the console output:

```bash
python secret_scanner.py path/to/project --show-full-line
```

Scan every file type instead of only common source/config files:

```bash
python secret_scanner.py path/to/project --include-all-files
```

Use debug logging:

```bash
python secret_scanner.py path/to/project --log-level DEBUG
```

## Example Output

```text
INFO: Scanning 4 file(s)
Potential hardcoded secrets found:

File: /example/app/config.py
Line: 3
Type: Google API Key
Match: AIza...abcd
------------------------------------------------------------
Total findings: 1
```

## Example Test File

Create a file named `sample_secrets.txt`:

```text
GOOGLE_API_KEY = "AIza12345678901234567890123456789012345"
password = "SuperSecretPassword123"
-----BEGIN PRIVATE KEY-----
```

Then run:

```bash
python secret_scanner.py sample_secrets.txt --show-full-line
```

## Security Notes and Limitations

- Regex scanning can produce false positives.
- Some generic patterns require context words such as `password`, `token`, `secret`, or `api_key` to reduce false positives.
- The tool masks findings in normal console output, but CSV reports contain the full match for assignment review.
- If a real secret is found, rotate or revoke it immediately and remove it from version control history.
- This project is a learning tool and should not replace full enterprise secret scanning tools.

## Project Files

```text
secret_scanner_project/
├── README.md
└── secret_scanner.py
```
