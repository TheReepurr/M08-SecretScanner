import argparse
import logging
import os
import re
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    filename="secret_scanner.log",
    filemode="w"
)

# Minimum 5 patterns from odomojuli/regextokens (GitHub, Google, Slack, Stripe, SendGrid, Shopify, npm)
SECRET_PATTERNS = {
    "GitHub PAT": re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
    "GitHub Fine-Grained PAT": re.compile(r"\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b"),
    "Google API Key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "Slack Token": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    "Stripe Live Secret Key": re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b"),
    "SendGrid API Key": re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
    "npm Token": re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),

    # Generic patterns (allowed by assignment)
    "Password Assignment": re.compile(r"(?i)(password|pwd)\s*[:=]\s*['\"].+['\"]"),
    "Generic Token": re.compile(r"(?i)(token|secret)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"),
}


def scan_file(filepath: Path):
    findings = []

    try:
        with filepath.open("r", errors="ignore") as f:
            for line_num, line in enumerate(f, start=1):
                for name, pattern in SECRET_PATTERNS.items():
                    match = pattern.search(line)
                    if match:
                        findings.append({
                            "file": str(filepath),
                            "line": line_num,
                            "type": name,
                            "match": match.group().strip()
                        })
    except Exception as e:
        logging.error(f"Error reading file {filepath}: {e}")

    return findings


def scan_directory(directory: Path):
    all_findings = []
    for root, _, files in os.walk(directory):
        for file in files:
            full_path = Path(root) / file
            all_findings.extend(scan_file(full_path))
    return all_findings


def main():
    parser = argparse.ArgumentParser(
        description="Scan files or directories for hardcoded secrets."
    )
    parser.add_argument("path", help="File or directory to scan")

    args = parser.parse_args()
    target = Path(args.path)

    logging.info(f"Starting scan on: {target}")

    if target.is_file():
        findings = scan_file(target)
    elif target.is_dir():
        findings = scan_directory(target)
    else:
        print("Invalid path.")
        return

    print("\n=== Secret Scan Report ===\n")

    if not findings:
        print("No secrets found.")
        return

    for item in findings:
        print(f"[{item['type']}] {item['file']} (line {item['line']}): {item['match']}")

    print(f"\nTotal findings: {len(findings)}")


if __name__ == "__main__":
    main()
