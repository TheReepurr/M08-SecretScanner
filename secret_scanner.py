#!/usr/bin/env python3
"""
Secret Scanner CLI Tool
Scans a file or directory for common hardcoded secret patterns.
"""

from __future__ import annotations

import argparse
import csv
import logging
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Optional


@dataclass(frozen=True)
class SecretPattern:
    name: str
    regex: re.Pattern[str]
    description: str


@dataclass(frozen=True)
class Finding:
    file: Path
    line_number: int
    pattern_name: str
    matched_string: str
    line_preview: str


# Patterns inspired by public token formats, including odomojuli/regextokens.
# Context-based generic patterns are included for passwords/tokens to reduce false positives.
SECRET_PATTERNS: list[SecretPattern] = [
    SecretPattern(
        "GitHub Personal Access Token",
        re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
        "GitHub classic personal access token format.",
    ),
    SecretPattern(
        "GitHub Fine-Grained PAT",
        re.compile(r"\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b"),
        "GitHub fine-grained personal access token format.",
    ),
    SecretPattern(
        "Google API Key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "Google API keys commonly begin with AIza.",
    ),
    SecretPattern(
        "Slack Token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "Slack OAuth-style token prefix pattern.",
    ),
    SecretPattern(
        "Stripe Live Secret Key",
        re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b"),
        "Stripe live secret keys begin with sk_live_.",
    ),
    SecretPattern(
        "SendGrid API Key",
        re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
        "SendGrid keys use SG plus two dot-delimited token sections.",
    ),
    SecretPattern(
        "Shopify Token",
        re.compile(r"\bshp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}\b"),
        "Shopify token prefixes include shpat, shpca, shppa, and shpss.",
    ),
    SecretPattern(
        "npm Access Token",
        re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
        "npm access tokens can use the npm_ prefix.",
    ),
    SecretPattern(
        "Private Key Block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        "Private key PEM header.",
    ),
    SecretPattern(
        "Generic Password Assignment",
        re.compile(
            r"(?i)\b(password|passwd|pwd)\b\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"
        ),
        "Password-looking variable assignment with quoted value.",
    ),
    SecretPattern(
        "Generic API/Secret Token Assignment",
        re.compile(
            r"(?i)\b(api[_-]?key|secret|token|access[_-]?token)\b\s*[:=]\s*['\"]([^'\"\s]{16,})['\"]"
        ),
        "Secret-looking variable assignment with a long quoted value.",
    ),
]

DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache",
}
DEFAULT_EXTENSIONS = {
    ".py", ".js", ".ts", ".java", ".cs", ".json", ".yaml", ".yml", ".env",
    ".txt", ".md", ".xml", ".html", ".css", ".ini", ".cfg", ".conf", ".properties",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan files or directories for hardcoded API keys, passwords, tokens, and private keys."
    )
    parser.add_argument("path", help="File or directory path to scan")
    parser.add_argument(
        "-o", "--output", help="Optional CSV report output path, for example findings.csv"
    )
    parser.add_argument(
        "--include-all-files",
        action="store_true",
        help="Scan all files instead of only common source/config extensions.",
    )
    parser.add_argument(
        "--show-full-line",
        action="store_true",
        help="Show the full source line in the console report. Default masks surrounding line content.",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging level. Default: INFO",
    )
    return parser


def configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level),
        format="%(levelname)s: %(message)s",
    )


def is_probably_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            sample = fh.read(1024)
        return b"\0" in sample
    except OSError as exc:
        logging.warning("Could not read %s: %s", path, exc)
        return True


def iter_files(target: Path, include_all_files: bool = False) -> Iterator[Path]:
    if target.is_file():
        yield target
        return

    if not target.is_dir():
        raise FileNotFoundError(f"Path does not exist or is not readable: {target}")

    for path in target.rglob("*"):
        if path.is_dir():
            continue
        if any(part in DEFAULT_EXCLUDED_DIRS for part in path.parts):
            continue
        if not include_all_files and path.suffix and path.suffix.lower() not in DEFAULT_EXTENSIONS:
            continue
        if not include_all_files and not path.suffix:
            # Extensionless files can be binary; skip unless explicitly included.
            continue
        yield path


def mask_secret(secret: str, visible: int = 4) -> str:
    if len(secret) <= visible * 2:
        return "*" * len(secret)
    return f"{secret[:visible]}...{secret[-visible:]}"


def scan_line(line: str, path: Path, line_number: int) -> list[Finding]:
    findings: list[Finding] = []
    for pattern in SECRET_PATTERNS:
        for match in pattern.regex.finditer(line):
            matched = match.group(0)
            findings.append(
                Finding(
                    file=path,
                    line_number=line_number,
                    pattern_name=pattern.name,
                    matched_string=matched,
                    line_preview=line.rstrip("\n"),
                )
            )
    return findings


def scan_file(path: Path) -> list[Finding]:
    if is_probably_binary(path):
        logging.debug("Skipping binary file: %s", path)
        return []

    findings: list[Finding] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line_number, line in enumerate(fh, start=1):
                findings.extend(scan_line(line, path, line_number))
    except OSError as exc:
        logging.warning("Could not scan %s: %s", path, exc)
    return findings


def scan_path(target: Path, include_all_files: bool = False) -> list[Finding]:
    all_findings: list[Finding] = []
    files = list(iter_files(target, include_all_files))
    logging.info("Scanning %d file(s)", len(files))
    for file_path in files:
        all_findings.extend(scan_file(file_path))
    return all_findings


def write_csv(findings: Iterable[Finding], output_path: Path) -> None:
    with output_path.open("w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["filename", "line_number", "pattern", "matched_string", "line_preview"])
        for finding in findings:
            writer.writerow([
                str(finding.file),
                finding.line_number,
                finding.pattern_name,
                finding.matched_string,
                finding.line_preview,
            ])


def print_report(findings: list[Finding], show_full_line: bool = False) -> None:
    if not findings:
        print("No potential hardcoded secrets found.")
        return

    print("Potential hardcoded secrets found:\n")
    for finding in findings:
        display_match = finding.matched_string if show_full_line else mask_secret(finding.matched_string)
        print(f"File: {finding.file}")
        print(f"Line: {finding.line_number}")
        print(f"Type: {finding.pattern_name}")
        print(f"Match: {display_match}")
        if show_full_line:
            print(f"Source: {finding.line_preview}")
        print("-" * 60)

    print(f"Total findings: {len(findings)}")


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(args.log_level)

    target = Path(args.path).expanduser().resolve()
    try:
        findings = scan_path(target, include_all_files=args.include_all_files)
    except FileNotFoundError as exc:
        logging.error(str(exc))
        return 2

    print_report(findings, show_full_line=args.show_full_line)

    if args.output:
        output_path = Path(args.output).expanduser().resolve()
        write_csv(findings, output_path)
        logging.info("CSV report written to %s", output_path)

    # Nonzero exit code is useful in CI/CD when secrets are found.
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
