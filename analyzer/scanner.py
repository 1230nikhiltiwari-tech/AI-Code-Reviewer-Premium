import os
from .rules import RULES


SUPPORTED_EXTENSIONS = {
    ".py": "python",
    ".java": "java"
}


def scan_file(file_path):
    findings = []

    extension = os.path.splitext(file_path)[1].lower()
    language = SUPPORTED_EXTENSIONS.get(extension)

    if not language:
        return findings

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as file:
            lines = file.readlines()
    except Exception as e:
        return [{
            "file": file_path,
            "line": 0,
            "severity": "ERROR",
            "rule": "SYSTEM",
            "title": "Could not read file",
            "message": str(e)
        }]

    for line_number, line in enumerate(lines, start=1):

        for rule in RULES:

            if rule["language"] != language:
                continue

            if rule["pattern"] in line:
                findings.append({
                    "file": file_path,
                    "line": line_number,
                    "severity": rule["severity"],
                    "rule": rule["id"],
                    "title": rule["title"],
                    "message": rule["message"],
                    "code": line.strip()
                })

    return findings


def scan_repository(repo_path):
    findings = []

    for root, dirs, files in os.walk(repo_path):

        # Ignore unnecessary directories
        dirs[:] = [
            d for d in dirs
            if d not in {
                ".git",
                "venv",
                "__pycache__",
                "node_modules"
            }
        ]

        for filename in files:

            extension = os.path.splitext(filename)[1].lower()

            if extension not in SUPPORTED_EXTENSIONS:
                continue

            full_path = os.path.join(root, filename)

            findings.extend(scan_file(full_path))

    return findings


def generate_summary(findings):

    summary = {
        "total_issues": len(findings),
        "high": 0,
        "medium": 0,
        "low": 0
    }

    for finding in findings:

        severity = finding["severity"].lower()

        if severity in summary:
            summary[severity] += 1

    return summary