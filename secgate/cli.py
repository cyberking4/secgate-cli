import os
import sys
import argparse
from rich.console import Console
from rich.table import Table
from secgate.rules import scan_line_for_secrets
from secgate.entropy import find_high_entropy_strings
from secgate.config_audit import audit_file_security

console = Console()
IGNORE_DIRS = {".git", "venv", ".venv", "node_modules", "__pycache__"}

def scan_directory(target_dir: str) -> list[dict]:
    all_findings = []
    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
        for file in files:
            filepath = os.path.join(root, file)
            all_findings.extend(audit_file_security(filepath))
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    for line_num, line in enumerate(f, start=1):
                        for rule_name, severity in scan_line_for_secrets(line):
                            all_findings.append({
                                "file": filepath,
                                "line": line_num,
                                "rule": rule_name,
                                "severity": severity
                            })
                        for token in find_high_entropy_strings(line):
                            all_findings.append({
                                "file": filepath,
                                "line": line_num,
                                "rule": f"High-Entropy String ({token[:8]}...)",
                                "severity": "HIGH"
                            })
            except Exception:
                continue
    return all_findings

def main():
    parser = argparse.ArgumentParser(description="SecGate - CI/CD & Pre-Commit Security Auditor")
    parser.add_argument("path", nargs="?", default=".", help="Directory path to scan")
    args = parser.parse_args()

    console.print(f"[bold cyan]Scanning repository:[/bold cyan] {os.path.abspath(args.path)}\n")
    findings = scan_directory(args.path)

    if not findings:
        console.print("[bold green]PASS: No secrets or critical misconfigurations found.[/bold green]")
        sys.exit(0)

    table = Table(title="SecGate Security Audit Report", show_lines=True)
    table.add_column("Severity", style="bold")
    table.add_column("Rule / Finding")
    table.add_column("File")
    table.add_column("Line", justify="right")

    block_pipeline = False
    for item in findings:
        sev = item["severity"]
        color = "red" if sev in ("CRITICAL", "HIGH") else "yellow"
        if sev in ("CRITICAL", "HIGH"):
            block_pipeline = True
        table.add_row(f"[{color}]{sev}[/{color}]", item["rule"], item["file"], str(item["line"]))

    console.print(table)

    if block_pipeline:
        console.print("\n[bold red]FAIL: Blocking commit/pipeline due to HIGH/CRITICAL findings.[/bold red]")
        sys.exit(1)
    sys.exit(0)

if __name__ == "__main__":
    main()
