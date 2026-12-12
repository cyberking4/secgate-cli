import os

FORBIDDEN_FILES = {".env", ".env.local", ".env.production", "id_rsa", "credentials.json"}

def audit_file_security(filepath: str) -> list[dict]:
    issues = []
    filename = os.path.basename(filepath)

    if filename in FORBIDDEN_FILES:
        issues.append({
            "file": filepath,
            "line": 0,
            "rule": f"Sensitive File Committed ({filename})",
            "severity": "CRITICAL"
        })

    if filename == "Dockerfile" or filename.endswith(".dockerfile"):
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        has_non_root_user = False
        for idx, line in enumerate(lines, start=1):
            clean = line.strip()
            if clean.startswith("USER ") and "root" not in clean.lower():
                has_non_root_user = True
            if clean.startswith("FROM ") and ":latest" in clean:
                issues.append({
                    "file": filepath,
                    "line": idx,
                    "rule": "Unpinned Base Image (:latest tag used)",
                    "severity": "MEDIUM"
                })
        if not has_non_root_user:
            issues.append({
                "file": filepath,
                "line": len(lines),
                "rule": "Container Runs as Root (Missing non-root USER instruction)",
                "severity": "HIGH"
            })

    return issues
