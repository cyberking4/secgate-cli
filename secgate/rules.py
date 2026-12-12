import re

SECRET_PATTERNS = {
    "AWS Access Key ID": r"AKIA[0-9A-Z]{16}",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "GitHub Personal Access Token": r"ghp_[0-9a-zA-Z]{36}",
    "Private Key Block": r"-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----",
    "JWT Token": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "Hardcoded Secret/Password": r"(?i)(password|passwd|secret|api_key|apikey|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]"
}

def scan_line_for_secrets(line: str) -> list[tuple[str, str]]:
    findings = []
    for rule_name, pattern in SECRET_PATTERNS.items():
        if re.findall(pattern, line):
            findings.append((rule_name, "CRITICAL"))
    return findings
