# SecGate CLI - Automated Secret & Config Security Auditor

A lightweight DevSecOps CLI tool and GitHub Actions security gate that detects hardcoded credentials, high-entropy tokens (via Shannon Entropy), and Dockerfile misconfigurations before code reaches production.

## Features
- **Signature-Based Secret Detection:** Detects AWS keys, Google API keys, GitHub PATs, Private Keys, and JWTs.
- **Shannon Entropy Engine:** Catches unknown high-randomness tokens and API secrets.
- **Configuration Linting:** Blocks accidental `.env` commits and flags insecure `Dockerfile` setups (e.g., running as `root` or using `:latest` tags).
- **CI/CD Ready:** Returns exit code `1` on `HIGH` or `CRITICAL` findings to automatically block unsafe builds.

## Usage

    pip install -r requirements.txt
    python3 -m secgate.cli .
