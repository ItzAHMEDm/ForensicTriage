# ForensicTriage

A lightweight, read-only digital forensics evidence triage CLI inspired by ISO 17025 chain-of-custody workflows.

## Features
- **Cryptographic Integrity:** Computes **SHA-256** and **MD5** digests plus UTC MAC timestamps without modifying evidence files.
- **Magic-Byte Anomaly Detection:** Compares file headers (PDF, PNG, JPEG, ZIP/DOCX, PE/EXE, ELF, SQLite) against extensions to flag disguised files.
- **IOC Extraction:** Scans text/log artifacts for IPv4 addresses, URLs, emails, and suspicious command indicators.
- **Tamper-Evident Reports:** Writes `manifest.json`, `manifest_sha256.txt`, and `triage_report.html`.

## Quick Start
```bash
python forensic_triage.py sample_evidence --case CASE-001 --examiner "Ahmed Muhammad" --out triage_output
pytest -v
```

*Built by Ahmed Muhammad (`BSc Cyber Security & Digital Forensics`).*
