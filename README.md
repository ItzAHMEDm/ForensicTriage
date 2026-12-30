# ForensicTriage

[![CI](https://github.com/ItzAHMEDm/ForensicTriage/actions/workflows/ci.yml/badge.svg)](https://github.com/ItzAHMEDm/ForensicTriage/actions/workflows/ci.yml)

A zero-dependency, read-only digital forensics evidence triage CLI written in Python and inspired by ISO 17025 chain-of-custody workflows.

## Key Features
- **Read-Only Cryptographic Integrity:** Streams files in 64 KB chunks (memory-safe for large artefacts) to compute **SHA-256**, **SHA-1**, and **MD5** digests alongside UTC MAC (`mtime`, `atime`, `ctime`) timestamps without altering evidence files.
- **Validated Magic-Byte Anomaly Detection:** Inspects file headers (PDF, PNG, JPEG, ZIP/Office, Linux ELF, SQLite, and Windows PE validated via `e_lfanew` -> `PE\0\0`) against file extensions to flag disguised files without false positives on plain text.
- **IOC Extraction:** Scans readable text/log artefacts (up to 2 MB) for IPv4 addresses, URLs, email addresses, and suspicious shell/command indicators.
- **Tamper-Evident Reports & Re-Verification:** Writes `manifest.json`, a `manifest_sha256.txt` seal hash, and `triage_report.html`, with `--verify manifest.json` chain-of-custody re-verification returning a non-zero exit code on tampering or missing files.

## Quick Start
Requires Python 3.11+ (standard library only; `pytest` for running unit tests).

```bash
# Run read-only evidence triage
python forensic_triage.py sample_evidence --case CASE-001 --examiner "Muhammad Ahmed" --out triage_output

# Re-verify chain-of-custody integrity against the sealed manifest
python forensic_triage.py sample_evidence --verify triage_output/manifest.json

# Run unit tests
pytest -v
```

## Example Output (Sample Dataset)
Running against `sample_evidence/` detects `disguised_file.txt` (a PDF masquerading as `.txt`) and extracts IOCs from `auth_sample.log`:

```json
{
  "case_id": "CASE-001",
  "total_files": 2,
  "extension_anomalies": [
    {
      "file": "disguised_file.txt",
      "extension": ".txt",
      "detected_type": "PDF Document",
      "reason": "Extension '.txt' mismatches magic signature 'PDF Document'."
    }
  ],
  "summary_iocs": {
    "ipv4": ["185.220.101.44", "198.51.100.77"],
    "urls": ["http://malicious-example.test/stage2.sh"],
    "emails": ["ops@example.test"],
    "suspicious_hits": ["bash -i", "failed password"]
  }
}
```

Re-verification (`--verify`) output:

```json
{
  "ok": true,
  "verified": 2,
  "tampered": [],
  "missing": []
}
```

## Repository Structure
- `forensic_triage.py` — Core CLI, streaming hasher, magic-byte validator, IOC extractor, and HTML/JSON reporter.
- `test_forensic_triage.py` — `pytest` unit tests covering read-only `mtime` preservation, disguised extensions, PE validation, and tamper detection.
- `sample_evidence/` — Synthetic sample artefacts for offline testing.
- `.github/workflows/ci.yml` — Automated CI running `pytest` across Python 3.11 and 3.12.

## License & Scope
Released under the [MIT License](LICENSE). Tested exclusively on synthetic lab artefacts in isolated environments.

Built by **Muhammad Ahmed** — BSc (Hons) Cyber Security & Digital Forensics, Leeds Beckett University ([ahmedmuhammad.me](https://ahmedmuhammad.me)).
