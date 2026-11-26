"""ForensicTriage: Read-only digital forensics evidence hashing, magic-byte anomaly check, and IOC triage CLI."""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAGIC_SIGNATURES: list[tuple[bytes, str, set[str]]] = [
    (b"%PDF-", "PDF Document", {".pdf"}),
    (b"\x89PNG\r\n\x1a\n", "PNG Image", {".png"}),
    (b"\xff\xd8\xff", "JPEG Image", {".jpg", ".jpeg"}),
    (b"PK\x03\x04", "ZIP / Office Archive", {".zip", ".docx", ".xlsx", ".pptx", ".jar"}),
    (b"MZ", "Windows PE Executable", {".exe", ".dll", ".sys"}),
    (b"\x7fELF", "Linux ELF Binary", {"", ".elf", ".so", ".bin"}),
    (b"SQLite format 3\x00", "SQLite Database", {".db", ".sqlite", ".sqlite3"}),
]

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
URL_RE = re.compile(r"https?://[^\s<>'\"`]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SUSPICIOUS_RE = re.compile(
    r"\b(?:powershell|cmd\.exe|wget|curl|nc\s+-e|bash\s+-i|chmod\s+\+x|mimikatz|failed password)\b",
    re.IGNORECASE,
)


def detect_magic_type(header: bytes) -> tuple[str, set[str]] | None:
    for sig, label, expected_exts in MAGIC_SIGNATURES:
        if header.startswith(sig):
            return label, expected_exts
    return None


def hash_file(path: Path) -> tuple[str, str]:
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            sha256.update(chunk)
            md5.update(chunk)
    return sha256.hexdigest(), md5.hexdigest()


def extract_iocs_from_bytes(raw: bytes) -> dict[str, list[str]]:
    text = raw.decode("utf-8", errors="ignore")
    return {
        "ipv4": sorted(set(IPV4_RE.findall(text))),
        "urls": sorted(set(URL_RE.findall(text))),
        "emails": sorted(set(EMAIL_RE.findall(text))),
        "suspicious_hits": sorted(set(m.lower() for m in SUSPICIOUS_RE.findall(text))),
    }


def triage_directory(
    evidence_dir: Path,
    case_id: str = "CASE-001",
    examiner: str = "Examiner",
) -> dict[str, Any]:
    """Perform read-only cryptographic hashing, magic-byte inspection, and IOC extraction."""
    if not evidence_dir.exists() or not evidence_dir.is_dir():
        raise FileNotFoundError(f"Evidence directory not found: {evidence_dir}")

    acquired_utc = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    artifacts: list[dict[str, Any]] = []
    anomalies: list[dict[str, str]] = []
    agg_ips: set[str] = set()
    agg_urls: set[str] = set()
    agg_emails: set[str] = set()
    agg_suspicious: set[str] = set()

    files = sorted(p for p in evidence_dir.rglob("*") if p.is_file())
    for fp in files:
        rel = fp.relative_to(evidence_dir).as_posix()
        stat = fp.stat()
        sha256_hex, md5_hex = hash_file(fp)
        raw = fp.read_bytes()
        magic = detect_magic_type(raw[:32])
        ext = fp.suffix.lower()

        detected_type = magic[0] if magic else "Text / Generic Binary"
        mismatch = False
        if magic is not None and ext not in magic[1]:
            mismatch = True
            anomalies.append(
                {
                    "file": rel,
                    "extension": ext or "(none)",
                    "detected_type": detected_type,
                    "reason": f"Extension '{ext or '(none)'}' mismatches magic signature '{detected_type}'.",
                }
            )

        iocs: dict[str, list[str]] = {"ipv4": [], "urls": [], "emails": [], "suspicious_hits": []}
        if len(raw) <= 2_000_000 and b"\x00" not in raw[:512]:
            iocs = extract_iocs_from_bytes(raw)
            agg_ips.update(iocs["ipv4"])
            agg_urls.update(iocs["urls"])
            agg_emails.update(iocs["emails"])
            agg_suspicious.update(iocs["suspicious_hits"])

        artifacts.append(
            {
                "relative_path": rel,
                "size_bytes": stat.st_size,
                "mtime_utc": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
                "sha256": sha256_hex,
                "md5": md5_hex,
                "detected_type": detected_type,
                "extension_mismatch": mismatch,
                "iocs": iocs,
            }
        )

    return {
        "case_id": case_id,
        "examiner": examiner,
        "evidence_root": str(evidence_dir.resolve()),
        "acquired_utc": acquired_utc,
        "total_files": len(artifacts),
        "extension_anomalies": anomalies,
        "summary_iocs": {
            "ipv4": sorted(agg_ips),
            "urls": sorted(agg_urls),
            "emails": sorted(agg_emails),
            "suspicious_hits": sorted(agg_suspicious),
        },
        "artifacts": artifacts,
    }


def write_reports(report: dict[str, Any], out_dir: Path) -> tuple[Path, Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "manifest.json"
    sha_path = out_dir / "manifest_sha256.txt"
    html_path = out_dir / "triage_report.html"

    json_bytes = json.dumps(report, indent=2).encode("utf-8")
    json_path.write_bytes(json_bytes)
    manifest_hash = hashlib.sha256(json_bytes).hexdigest()
    sha_path.write_text(f"{manifest_hash}  manifest.json\n", encoding="utf-8")

    rows = "\n".join(
        f"<tr><td>{html.escape(a['relative_path'])}</td><td>{a['size_bytes']}</td>"
        f"<td><code>{a['sha256'][:16]}...</code></td><td>{html.escape(a['detected_type'])}</td>"
        f"<td>{'YES' if a['extension_mismatch'] else 'No'}</td></tr>"
        for a in report["artifacts"]
    )
    html_body = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>ForensicTriage — {html.escape(report['case_id'])}</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px}}
table{{width:100%;border-collapse:collapse;margin-top:14px}}th,td{{border:1px solid #334155;padding:8px;text-align:left;font-size:13px}}
th{{background:#1e293b}}.warn{{color:#fbbf24;font-weight:700}}</style></head>
<body><h1>ForensicTriage Chain-of-Custody Report</h1>
<p><strong>Case:</strong> {html.escape(report['case_id'])} | <strong>Examiner:</strong> {html.escape(report['examiner'])} | <strong>Acquired:</strong> {html.escape(report['acquired_utc'])}</p>
<p><strong>Total Files:</strong> {report['total_files']} | <strong>Manifest SHA-256:</strong> <code>{manifest_hash}</code></p>
<p class="warn">Extension Mismatch Anomalies: {len(report['extension_anomalies'])}</p>
<h2>Extracted IOCs</h2>
<pre>{html.escape(json.dumps(report['summary_iocs'], indent=2))}</pre>
<h2>Artifact Integrity Table</h2>
<table><thead><tr><th>Path</th><th>Bytes</th><th>SHA-256 (prefix)</th><th>Detected Type</th><th>Mismatch</th></tr></thead>
<tbody>{rows}</tbody></table></body></html>"""
    html_path.write_text(html_body, encoding="utf-8")
    return json_path, sha_path, html_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Read-only digital forensics evidence triage CLI")
    parser.add_argument("evidence_dir", type=Path)
    parser.add_argument("--case", default="CASE-001")
    parser.add_argument("--examiner", default="Ahmed Muhammad")
    parser.add_argument("--out", type=Path, default=Path("triage_output"))
    args = parser.parse_args()

    report = triage_directory(args.evidence_dir, case_id=args.case, examiner=args.examiner)
    json_path, sha_path, html_path = write_reports(report, args.out)
    print(f"Triaged {report['total_files']} artifacts -> {json_path}, {sha_path}, {html_path}")


if __name__ == "__main__":
    main()
