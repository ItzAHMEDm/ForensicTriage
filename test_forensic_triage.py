"""Unit tests for ForensicTriage evidence hashing, anomaly detection, and IOC extraction."""

from pathlib import Path

from forensic_triage import triage_directory, write_reports


def test_triage_hashing_mismatch_and_readonly(tmp_path: Path) -> None:
    ev = tmp_path / "evidence"
    ev.mkdir()
    log = ev / "auth.log"
    log.write_text(
        "Failed password from 203.0.113.5 calling http://bad.example/payload.sh contact sec@example.com",
        encoding="utf-8",
    )
    fake = ev / "notes.txt"
    fake.write_bytes(b"%PDF-1.4\n%test\n")

    before_mtime = log.stat().st_mtime_ns
    report = triage_directory(ev, case_id="TEST-42", examiner="Ahmed Muhammad")
    assert report["total_files"] == 2
    assert len(report["extension_anomalies"]) == 1
    assert report["extension_anomalies"][0]["file"] == "notes.txt"
    assert "203.0.113.5" in report["summary_iocs"]["ipv4"]
    assert "http://bad.example/payload.sh" in report["summary_iocs"]["urls"]
    assert "sec@example.com" in report["summary_iocs"]["emails"]
    assert log.stat().st_mtime_ns == before_mtime

    j, s, h = write_reports(report, tmp_path / "out")
    assert j.exists() and s.exists() and h.exists()
    assert "TEST-42" in h.read_text(encoding="utf-8")
