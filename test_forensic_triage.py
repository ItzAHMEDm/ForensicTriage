"""Unit tests for ForensicTriage evidence hashing, MAC timestamps, PE check, and integrity verification."""

from pathlib import Path

from forensic_triage import detect_magic_type, triage_directory, verify_manifest, write_reports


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
    plain_mz = ev / "mz_notes.txt"
    plain_mz.write_text("MZ initials in plain text should not trigger PE false positive", encoding="utf-8")

    before_mtime = log.stat().st_mtime_ns
    report = triage_directory(ev, case_id="TEST-42", examiner="Muhammad Ahmed")
    assert report["total_files"] == 3
    assert len(report["extension_anomalies"]) == 1
    assert report["extension_anomalies"][0]["file"] == "notes.txt"
    assert "203.0.113.5" in report["summary_iocs"]["ipv4"]
    assert "http://bad.example/payload.sh" in report["summary_iocs"]["urls"]
    assert "sec@example.com" in report["summary_iocs"]["emails"]
    assert log.stat().st_mtime_ns == before_mtime

    art = report["artifacts"][0]
    assert all(k in art for k in ("mtime_utc", "atime_utc", "ctime_utc", "sha256", "sha1", "md5"))

    j, s, h = write_reports(report, tmp_path / "out")
    assert j.exists() and s.exists() and h.exists()
    assert "TEST-42" in h.read_text(encoding="utf-8")

    # Chain-of-custody verification passes before tampering, fails after tampering
    ok_res = verify_manifest(j, ev)
    assert ok_res["ok"] is True and ok_res["verified"] == 3

    fake.write_bytes(b"%PDF-1.4\n%tampered\n")
    bad_res = verify_manifest(j, ev)
    assert bad_res["ok"] is False and "notes.txt" in bad_res["tampered"]


def test_pe_magic_byte_validation() -> None:
    assert detect_magic_type(b"MZ plain text note") is None
    assert detect_magic_type(b"MZ\x90\x00dummy") == ("Windows PE Executable", {".exe", ".dll", ".sys"})
