#!/usr/bin/env python3
from __future__ import annotations
import io, json, subprocess, sys, tempfile, unittest, zipfile
from pathlib import Path
import make_test_zip, zip_deep_audit

class ZipDeepAuditTests(unittest.TestCase):
    def test_nested_archive_blocks_and_warns_as_expected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            archive = tmp / "test_nested_audit.zip"
            report_path = tmp / "blocked_report.json"
            make_test_zip.build_test_zip(archive)
            rep = zip_deep_audit.audit_archive(archive, zip_deep_audit.AuditLimits(max_depth=5, scan_gzip_tar=True))
            self.assertTrue(rep.blocked)
            by_sev = {"BLOCK": set(), "WARN": set(), "UNREADABLE": set()}
            for f in rep.findings:
                by_sev.setdefault(f.severity, set()).add(f.code)
            self.assertFalse({"ZIP_SLIP_DOTDOT", "SYMLINK_ENTRY", "TAR_LINK_ENTRY"} - by_sev["BLOCK"])
            self.assertFalse({"MISNAMED_ZIP_MAGIC", "NESTED_GZIP_DETECTED"} - by_sev["WARN"])
            self.assertGreaterEqual(len(rep.duplicate_basenames.get("SKILL.md", [])), 2)
            proc = subprocess.run([sys.executable, str(Path(zip_deep_audit.__file__).resolve()), str(archive), "--scan-gzip-tar", "--json-out", str(report_path)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 2)
            self.assertTrue(json.loads(report_path.read_text(encoding="utf-8")).get("blocked"))

    def test_clean_project_zip_passes_without_blocks_or_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            archive = tmp / "clean.zip"
            report_path = tmp / "clean.json"
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("src/app.py", "print(1)\n")
            rep = zip_deep_audit.audit_archive(archive, zip_deep_audit.AuditLimits(max_depth=5, scan_gzip_tar=True))
            self.assertFalse(rep.blocked)
            self.assertEqual(rep.duplicate_basenames, {})
            proc = subprocess.run([sys.executable, str(Path(zip_deep_audit.__file__).resolve()), str(archive), "--json-out", str(report_path)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0)

    def test_unreadable_entries_reported_for_max_depth_and_corrupt_zip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            l2 = io.BytesIO()
            with zipfile.ZipFile(l2, "w") as zf: zf.writestr("a.txt", "x")
            l1 = io.BytesIO()
            with zipfile.ZipFile(l1, "w") as zf: zf.writestr("b.zip", l2.getvalue())
            deep = tmp / "deep.zip"
            with zipfile.ZipFile(deep, "w") as zf: zf.writestr("c.zip", l1.getvalue())
            rep = zip_deep_audit.audit_archive(deep, zip_deep_audit.AuditLimits(max_depth=1))
            self.assertIn("MAX_DEPTH_EXCEEDED", {f.code for f in rep.findings if f.severity == "UNREADABLE"})
            corrupt = tmp / "corrupt.zip"
            corrupt.write_bytes(b"PK\x03\x04bad")
            crep = zip_deep_audit.audit_archive(corrupt, zip_deep_audit.AuditLimits(max_depth=5))
            self.assertIn("BAD_ZIP_CONTAINER", {f.code for f in crep.findings if f.severity == "UNREADABLE"})

    def test_encrypted_entry_reported_as_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            archive = Path(td) / "enc.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("secret.txt", b"x")
            raw = bytearray(archive.read_bytes())
            # Central Directory Header (PK\x01\x02): General Purpose Bit Flag liegt bei +8
            cd_pos = raw.find(b"PK\x01\x02")
            self.assertNotEqual(cd_pos, -1, "Central Directory Header nicht gefunden")
            raw[cd_pos + 8] |= 0x01
            archive.write_bytes(bytes(raw))
            rep = zip_deep_audit.audit_archive(archive, zip_deep_audit.AuditLimits(max_depth=5))
            self.assertIn("ENCRYPTED_ENTRY", {f.code for f in rep.findings if f.severity == "UNREADABLE"})

    def test_compression_ratio_bomb_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            archive = Path(td) / "bomb.zip"
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
                zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))
            rep = zip_deep_audit.audit_archive(archive, zip_deep_audit.AuditLimits(max_depth=5, max_ratio=50.0))
            self.assertTrue(rep.blocked)
            self.assertIn("COMPRESSION_RATIO_BOMB", {f.code for f in rep.findings if f.severity == "BLOCK"})

if __name__ == "__main__":
    unittest.main(verbosity=2)
