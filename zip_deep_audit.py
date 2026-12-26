#!/usr/bin/env python3
from __future__ import annotations
import argparse, gzip, io, json, posixpath, stat, sys, tarfile, zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ZIP_MAGIC_PREFIXES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
GZIP_MAGIC = b"\x1f\x8b\x08"
TAR_USTAR_OFFSET = 257
TAR_USTAR_MAGICS = (b"ustar\x00", b"ustar ")

@dataclass
class AuditLimits:
    max_depth: int = 5
    max_entries_per_archive: int = 10_000
    max_total_entries: int = 50_000
    max_uncompressed_bytes: int = 2 * 1024**3
    max_nested_zip_bytes: int = 256 * 1024**2
    max_nested_archive_bytes: int = 256 * 1024**2
    max_ratio: float = 100.0
    min_ratio_check_bytes: int = 1024 * 1024
    scan_gzip_tar: bool = False

@dataclass
class Finding:
    severity: str
    code: str
    chain: str
    message: str

@dataclass
class AuditReport:
    target: str
    magic_valid: bool
    detected_header_hex: str
    total_entries_scanned: int = 0
    total_uncompressed_bytes: int = 0
    nested_archives_found: int = 0
    duplicate_basenames: dict[str, list[str]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    entries: list[dict[str, Any]] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return any(f.severity == "BLOCK" for f in self.findings)

def read_header_hex(data: bytes | Path, length: int = 8) -> tuple[bytes, str]:
    header = Path(data).read_bytes()[:length] if isinstance(data, Path) else data[:length]
    return header, header.hex(" ").upper()

def is_zip_magic(header: bytes) -> bool:
    return any(header.startswith(p) for p in ZIP_MAGIC_PREFIXES)

def is_gzip_magic(header: bytes) -> bool:
    return header.startswith(GZIP_MAGIC)

def is_tar_magic(header: bytes) -> bool:
    return len(header) >= TAR_USTAR_OFFSET + 6 and header[TAR_USTAR_OFFSET:TAR_USTAR_OFFSET+6] in TAR_USTAR_MAGICS

def is_symlink_info(info: zipfile.ZipInfo) -> bool:
    return stat.S_IFMT(info.external_attr >> 16) == stat.S_IFLNK

def is_encrypted_info(info: zipfile.ZipInfo) -> bool:
    return bool(info.flag_bits & 0x1)

def check_path_safety(name: str) -> list[tuple[str, str]]:
    issues: list[tuple[str, str]] = []
    if not name:
        return [("BLOCK", "EMPTY_PATH")]
    if "\\" in name:
        issues.append(("WARN", "BACKSLASH_PATH"))
    norm = name.replace("\\", "/")
    if norm.startswith("/") or norm.startswith("~"):
        issues.append(("BLOCK", "ABSOLUTE_PATH"))
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
        issues.append(("BLOCK", "DRIVE_PATH"))
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if ".." in parts:
        issues.append(("BLOCK", "ZIP_SLIP_DOTDOT"))
    cleaned = posixpath.normpath(norm)
    if cleaned == ".." or cleaned.startswith("../"):
        issues.append(("BLOCK", "ZIP_SLIP_NORM"))
    return issues

def scan_tar_stream(stream: io.IOBase, chain: str, depth: int, limits: AuditLimits, report: AuditReport, basename_index: dict[str, list[str]]) -> None:
    if depth > limits.max_depth:
        report.findings.append(Finding("UNREADABLE", "MAX_DEPTH_EXCEEDED", chain, f"Tiefe {depth} > {limits.max_depth}."))
        return
    try:
        tf = tarfile.open(fileobj=stream, mode="r:*")
    except (tarfile.TarError, EOFError, OSError) as exc:
        report.findings.append(Finding("UNREADABLE", "BAD_TAR_CONTAINER", chain, str(exc)))
        return
    with tf:
        for member in tf.getmembers():
            report.total_entries_scanned += 1
            entry_chain = f"{chain}!{member.name}"
            for sev, code in check_path_safety(member.name):
                report.findings.append(Finding(sev, code, entry_chain, member.name))
            if member.issym() or member.islnk():
                report.findings.append(Finding("BLOCK", "TAR_LINK_ENTRY", entry_chain, member.linkname))
            if member.isfile():
                base = posixpath.basename(member.name.replace("\\", "/"))
                if base:
                    basename_index.setdefault(base, []).append(entry_chain)

def scan_zip_stream(stream: io.IOBase, chain: str, depth: int, limits: AuditLimits, report: AuditReport, basename_index: dict[str, list[str]]) -> None:
    if depth > limits.max_depth:
        report.findings.append(Finding("UNREADABLE", "MAX_DEPTH_EXCEEDED", chain, f"Tiefe {depth} > {limits.max_depth}."))
        return
    try:
        zf = zipfile.ZipFile(stream, mode="r")
    except (zipfile.BadZipFile, OSError, EOFError) as exc:
        report.findings.append(Finding("UNREADABLE", "BAD_ZIP_CONTAINER", chain, str(exc)))
        return
    with zf:
        for info in zf.infolist():
            report.total_entries_scanned += 1
            entry_chain = f"{chain}!{info.filename}"
            is_dir = info.is_dir()
            symlink = is_symlink_info(info)
            encrypted = is_encrypted_info(info)
            for sev, code in check_path_safety(info.filename):
                report.findings.append(Finding(sev, code, entry_chain, info.filename))
            if symlink:
                report.findings.append(Finding("BLOCK", "SYMLINK_ENTRY", entry_chain, "Symlink im Archiv."))
            uncompressed = max(0, int(info.file_size))
            compressed = max(0, int(info.compress_size))
            report.total_uncompressed_bytes += uncompressed
            ratio = (uncompressed / compressed) if compressed > 0 else float(uncompressed > 0)
            if uncompressed >= limits.min_ratio_check_bytes and ratio > limits.max_ratio:
                report.findings.append(Finding("BLOCK", "COMPRESSION_RATIO_BOMB", entry_chain, f"{ratio:.1f}x"))
            if not is_dir and not symlink:
                base = posixpath.basename(info.filename.replace("\\", "/"))
                if base:
                    basename_index.setdefault(base, []).append(entry_chain)
            rec = {"chain": entry_chain, "depth": depth, "is_dir": is_dir, "symlink": symlink, "encrypted": encrypted, "compress_size": compressed, "file_size": uncompressed, "status": "OK"}
            if encrypted:
                rec["status"] = "UNREADABLE_ENCRYPTED"
                report.findings.append(Finding("UNREADABLE", "ENCRYPTED_ENTRY", entry_chain, "Verschlüsselt."))
                report.entries.append(rec)
                continue
            header = b""
            if not is_dir and not symlink and uncompressed >= 4:
                try:
                    with zf.open(info, "r") as s:
                        header = s.read(TAR_USTAR_OFFSET + 6)
                except (zipfile.BadZipFile, RuntimeError, OSError, EOFError):
                    report.entries.append(rec)
                    continue
            if is_zip_magic(header):
                if not info.filename.lower().endswith(".zip"):
                    report.findings.append(Finding("WARN", "MISNAMED_ZIP_MAGIC", entry_chain, "ZIP ohne .zip."))
                nested_bytes = zf.read(info)
                report.nested_archives_found += 1
                rec["status"] = "NESTED_ZIP_SCANNED"
                report.entries.append(rec)
                scan_zip_stream(io.BytesIO(nested_bytes), entry_chain, depth + 1, limits, report, basename_index)
                continue
            if is_gzip_magic(header) or is_tar_magic(header):
                kind = "GZIP" if is_gzip_magic(header) else "TAR"
                report.findings.append(Finding("WARN", f"NESTED_{kind}_DETECTED", entry_chain, kind))
                if limits.scan_gzip_tar:
                    raw = zf.read(info)
                    report.nested_archives_found += 1
                    if is_gzip_magic(header):
                        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as gz:
                            dec = gz.read(limits.max_nested_archive_bytes + 1)
                        if is_tar_magic(dec):
                            scan_tar_stream(io.BytesIO(dec), f"{entry_chain}!tar", depth + 1, limits, report, basename_index)
                    else:
                        scan_tar_stream(io.BytesIO(raw), entry_chain, depth + 1, limits, report, basename_index)
            report.entries.append(rec)

def audit_archive(path: Path, limits: AuditLimits) -> AuditReport:
    header, header_hex = read_header_hex(path)
    magic_ok = is_zip_magic(header)
    report = AuditReport(target=str(path), magic_valid=magic_ok, detected_header_hex=header_hex)
    if not path.exists() or not path.is_file():
        report.findings.append(Finding("BLOCK", "FILE_NOT_FOUND", str(path), "Fehlt."))
        return report
    if not magic_ok:
        report.findings.append(Finding("BLOCK", "INVALID_ZIP_MAGIC", str(path), header_hex))
        return report
    basename_index: dict[str, list[str]] = {}
    with path.open("rb") as fh:
        scan_zip_stream(fh, path.name, 0, limits, report, basename_index)
    report.duplicate_basenames = {k: v for k, v in basename_index.items() if len(v) > 1}
    return report

def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("archive", type=Path)
    p.add_argument("--max-depth", type=int, default=5)
    p.add_argument("--max-total-bytes", type=int, default=2 * 1024**3)
    p.add_argument("--max-nested-archive-bytes", type=int, default=256 * 1024**2)
    p.add_argument("--scan-gzip-tar", action="store_true")
    p.add_argument("--json-out", type=Path, default=None)
    args = p.parse_args()
    limits = AuditLimits(max_depth=args.max_depth, max_uncompressed_bytes=args.max_total_bytes, max_nested_archive_bytes=args.max_nested_archive_bytes, scan_gzip_tar=args.scan_gzip_tar)
    report = audit_archive(args.archive, limits)
    counts = {s: sum(1 for f in report.findings if f.severity == s) for s in ("BLOCK", "WARN", "UNREADABLE")}
    print(f"Ziel: {report.target} | Status: {'BLOCKIERT' if report.blocked else 'FREIGEGEBEN'} | BLOCK={counts['BLOCK']} WARN={counts['WARN']} UNREADABLE={counts['UNREADABLE']}")
    if args.json_out:
        args.json_out.write_text(json.dumps({"target": report.target, "blocked": report.blocked, "severity_counts": counts, "duplicate_basenames": report.duplicate_basenames, "findings": [f.__dict__ for f in report.findings]}, indent=2, ensure_ascii=False), encoding="utf-8")
    return 2 if report.blocked else 0

if __name__ == "__main__":
    sys.exit(main())
