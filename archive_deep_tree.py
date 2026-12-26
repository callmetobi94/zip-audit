#!/usr/bin/env python3
from __future__ import annotations

import argparse, io, posixpath, stat, tarfile, zipfile
from pathlib import Path

ARCHIVE_SUFFIXES = (".zip", ".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz")

def is_nested_archive(name: str) -> bool:
    lower = name.lower()
    return any(lower.endswith(ext) for ext in ARCHIVE_SUFFIXES)

def zip_is_symlink(info: zipfile.ZipInfo) -> bool:
    return stat.S_IFMT(info.external_attr >> 16) == stat.S_IFLNK

def scan_zip_stream(stream: io.BytesIO, chain: str, depth: int, max_depth: int, budget: list[int]) -> None:
    if depth > max_depth or budget[0] <= 0:
        print(f"{chain}  [STOP: max-depth/budget]")
        return
    budget[0] -= 1
    try:
        with zipfile.ZipFile(stream, "r") as zf:
            for info in sorted(zf.infolist(), key=lambda x: x.filename):
                entry_chain = f"{chain} -> {info.filename}"
                if info.is_dir():
                    print(f"{entry_chain}  [dir]")
                elif zip_is_symlink(info):
                    print(f"{entry_chain}  [symlink]")
                else:
                    print(f"{entry_chain}  [file {info.file_size}B]")
                    if is_nested_archive(info.filename) and depth < max_depth:
                        try:
                            data = zf.read(info.filename)
                        except (RuntimeError, zipfile.BadZipFile, OSError) as exc:
                            print(f"{entry_chain}  [unreadable-nested: {exc}]")
                            continue
                        scan_archive_bytes(info.filename, data, entry_chain, depth + 1, max_depth, budget)
    except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
        print(f"{chain}  [bad-zip: {exc}]")

def scan_tar_stream(stream: io.BytesIO, chain: str, depth: int, max_depth: int, budget: list[int]) -> None:
    if depth > max_depth or budget[0] <= 0:
        print(f"{chain}  [STOP: max-depth/budget]")
        return
    budget[0] -= 1
    try:
        with tarfile.open(fileobj=stream, mode="r:*") as tf:
            for member in sorted(tf.getmembers(), key=lambda m: m.name):
                entry_chain = f"{chain} -> {member.name}"
                if member.isdir():
                    print(f"{entry_chain}  [dir]")
                elif member.issym() or member.islnk():
                    print(f"{entry_chain}  [link -> {member.linkname}]")
                else:
                    print(f"{entry_chain}  [file {member.size}B]")
                    if is_nested_archive(member.name) and depth < max_depth:
                        extracted = tf.extractfile(member)
                        if extracted is not None:
                            scan_archive_bytes(member.name, extracted.read(), entry_chain, depth + 1, max_depth, budget)
    except (tarfile.TarError, EOFError, OSError) as exc:
        print(f"{chain}  [bad-tar: {exc}]")

def scan_archive_bytes(name: str, data: bytes, chain: str, depth: int, max_depth: int, budget: list[int]) -> None:
    buf = io.BytesIO(data)
    if posixpath.basename(name).lower().endswith(".zip"):
        scan_zip_stream(buf, chain, depth, max_depth, budget)
    else:
        scan_tar_stream(buf, chain, depth, max_depth, budget)

def main() -> int:
    parser = argparse.ArgumentParser(description="Rekursiver Baum-Scan fuer Archive.")
    parser.add_argument("archive", type=Path)
    parser.add_argument("--max-depth", type=int, default=4)
    parser.add_argument("--max-archives", type=int, default=50)
    args = parser.parse_args()
    if not args.archive.exists():
        print(f"{args.archive}  [missing]")
        return 1
    scan_archive_bytes(args.archive.name, args.archive.read_bytes(), args.archive.name, 0, args.max_depth, [args.max_archives])
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
