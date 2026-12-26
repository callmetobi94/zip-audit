#!/usr/bin/env python3
from __future__ import annotations
import argparse, gzip, io, stat, tarfile, zipfile
from pathlib import Path

def build_inner_zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("modules/alpha/SKILL.md", "# Alpha Skill\n")
    return buf.getvalue()

def build_tgz_bytes() -> bytes:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        data = b"hello\n"
        info = tarfile.TarInfo(name="pkg/README.md")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
        sym = tarfile.TarInfo(name="pkg/link_to_etc")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gz:
        gz.write(tar_buf.getvalue())
    return gz_buf.getvalue()

def build_test_zip(out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("root/SKILL.md", "# Root Skill\n")
        zf.writestr("nested/payload.bin", build_inner_zip_bytes())
        zf.writestr("archives/bundle.tgz", build_tgz_bytes())
        zf.writestr("../outside.txt", "blocked\n")
        sym = zipfile.ZipInfo("links/escape_link")
        sym.create_system = 3
        sym.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(sym, "/etc/hosts")

def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, default=Path("/tmp/test_nested_audit.zip"))
    build_test_zip(p.parse_args().out)

if __name__ == "__main__":
    main()
