"""Builds a platform wheel of PQC Agility for Python that bundles the native library.

The package is pure Python (cffi in ABI mode) plus one native library, so a wheel is tagged
``py3-none-<platform>``: one wheel per platform serves every Python version. The wheel is written
with the standard library only (no build backend), and deterministically: entries are sorted and
carry a fixed timestamp, so the same inputs give the same bytes.

Usage: python tools/build_wheel.py --lib PATH --plat TAG [--out DIR]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import re
import sys
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIB_NAMES = {"libpqc_agility.so", "libpqc_agility.dylib", "pqc_agility.dll"}
# 1980-01-01, the earliest ZIP timestamp.
FIXED_TIME = (1980, 1, 1, 0, 0, 0)


def record_hash(data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"sha256={digest}"


def metadata(project: dict, readme: str) -> str:
    lines = [
        "Metadata-Version: 2.4",
        f"Name: {project['name']}",
        f"Version: {project['version']}",
        f"Summary: {project['description']}",
        f"License-Expression: {project['license']}",
        "License-File: LICENSE",
        f"Requires-Python: {project['requires-python']}",
    ]
    lines += [f"Requires-Dist: {d}" for d in project.get("dependencies", [])]
    lines += [f"Project-URL: {k}, {v}" for k, v in project.get("urls", {}).items()]
    lines += ["Description-Content-Type: text/markdown", "", readme]
    return "\n".join(lines)


def build(lib: Path, plat: str, out: Path) -> Path:
    if lib.name not in LIB_NAMES:
        raise SystemExit(f"unexpected library name {lib.name}")
    if not re.fullmatch(r"[a-z0-9_]+", plat) or plat == "any":
        raise SystemExit(f"invalid platform tag {plat}")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    name = project["name"].replace("-", "_")
    version = project["version"]
    dist_info = f"{name}-{version}.dist-info"
    tag = f"py3-none-{plat}"

    files: dict[str, bytes] = {}
    package = ROOT / "src" / "pqc_agility"
    for path in sorted(package.glob("*.py")):
        files[f"pqc_agility/{path.name}"] = path.read_bytes()
    files[f"pqc_agility/{lib.name}"] = lib.read_bytes()
    files[f"{dist_info}/METADATA"] = metadata(
        project, (ROOT / "README.md").read_text(encoding="utf-8")
    ).encode("utf-8")
    files[f"{dist_info}/WHEEL"] = (
        "Wheel-Version: 1.0\n"
        "Generator: pqc-agility tools/build_wheel.py\n"
        "Root-Is-Purelib: false\n"
        f"Tag: {tag}\n"
    ).encode("utf-8")
    files[f"{dist_info}/licenses/LICENSE"] = (ROOT / "LICENSE").read_bytes()
    record = "".join(f"{p},{record_hash(d)},{len(d)}\n" for p, d in sorted(files.items()))
    record += f"{dist_info}/RECORD,,\n"
    files[f"{dist_info}/RECORD"] = record.encode("utf-8")

    out.mkdir(parents=True, exist_ok=True)
    wheel = out / f"{name}-{version}-{tag}.whl"
    with zipfile.ZipFile(wheel, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for path in sorted(files):
            info = zipfile.ZipInfo(path, date_time=FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            executable = path.endswith((".so", ".dylib"))
            info.external_attr = (0o755 if executable else 0o644) << 16
            z.writestr(info, files[path])
    return wheel


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--lib", type=Path, required=True)
    p.add_argument("--plat", required=True)
    p.add_argument("--out", type=Path, default=ROOT / "dist")
    a = p.parse_args()
    wheel = build(a.lib, a.plat, a.out)
    print(wheel)
    sys.stdout.flush()


if __name__ == "__main__":
    main()
