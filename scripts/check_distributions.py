"""Build, inspect and install the exact candidate distributions without uploading."""

import argparse
import email.parser
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULES = {p.relative_to(ROOT / "src/auth_crypto").as_posix()
           for p in (ROOT / "src/auth_crypto").rglob("*") if p.is_file() and p.suffix in {".py", ".typed"}}


def run(*args, cwd=ROOT):
    subprocess.run([str(a) for a in args], cwd=cwd, check=True)


def metadata(raw, project):
    message = email.parser.BytesParser().parsebytes(raw)
    for key, expected in (("Name", "auth-crypto"), ("Version", project["version"]),
                          ("Requires-Python", ">=3.14"), ("Summary", project["description"]),
                          ("Description-Content-Type", "text/markdown"),
                          ("License-Expression", "MIT"), ("License-File", "LICENSE")):
        assert message.get_all(key) == [expected], (key, message.get_all(key))
    assert [keyword.strip() for keyword in message["Keywords"].split(",")] == project["keywords"]
    assert message.get_all("Project-URL") == [f"{label}, {url}" for label, url in project["urls"].items()]
    assert message.get_all("Classifier") == project["classifiers"]
    assert not message.get_all("Requires-Dist"), "Runtime dependencies are forbidden."
    body = message.get_payload(decode=True).decode("utf-8").strip()
    assert body == (ROOT / project["readme"]).read_text().strip()
    assert all(link.startswith(("https://github.com/wispsy/auth-crypto", "https://github.com/wispsy/evok"))
               for link in re.findall(r"\]\(([^)]+)\)", body))


def wheel_files(path, version, project):
    info = f"auth_crypto-{version}.dist-info"
    expected = {f"auth_crypto/{name}" for name in MODULES} | {f"{info}/{name}" for name in ("METADATA", "WHEEL", "RECORD", "licenses/LICENSE")}
    with zipfile.ZipFile(path) as archive:
        files = [name for name in archive.namelist() if not name.endswith("/")]
        assert len(files) == len(set(files)) and set(files) == expected, files
        result = {name: archive.read(name) for name in files}
    for name in MODULES:
        assert result[f"auth_crypto/{name}"] == (ROOT / "src" / "auth_crypto" / name).read_bytes(), name
    metadata(result[f"{info}/METADATA"], project)
    assert result[f"{info}/licenses/LICENSE"] == (ROOT / "LICENSE").read_bytes()
    return result


def installed(artifact, work, name, version):
    environment = work / name
    venv.EnvBuilder(with_pip=True).create(environment)
    python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    run(python, "-m", "pip", "--isolated", "--disable-pip-version-check", "install", "--index-url", "https://pypi.org/simple/", "--no-deps", artifact, cwd=work)
    run(python, "-m", "pip", "check", cwd=work)
    probe = (
        "import importlib.metadata as m, pathlib, sys, auth_crypto; "
        f"assert m.version('auth-crypto') == {version!r}; "
        "assert not m.requires('auth-crypto'); "
        "assert pathlib.Path(auth_crypto.__file__).is_relative_to(pathlib.Path(sys.prefix)); "
        "assert pathlib.Path(auth_crypto.__file__).with_name('py.typed').is_file(); "
        "assert not any(k in sys.modules for k in ('pydantic','expose_api','hidden_moves','backpack'))"
    )
    run(python, "-I", "-c", probe, cwd=work)
    run(python, "-I", work / "smoke_installed.py", cwd=work)
    run(python, "-I", "-W", "error", "-m", "unittest", "discover", "-s", work / "tests", "-v", cwd=work)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag")
    parser.add_argument("--ev", type=Path, default=Path(sys.executable).with_name("ev.exe" if os.name == "nt" else "ev"))
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--receipt", type=Path, help="Record an artifact receipt bound to a clean source commit.")
    args = parser.parse_args()
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    version = project["version"]
    assert project["dependencies"] == []
    if args.tag and args.tag != f"v{version}":
        parser.error("Tag does not match the package version.")
    if args.output_dir and args.output_dir.exists() and any(args.output_dir.iterdir()):
        parser.error("Output directory must be new or empty.")
    source_sha = None
    if args.receipt:
        # Do not attach HEAD's identity to a dirty or partially staged build.
        status = subprocess.check_output(
            ["git", "status", "--porcelain", "--untracked-files=all"],
            cwd=ROOT, text=True,
        )
        if status:
            parser.error("An exact-commit receipt requires a clean worktree.")
        source_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True,
        ).strip()
    with tempfile.TemporaryDirectory(prefix="auth-crypto-distribution-") as directory:
        work = Path(directory)
        artifacts = work / "artifacts"
        run(args.ev, "build", "--backend", "declared", "--dist", artifacts, ".")
        wheel = artifacts / f"auth_crypto-{version}-py3-none-any.whl"
        source = artifacts / f"auth_crypto-{version}.tar.gz"
        original_wheel = wheel_files(wheel, version, project)
        prefix = f"auth_crypto-{version}"
        expected = {f"{prefix}/src/auth_crypto/{name}" for name in MODULES} | {
            f"{prefix}/{name}" for name in ("pyproject.toml", project["readme"], "LICENSE", "PKG-INFO")}
        expected |= {f"{prefix}/{p}" for p in ("README.md", "CHANGELOG.md", "SECURITY.md")}
        for folder in ("docs", "scripts", "tests"):
            expected |= {f"{prefix}/{p.relative_to(ROOT).as_posix()}" for p in (ROOT / folder).rglob("*")
                         if p.is_file() and "__pycache__" not in p.parts and p.name != ".DS_Store"}
        with tarfile.open(source) as archive:
            files = [m.name for m in archive.getmembers() if m.isfile()]
            assert len(files) == len(set(files)) and set(files) == expected, files
            assert all(m.isfile() or m.isdir() for m in archive.getmembers()), "Links are forbidden."
            metadata(archive.extractfile(f"{prefix}/PKG-INFO").read(), project)
            assert archive.extractfile(f"{prefix}/LICENSE").read() == (ROOT / "LICENSE").read_bytes()
            for name in MODULES:
                assert archive.extractfile(f"{prefix}/src/auth_crypto/{name}").read() == (ROOT / "src/auth_crypto" / name).read_bytes()
            assert tomllib.loads(archive.extractfile(f"{prefix}/pyproject.toml").read().decode()) == tomllib.loads((ROOT / "pyproject.toml").read_text())
            archive.extractall(work / "source", filter="data")
        rebuilt = work / "rebuilt"
        run(args.ev, "build", "--backend", "declared", "--dist", rebuilt, work / "source" / prefix)
        assert wheel_files(rebuilt / wheel.name, version, project) == original_wheel, "Source rebuild differs."
        shutil.copytree(ROOT / "tests", work / "tests", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy2(ROOT / "scripts/smoke_installed.py", work / "smoke_installed.py")
        installed(wheel, work, "wheel-install", version)
        installed(source, work, "source-install", version)
        receipts = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in (wheel, source)}
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            for path in (wheel, source):
                shutil.copy2(path, args.output_dir / path.name)
        report = {"version": version, "sha256": receipts}
        if source_sha:
            report["commit"] = source_sha
            args.receipt.parent.mkdir(parents=True, exist_ok=True)
            args.receipt.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
