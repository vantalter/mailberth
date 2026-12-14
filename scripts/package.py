#!/usr/bin/env python3
"""Build a Linux preview archive from locked sources. Requires Python 3.11+."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib

ALLOWED = set("""Apache-2.0 BSD-3-Clause CC0-1.0 CDLA-Permissive-2.0 ISC MIT MIT-0
                 Unicode-3.0 Unlicense Zlib""".split())


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def check_license(p):
    expression = (p["license"] or "").replace("/", " OR ")
    # Cargo validates expression syntax. Check every alternative and exception.
    words = expression.replace("Apache-2.0 WITH LLVM-exception", "Apache-2.0")
    tokens = set(re.sub(r"[()]", " ", words).split()) - {"OR", "AND"}
    if not tokens or tokens - ALLOWED:
        raise SystemExit(f"review required for {p['name']} {expression!r}")
    return expression


def inventory(meta, dest):
    packages = {p["id"]: p for p in meta["packages"]}
    # Include build dependencies, exclude test-only tools from the candidate.
    graph = {n["id"]: {d["pkg"] for d in n["deps"]
                      if any(k["kind"] != "dev" for k in d["dep_kinds"])}
             for n in meta["resolve"]["nodes"]}
    root = meta["resolve"]["root"]
    pending, selected = [root], set()
    while pending:
        key = pending.pop()
        if key not in selected:
            selected.add(key)
            pending.extend(graph[key])
    lock = tomllib.loads(Path("Cargo.lock").read_text())
    hashes = {(p["name"], p["version"], p["source"]): p["checksum"]
              for p in lock["package"] if "checksum" in p}
    refs = {k: f"pkg:cargo/{packages[k]['name']}@{packages[k]['version']}" for k in selected}
    if len(set(refs.values())) != len(selected):
        raise SystemExit("ambiguous package sources")
    parts, edges = [], []
    notices = ["Cargo runtime and build inputs. Checksums identify crate archives.",
               "SQLite amalgamation bundled by libsqlite3-sys is public domain.",
               "https://sqlite.org/copyright.html", ""]
    for key in sorted(selected, key=refs.get):
        p = packages[key]
        name, version = p["name"], p["version"]
        expression = check_license(p)
        item = {"bom-ref": refs[key], "name": name, "version": version,
                "purl": refs[key], "licenses": [{"expression": expression}]}
        edges.append({"ref": refs[key], "dependsOn": sorted(refs[k] for k in graph[key])})
        if key == root:
            app = dict(item, type="application")
            continue
        checksum = hashes[name, version, p["source"]]
        parts.append(dict(item, type="library", hashes=[{"alg": "SHA-256", "content": checksum}]))
        src = Path(p["manifest_path"]).parent
        folder = dest / "third-party" / f"{name}-{version}"
        for path in sorted(src.iterdir()):
            if path.name.upper().startswith(("LICEN", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE")):
                if path.is_symlink():
                    raise SystemExit(f"unexpected notice symlink in {name}")
                for notice in sorted(path.rglob("*")) if path.is_dir() else [path]:
                    if notice.is_file() and not notice.is_symlink():
                        out = folder / notice.relative_to(src)
                        out.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(notice, out)
        if name == "libsqlite3-sys":
            header = (src / "sqlite3/sqlite3.h").read_text()
            sqlite = re.search(r'#define SQLITE_VERSION\s+"([0-9.]+)"', header)
            if not sqlite:
                raise SystemExit("review bundled SQLite version")
            ref = "sqlite-amalgamation-" + sqlite[1]
            parts.append({"name": "SQLite", "version": sqlite[1], "type": "library",
                          "bom-ref": ref, "licenses": [{"license": {"name": "Public Domain"}}],
                          "hashes": [{"alg": "SHA-256", "content": sha(src / "sqlite3/sqlite3.c")}]})
            edges[-1]["dependsOn"].append(ref)
            edges.append({"ref": ref, "dependsOn": []})
            notices.append(f"Bundled SQLite {sqlite[1]} checksum identifies sqlite3.c")
        notices.append(f"{name} {version} | {expression} | https://crates.io/crates/{name}/{version}")
        if not folder.exists():
            notices.append("  No top-level notice file in crate. Obtain upstream notices before release.")
    (dest / "THIRD-PARTY.txt").write_text("\n".join(notices) + "\n")
    print(f"{len(selected)-1} Cargo dependencies passed license policy")
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": app}, "components": parts, "dependencies": edges}


def archive(dest, output):
    with output.open("wb") as f, gzip.GzipFile(filename="", fileobj=f, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            for path in sorted(dest.rglob("*")):
                if path.is_file():
                    info = tarfile.TarInfo(str(path.relative_to(dest.parent)))
                    info.size = path.stat().st_size
                    info.mode = 0o755 if path.name in ("minimaild", "renew-tls.sh", "sample-service.sh") else 0o644
                    with path.open("rb") as content:
                        tar.addfile(info, content)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=[f"{cpu}-unknown-linux-{abi}"
                                         for cpu in ("x86_64", "aarch64") for abi in ("gnu", "musl")])
    parser.add_argument("--out", type=Path, default=Path("local/dist"))
    parser.add_argument("--check", action="store_true", help="check licenses without building")
    args = parser.parse_args()
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", args.target]))
    with tempfile.TemporaryDirectory() as temp:
        stage = Path(temp) / "minimaild"
        stage.mkdir()
        bom = inventory(meta, stage)
        if args.check:
            return
        subprocess.run(["cargo", "build", "--locked", "--release", "--target", args.target], check=True)
        binary = Path(meta["target_directory"]) / args.target / "release" / "minimaild"
        app = bom["metadata"]["component"]
        app["hashes"] = [{"alg": "SHA-256", "content": sha(binary)}]
        base = f"minimaild-{app['version']}-{args.target}"
        args.out.mkdir(parents=True, exist_ok=True)
        sbom = args.out / (base + ".cdx.json")
        sbom.write_text(json.dumps(bom, indent=2) + "\n")
        shutil.copyfile(sbom, stage / "sbom.cdx.json")
        shutil.copyfile(binary, stage / "minimaild")
        for path in ["LICENSE-MIT", "LICENSE-APACHE", "README.md", "SECURITY.md",
                     "CHANGELOG.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md",
                     "docs/assets/mailberth.png", "config/example.toml", "deploy/minimaild.service",
                     "deploy/renew-tls.sh", "deploy/sample-service.sh", *sorted(Path("docs").rglob("*.md"))]:
            dest = stage / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest)
        package = args.out / (base + ".tar.gz")
        archive(stage, package)
        sums = args.out / (base + ".sha256")
        sums.write_text("".join(f"{sha(p)}  {p.name}\n" for p in [package, sbom]))
        print(sums)


if __name__ == "__main__":
    main()
