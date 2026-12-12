#!/usr/bin/env python3
"""Run the OpenJDK smoke test using the signed Lumina x86_64 repository."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "website"), str(ROOT / "scripts")]
from repository import read_repository
from recipes import closure
from release_io import download_asset, list_assets, release_by_tag

REPO = "KudoPixel/lumina-packages-v2"
ARCH = "x86_64"
APP = "org.lumina.validation"
KEY_SHA256 = "5f7d4ae4fcbcc419d5d27e0ec30ba22c9b0b212d38825ad3ecaf4a1424fa6ba7"

def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(path, home, fingerprint):
    result = subprocess.run(["gpg", "--homedir", str(home), "--batch", "--no-tty",
                             "--status-fd", "1", "--verify", str(path) + ".sig", str(path)],
                            capture_output=True, text=True, check=True)
    signatures = [line.split() for line in result.stdout.splitlines()
                  if line.startswith("[GNUPG:] VALIDSIG ")]
    if len(signatures) != 1 or fingerprint not in (signatures[0][2], signatures[0][-1]):
        raise ValueError("Unexpected signing fingerprint: " + path.name)


def prepare(directory):
    release = release_by_tag(REPO, ARCH, required=True)
    assets = list_assets(REPO, release)
    key = download_asset(REPO, assets["lumina-signing.asc"], directory / "lumina-signing.asc")
    if sha256(key) != KEY_SHA256:
        raise ValueError("Unexpected Lumina signing key")
    home = directory / "gnupg"
    home.mkdir(mode=0o700)
    subprocess.run(["gpg", "--homedir", str(home), "--batch", "--import", str(key)], check=True)
    info = subprocess.check_output(["gpg", "--homedir", str(home), "--batch",
                                    "--with-colons", "--list-keys"], text=True)
    fingerprint = next(line.split(":")[9] for line in info.splitlines()
                       if line.startswith("fpr:"))
    catalog = {p["name"]: p for p in read_repository(REPO, ARCH, fingerprint)}
    definition = json.loads((ROOT / "validation/smoke.json").read_text())["openjdk-25"]
    baseline = set(closure(["pacman"], catalog))
    dependencies = set(closure(["openjdk-25", *definition.get("packages", [])], catalog))
    installed = baseline | dependencies
    store = directory / "packages"
    store.mkdir(parents=True, exist_ok=True)

    def cached_asset(name, folder):
        asset = assets[name]
        target = folder / name
        digest = asset.get("digest")
        if target.exists() and (target.stat().st_size != asset["size"] or
                                not digest or "sha256:" + sha256(target) != digest):
            target.unlink()
        return download_asset(REPO, asset, target)

    def signed_asset(name, expected=None):
        digest = assets[name].get("digest") or "sha256:uncached"
        folder = store / digest.split(":", 1)[1]
        folder.mkdir(parents=True, exist_ok=True)
        path = cached_asset(name, folder)
        signature = cached_asset(name + ".sig", folder)
        verify(path, home, fingerprint)
        if expected is not None and sha256(path) != expected:
            raise ValueError("Package differs from signed index: " + name)

        def spec(file):
            return {"name": file.name, "url": assets[file.name]["browser_download_url"],
                    "size": file.stat().st_size, "sha256": sha256(file)}

        return spec(path), spec(signature)

    bootstrap, _ = signed_asset("lumina-bootstrap.tar.gz")
    packages = []
    for name in sorted(dependencies - baseline):
        meta = catalog[name]
        archive, signature = signed_asset(meta["filename"], meta["sha256"])
        packages.append({"archive": archive, "signature": signature})
    entry = {"commands": definition["commands"], "fixtures": definition.get("fixtures", {}),
             "probe": None, "files": packages,
             "installed": {p: catalog[p]["version"] for p in sorted(installed)}}
    (directory / "plan.json").write_text(json.dumps({
        "bootstrap": bootstrap,
        "baseline": {p: catalog[p]["version"] for p in sorted(baseline)},
        "pending": {"openjdk-25": entry},
    }, indent=2))

def adb(*args, timeout=180):
    result = subprocess.run(["adb", *map(str, args)], timeout=timeout, check=True,
                            capture_output=True, text=True)
    return result.stdout


def shell(*args, timeout=120):
    return adb("shell", "-T", *args, timeout=timeout)


def validate(entry, plan_data):
    if shell("pm", "clear", APP).strip() != "Success":
        raise RuntimeError("Cannot clear validation application data")
    request = {**entry, "bootstrap": plan_data["bootstrap"], "baseline": plan_data["baseline"]}
    encoded = base64.b64encode(json.dumps(request).encode()).decode("ascii")
    output = shell("am", "instrument", "-w", "-r", "-e", "request", encoded,
                   APP + "/.Runner", timeout=900)
    payloads = [line.split("=", 1)[1] for line in output.splitlines()
                if line.startswith("INSTRUMENTATION_RESULT: payload=")]
    if len(payloads) != 1:
        raise RuntimeError("Invalid instrumentation result:\n" + output)
    result = json.loads(base64.b64decode(payloads[0], validate=True))
    if result["status"] not in ("passed", "failed", "error"):
        raise ValueError("Invalid validation status")
    return result["status"], result["detail"]


def run(directory):
    plan_data = json.loads((directory / "plan.json").read_text())
    if shell("getprop", "ro.product.cpu.abi").strip() != ARCH or shell("getprop", "ro.build.version.sdk").strip() != "34":
        raise RuntimeError("Unexpected Android target")
    print(adb("install", "-r", "-t", directory / "host.apk"), flush=True)
    uid = int(shell("run-as", APP, "id", "-u").strip())
    if uid < 10000:
        raise RuntimeError("Validation requires an Android application UID")
    status, detail = validate(plan_data["pending"]["openjdk-25"], plan_data)
    print(f"openjdk-25: {status}\n{detail}", flush=True)
    if status != "passed":
        raise SystemExit(1)


if __name__ == "__main__":
    directory = Path(os.environ["VALIDATION_DIR"])
    directory.mkdir(parents=True, exist_ok=True)
    if sys.argv[1:] == ["prepare"]:
        prepare(directory)
    elif sys.argv[1:] == ["run"]:
        run(directory)
    else:
        raise SystemExit("Usage: validate.py prepare|run")
