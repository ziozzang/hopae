#!/usr/bin/env python3
"""Prevent vulnerable dependency families and unused decompressors returning."""
import json
from pathlib import Path
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def check():
    packages = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
    forbidden = {"rsa", "crypto-bigint", "basic-toml", "rustls-pemfile"}
    minimum = {"rustls": (0, 23, 46), "rustls-webpki": (0, 103, 16),
               "webpki-roots": (1, 0, 10), "webpki-root-certs": (1, 0, 10),
               "quinn-proto": (0, 11, 18), "tokio": (1, 53, 3)}
    for package in packages:
        name = package["name"]
        if name in forbidden:
            raise RuntimeError(f"Removed dependency returned: {name}")
        if name in minimum:
            version = tuple(map(int, package["version"].split(".")))
            if version < minimum[name]:
                raise RuntimeError(f"Security minimum not met: {name} {package['version']}")
    # Cargo's resolved feature graph includes transitive feature unification.
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--all-features",
         "--filter-platform", "x86_64-unknown-linux-gnu"], cwd=ROOT))
    names = {package["id"]: package["name"] for package in metadata["packages"]}
    forbidden_features = {"rustls": {"brotli", "zlib", "zstd"},
                          "reqwest": {"gzip", "brotli", "deflate", "zstd", "http3"},
                          "tonic": {"gzip", "zstd"}}
    for node in metadata["resolve"]["nodes"]:
        name = names[node["id"]]
        found = set(node["features"]) & forbidden_features.get(name, set())
        if found:
            raise RuntimeError(f"Unused decompression enabled: {name} {sorted(found)}")
    print("Security dependency minimums and decompression feature checks passed")


if __name__ == "__main__":
    check()
