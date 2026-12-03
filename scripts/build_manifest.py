#!/usr/bin/env python3
"""Build the customer-only, signed update catalog from published GitHub releases.

Only published, non-prerelease assets named according to the JD Hub release
contract are eligible. The latest semantic version is chosen independently for
JD Hub, the ESP32 *wheel* firmware, and the managed ETS2 plugin.
The publisher key must match the public key embedded in the customer app.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

UA = {
    "Accept": "application/vnd.github+json",
    "User-Agent": "JerionDynamics-JDHub-Catalog",
    "X-GitHub-Api-Version": "2022-11-28",
}
CATALOG_TAG = "updates-stable"
MAX_ASSET_BYTES = 750_000_000
ASSET_TYPES = (
    ("jd-hub", re.compile(r"JDHub-v(\d+\.\d+\.\d+)\.zip"), "", b"PK"),
    ("wheel-firmware", re.compile(r"JDWheel-ESP32-v(\d+\.\d+\.\d+)\.bin"), "ESP32", b"\xE9"),
    ("ets2-plugin", re.compile(r"JDHub-ETS2-v(\d+\.\d+\.\d+)\.dll"), "", b"MZ"),
)


def fetch(url, token=None):
    headers = dict(UA)
    if token:
        headers["Authorization"] = "Bearer " + token
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=35) as response:
        return response.read()


def validate_asset_url(url, repository, name):
    parsed = urllib.parse.urlsplit(url)
    prefix = f"/{repository}/releases/download/"
    if (parsed.scheme != "https" or parsed.hostname != "github.com" or parsed.username or
            parsed.password or parsed.port not in (None, 443) or
            not parsed.path.startswith(prefix) or parsed.path.count("/", len(prefix)) != 1 or
            parsed.query or parsed.fragment or not parsed.path.endswith("/" + name)):
        raise ValueError(f"Invalid or untrusted release asset URL for {name}")


def hash_public_asset(url, expected_magic):
    digest = hashlib.sha256()
    size = 0
    header = b""
    with urllib.request.urlopen(urllib.request.Request(
            url, headers={"User-Agent": UA["User-Agent"]}), timeout=180) as response:
        while True:
            chunk = response.read(1 << 20)
            if not chunk:
                break
            if len(header) < len(expected_magic):
                header += chunk[:len(expected_magic) - len(header)]
            digest.update(chunk)
            size += len(chunk)
            if size > MAX_ASSET_BYTES:
                raise ValueError("Release asset exceeds 750 MB")
    if size < 128 or not header.startswith(expected_magic):
        raise ValueError("Release asset has an unexpected file header or is too small")
    return digest.hexdigest(), size


def discover_releases(repository, token):
    # Up to 500 releases. Do not rely on API ordering as a version comparison.
    results = []
    for page in range(1, 6):
        url = f"https://api.github.com/repos/{repository}/releases?per_page=100&page={page}"
        batch = json.loads(fetch(url, token))
        if not isinstance(batch, list):
            raise ValueError("GitHub did not return a release list")
        results.extend(batch)
        if len(batch) < 100:
            break
    return results


def build_catalog(repository, token, private_pem, public_pem, *,
                  release_supplier=None, asset_hasher=hash_public_asset):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}", repository):
        raise ValueError("Invalid repository")
    key = serialization.load_pem_private_key(private_pem.encode("utf-8"), password=None)
    expected = serialization.load_pem_public_key(public_pem)
    actual = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    wanted = expected.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if actual != wanted:
        raise ValueError("Publisher private key does not match the key embedded in JD Hub")

    releases = release_supplier() if release_supplier is not None else discover_releases(repository, token)
    newest = {}
    for release in releases:
        if (release.get("draft") or release.get("prerelease") or
                release.get("tag_name") == CATALOG_TAG):
            continue
        for asset in release.get("assets", []):
            name = asset.get("name", "")
            for id_, pattern, chip, magic in ASSET_TYPES:
                match = pattern.fullmatch(name)
                if match is None:
                    continue
                version = match.group(1)
                version_tuple = tuple(map(int, version.split(".")))
                old = newest.get(id_)
                if old is not None and version_tuple <= old[0]:
                    break
                url = asset.get("browser_download_url", "")
                validate_asset_url(url, repository, name)
                newest[id_] = (version_tuple, version, name, url, chip, magic)
                break

    if not newest:
        raise ValueError("No eligible, published JD Hub/ESP32/ETS2 assets found")
    records = []
    # Fixed order makes signature payload stable across rebuilds.
    for id_, *_ in ASSET_TYPES:
        if id_ not in newest:
            continue
        _, version, name, url, chip, magic = newest[id_]
        checksum, size = asset_hasher(url, magic)
        if not re.fullmatch(r"[a-fA-F0-9]{64}", checksum) or not 128 <= size <= MAX_ASSET_BYTES:
            raise ValueError("Invalid asset digest or length")
        records.append({"id": id_, "version": version, "fileName": name,
                        "url": url, "sha256": checksum, "bytes": size, "chip": chip})

    payload = json.dumps({"schema": 1, "releases": records},
                         separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    signature = key.sign(payload, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    return {"payloadBase64": base64.b64encode(payload).decode("ascii"),
            "signatureBase64": base64.b64encode(signature).decode("ascii")}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="jdhub-updates.json")
    args = parser.parse_args()
    token = os.environ.get("GH_TOKEN", "")
    secret = os.environ.get("JD_PUBLISHER_PRIVATE_KEY", "")
    repo = os.environ.get("GH_REPOSITORY", "")
    if not token or not secret or not repo:
        raise ValueError("GH_TOKEN, GH_REPOSITORY and JD_PUBLISHER_PRIVATE_KEY are required")
    public_key = Path(__file__).resolve().parents[1].joinpath("publisher-public.pem").read_bytes()
    signed = build_catalog(repo, token, secret, public_key)
    Path(args.output).write_text(json.dumps(signed, indent=2) + "\n", encoding="utf-8")
    print("Authenticated signed update manifest for JD Hub, wheel and/or ETS2 assets")


if __name__ == "__main__":
    try:
        main()
    except Exception as ex:
        print("Catalog publication stopped: " + str(ex), file=sys.stderr)
        sys.exit(1)
