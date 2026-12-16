#!/usr/bin/env python3
"""Verify unapproved cross-repository fixture manifest against exact pinned GitHub bytes.

Read-only: does not alter, copy into this repository, or relicense upstream files.
"""
import argparse
import concurrent.futures
import hashlib
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote

MANIFEST = Path(__file__).resolve().parents[1] / "interop/manifests/v0.1-candidate.json"
HEX = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def validate_record(row):
    repository = row["repository"]
    commit = row["commit"]
    path = row["path"]
    expected = row["sha256"]
    if not REPOSITORY.fullmatch(repository):
        raise ValueError(f"Invalid repository {repository!r}")
    if not COMMIT.fullmatch(commit):
        raise ValueError("Revision must be a pinned full 40-digit commit SHA")
    if not isinstance(path, str) or not path.startswith("interop/fixtures/v0.1/"):
        raise ValueError("Fixture path must be inside interop/fixtures/v0.1/")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("Invalid fixture path")
    if not HEX.fullmatch(expected):
        raise ValueError("Invalid SHA-256 digest")
    if not isinstance(row["bytes"], int) or row["bytes"] < 0:
        raise ValueError("Invalid expected byte size")
    return "https://raw.githubusercontent.com/" + repository + "/" + commit + "/" + quote(path, safe="/")


def verify(row):
    url = validate_record(row)
    request = urllib.request.Request(url, headers={"User-Agent": "CryptoScan-PQC-v0.1-manifest-verifier"})
    with urllib.request.urlopen(request, timeout=45) as response:
        data = response.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError("Fixture larger than 1 MiB limit")
    actual = hashlib.sha256(data).hexdigest()
    if actual != row["sha256"]:
        raise ValueError(f"SHA-256 mismatch for {row['repository']}:{row['path']}: {actual}")
    if len(data) != row["bytes"]:
        raise ValueError(f"Byte size mismatch for {row['repository']}:{row['path']}: {len(data)}")
    return row["case_id"], row["path"], actual


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline", action="store_true", help="Check manifest structure only; does not verify hashes against source files")
    args = parser.parse_args()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if manifest["status"] != "not_frozen_not_jointly_approved":
        raise ValueError("Manifest status must remain explicitly provisional")
    rows = manifest["entries"]
    if len(rows) != 19:
        raise ValueError("Candidate roster should list the 19 reviewed source documents")
    keys = [(r["repository"], r["commit"], r["path"]) for r in rows]
    if len(keys) != len(set(keys)):
        raise ValueError("Duplicate manifest entries")
    for row in rows:
        validate_record(row)
    ids = {case["id"] for case in manifest["roster"]}
    if ids != {"CORE-01", "CORE-02", "CORE-03", "CORE-05", "CORE-06", "CORE-07", "CORE-08"}:
        raise ValueError("Candidate case roster changed")
    if args.offline:
        print(f"OFFLINE STRUCTURE ONLY: {len(rows)} entries; SHA-256 source bytes NOT verified")
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        futures = {pool.submit(verify, row): row for row in rows}
        errors = []
        for future in concurrent.futures.as_completed(futures):
            row = futures[future]
            try:
                case_id, path, digest = future.result()
                print(f"PASS {case_id} {digest} {path}", flush=True)
            except Exception as exc:
                errors.append(f"{row['repository']}:{row['path']}: {exc}")
        if errors:
            raise ValueError("Manifest verification failed:\\n" + "\\n".join(errors))
    print(f"PASS all {len(rows)} pinned SHA-256 fixture bytes (NOT contract acceptance)")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, urllib.error.URLError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
