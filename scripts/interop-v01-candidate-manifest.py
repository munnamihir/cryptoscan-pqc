#!/usr/bin/env python3
"""Create a reproducible *candidate* v0.1 manifest. No joint acceptance implied."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

# Pin immutable commits, never mutable PR branch heads.
INPUTS = {
    "CORE-01": {
        "root": "core01", "commit": "1f897dcfb2a60e0b1bceeabed14b07741a69314b",
        "method": "synthetic_source_and_hand_authored",
        "files": [
            "CORE-01/source/identity.cs",
            "CORE-01/expected.semantic.json",
            "CORE-01/hand-authored-1.6.json",
            "CORE-01/hand-authored-1.7.json",
        ],
        "checks": ["two reported identities", "two source occurrences",
                   "no inferred RSA key size or ECDSA curve in scanner output"],
    },
    "CORE-02-03": {
        "root": "core0203", "commit": "e367149d40807e5c56b5524dbe9b5363aa6c676b",
        "method": "synthetic_source_producer_consumer",
        "files": [
            "CORE-02-03/source/explicit.py",
            "CORE-02-03/source/family_only.py",
            "CORE-02-03/expected.semantic.json",
        ],
        "checks": ["six distinct exact variants", "two distinct family-only references",
                   "eight observed source occurrences", "no fabricated unknown parameters"],
    },
    "CORE-05": {
        "root": "core05", "commit": "ac5381cb626dfa534e764eaf19037e639b52bde2",
        "method": "synthetic_source_producer_consumer",
        "files": ["CORE-05/source/example.py", "CORE-05/expected.semantic.json"],
        "checks": ["one RSA asset", "four positive source occurrences",
                   "no unsupported runtime claim"],
    },
    "CORE-06": {
        "root": "core0607", "commit": "682412aa0c6b85db833d023f14743560ce3da194",
        "method": "hand_authored_structural_probe",
        "files": ["CORE-06/synthetic-1.6.json", "CORE-06/synthetic-1.7.json"],
        "checks": ["one dependsOn edge", "one provides edge", "no invented cross-type graph edge"],
    },
    "CORE-07": {
        "root": "core0607", "commit": "682412aa0c6b85db833d023f14743560ce3da194",
        "method": "hand_authored_structural_probe",
        "files": ["CORE-07/synthetic-1.6.json", "CORE-07/synthetic-1.7.json"],
        "checks": ["raw states: absent entry, omitted dependsOn, explicit empty, nonempty",
                   "consumer summary currently does not expose every raw state"],
    },
}
CONSUMER_COMMIT = "a3830a6ba7d0b218479e4b90cd9cf5228c394e36"
SHARED_SPEC_COMMIT = "07cf6dbf9bf5d96700f4f3878b5340cfb768f669"


def manifest(root):
    checked = {}
    items = []
    for case, entry in INPUTS.items():
        working = (root / entry["root"]).resolve()
        actual = subprocess.check_output(["git", "-C", str(working), "rev-parse", "HEAD"],
                                         text=True).strip()
        if actual != entry["commit"]:
            raise ValueError(f"{case}: expected commit {entry['commit']}, got {actual}")
        checked[entry["root"]] = actual
        for relative in entry["files"]:
            path = working / "interop" / "fixtures" / "v0.1" / relative
            blob = path.read_bytes()
            items.append({
                "case": case, "repository": "munnamihir/cryptoscan-pqc",
                "producer_commit": actual,
                "relative_path": "interop/fixtures/v0.1/" + relative,
                "sha256": hashlib.sha256(blob).hexdigest(),
                "size_bytes": len(blob),
                "source_type": entry["method"],
            })
    return {
        "manifest_version": "0.1-candidate-1",
        "status": "candidate_not_frozen_or_jointly_approved",
        "fixtures_authority": "independent_CryptoScan_draft_inputs",
        "fixture_license": "pending_mutual_confirmation_of_contribution_rights",
        "consumer_repository": "Qryptoe/cbom-toolkit",
        "consumer_commit": CONSUMER_COMMIT,
        "shared_draft_spec_commit": SHARED_SPEC_COMMIT,
        "source_commits_verified": checked,
        "covered_case_ids": ["CORE-01", "CORE-02", "CORE-03", "CORE-05", "CORE-06", "CORE-07"],
        "not_yet_frozen": ["CORE-08 version-crosswalk/canonical paired fixture",
                          "separately agreed CORE-02 six-asset and CORE-03 two-asset canonical files",
                          "per-assertion versioned acceptance manifest",
                          "CORE-07 complete structured consumer preservation"],
        "required_core08": "explicit 1.6/1.7 logical-ID crosswalk plus field-loss mapping",
        "expected_assertions_provisional": {
            key: val["checks"] for key, val in INPUTS.items()
        },
        "files": sorted(items, key=lambda x: (x["case"], x["relative_path"])),
        "limitations": [
            "SHA-256 only proves exact content identity; not semantic correctness or ownership.",
            "Synthetic scanner inputs and hand-authored CBOMs must not be conflated.",
            "Previously passing CI tested draft inputs, not a jointly approved frozen fixture suite.",
            "Optional producer fields may not be emitted; supported received identifiers require consumer preservation.",
            "No evidence of real-world operational use or absent dependencies is established.",
        ],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", type=Path, default=Path("candidate-inputs"))
    parser.add_argument("--out", type=Path, default=Path("candidate-v0.1-manifest.json"))
    args = parser.parse_args()
    result = manifest(args.inputs.resolve())
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.out), "files": len(result["files"]),
                      "cases": result["covered_case_ids"], "status": result["status"]},
                     sort_keys=True))


if __name__ == "__main__":
    main()
