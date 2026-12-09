"""cryptoscan command-line interface."""

import argparse
import json
import os
import sys

from . import scanner, cbom, report, readiness
from .knowledge import lookup

EXIT_CLEAN = 0
EXIT_FINDINGS = 1   # quantum-vulnerable assets present (useful for CI gating)
EXIT_ERROR = 2


def _run_scan(args) -> int:
    if not os.path.exists(args.path):
        print(f"error: path not found: {args.path}", file=sys.stderr)
        return EXIT_ERROR

    findings = scanner.scan(args.path)
    target = os.path.basename(os.path.abspath(args.path.rstrip("/"))) or args.path
    bom = cbom.build(findings, target, spec_version=args.cyclonedx_version)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(bom, fh, indent=2)
        print(f"CBOM written to {args.output}", file=sys.stderr)

    if args.format == "json":
        print(json.dumps(bom, indent=2))
    elif args.format == "md":
        print(report.markdown(findings, target))
    else:
        print(report.terminal(findings, target, color=not args.no_color))

    if args.fail_on_vulnerable:
        for f in findings:
            a = lookup(f.algo_key)
            if a and a.quantum_status in ("vulnerable", "broken_classical"):
                return EXIT_FINDINGS
    return EXIT_CLEAN


def _run_assessment(args) -> int:
    try:
        document = readiness.assess(
            args.path, max_file_bytes=args.max_file_bytes,
            policy_path=args.policy, evidence_path=args.evidence,
            trust_roster_path=args.trust_roster,
            trust_roster_sha256=args.trust_roster_sha256,
            signed_reviews_path=args.signed_reviews,
            evidence_root=args.evidence_root,
            audit_chain_path=args.audit_chain,
            expected_audit_head=args.expected_audit_head,
            identity_registry_path=args.identity_registry,
            identity_registry_sha256=args.identity_registry_sha256,
            oidc_trust_path=args.oidc_trust,
            oidc_trust_sha256=args.oidc_trust_sha256,
            id_tokens_path=args.oidc_tokens,
            witness_roster_path=args.witness_trust,
            witness_roster_sha256=args.witness_trust_sha256,
            witness_receipt_path=args.witness_receipt)
    except (ValueError, OSError) as exc:
        print(f"error: cannot assess target: {exc}", file=sys.stderr)
        return EXIT_ERROR

    encoded = json.dumps(document, indent=2) + "\n"
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(encoded)
        except OSError as exc:
            print(f"error: cannot write assessment: {exc}", file=sys.stderr)
            return EXIT_ERROR
        print(f"Assessment written to {args.output}", file=sys.stderr)
    else:
        print(encoded, end="")
    return EXIT_CLEAN  # Success means report generated, NEVER migration authorization.


def _run_audit_build(args) -> int:
    """Create a local audit chain only after signed attestations verify.

    The printed head MUST be retained independently to detect later rollback.
    This does not modify any source repository, key, or customer system.
    """
    try:
        from . import assurance, governance
        result = assurance.verify(
            args.policy, args.evidence, args.trust_roster,
            args.trust_roster_sha256, args.signed_reviews, args.evidence_root)
        manifest, digest = governance._read_manifest(args.signed_reviews, "signed reviews")
        if digest != result["signedManifestSha256"]:
            raise ValueError("Signed-review file changed during audit generation")
        chain = assurance.build_audit(manifest["reviews"])
        data = (json.dumps(chain, indent=2) + "\n").encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(args.output, flags, 0o600)
        except OSError as exc:
            raise ValueError("Audit output must be a new local file: " + exc.__class__.__name__) from exc
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
        except OSError:
            try:
                os.unlink(args.output)
            except OSError:
                pass
            raise
        head = chain["events"][-1]["hash"]
        print("Audit created. Independently retain this head SHA-256:", head)
        print("No migration or production authorization was issued.")
        return EXIT_CLEAN
    except (ValueError, OSError) as exc:
        print("error: cannot build audit: " + str(exc), file=sys.stderr)
        return EXIT_ERROR


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cryptoscan",
        description="Discover cryptographic assets in a codebase and emit a "
                    "CycloneDX CBOM with post-quantum risk classification.")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a file or directory")
    s.add_argument("path", help="file or directory to scan")
    s.add_argument("-o", "--output", help="write CycloneDX CBOM JSON to this file")
    s.add_argument("--cyclonedx-version", "--spec-version", dest="cyclonedx_version",
                   choices=["1.6", "1.7"], default="1.6",
                   help="CycloneDX CBOM specification version (default: 1.6; 1.7 includes registry algorithm families)")
    s.add_argument("-f", "--format", choices=["terminal", "md", "json"],
                   default="terminal", help="report written to stdout")
    s.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    s.add_argument("--fail-on-vulnerable", action="store_true",
                   help="exit non-zero if quantum-vulnerable assets are found (CI gate)")
    s.set_defaults(func=_run_scan)

    a = sub.add_parser(
        "assess", help="read-only enterprise migration readiness assessment (JSON)")
    a.add_argument("path", help="local source file or directory to assess")
    a.add_argument("-o", "--output", help="write JSON report to a local file")
    a.add_argument("--policy", help="local versioned governance policy JSON (advisory, never authorizes migration)")
    a.add_argument("--evidence", help="local evidence-reference manifest JSON (requires --policy)")
    a.add_argument("--trust-roster", help="independently controlled trusted Ed25519 reviewer roster")
    a.add_argument("--trust-roster-sha256", help="roster digest copied from an independent trusted source")
    a.add_argument("--signed-reviews", help="local Ed25519 signed review/attestation manifest")
    a.add_argument("--evidence-root", help="directory holding local evidence documents for SHA-256 checks")
    a.add_argument("--audit-chain", help="optional review audit hash chain (read-only)")
    a.add_argument("--expected-audit-head", help="head SHA-256 kept independently to detect rollback")
    a.add_argument("--identity-registry", help="independently pinned reviewer OIDC subject and public-key lifecycle registry")
    a.add_argument("--identity-registry-sha256", help="trusted SHA-256 of identity registry bytes")
    a.add_argument("--oidc-trust", help="pinned issuer public-key trust JSON (offline EdDSA or RS256)")
    a.add_argument("--oidc-trust-sha256", help="trusted SHA-256 of OIDC issuer trust bytes")
    a.add_argument("--oidc-tokens", help="short-lived OIDC ID token assertions bound to signed review manifest")
    a.add_argument("--witness-trust", help="independently pinned audit witness public-key trust JSON")
    a.add_argument("--witness-trust-sha256", help="trusted SHA-256 of audit witness trust bytes")
    a.add_argument("--witness-receipt", help="Ed25519-signed external audit witness receipt JSON")
    a.add_argument("--max-file-bytes", type=int, default=2 * 1024 * 1024,
                   help="per-file scan limit, 1 to 104857600 bytes (default: 2097152)")
    a.set_defaults(func=_run_assessment)

    audit = sub.add_parser("audit-build",
                           help="create a local hash-chained record of verified reviews")
    audit.add_argument("--policy", required=True)
    audit.add_argument("--evidence", required=True)
    audit.add_argument("--trust-roster", required=True)
    audit.add_argument("--trust-roster-sha256", required=True)
    audit.add_argument("--signed-reviews", required=True)
    audit.add_argument("--evidence-root", required=True)
    audit.add_argument("-o", "--output", required=True,
                       help="new audit JSON file (existing files are never overwritten)")
    audit.set_defaults(func=_run_audit_build)
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
