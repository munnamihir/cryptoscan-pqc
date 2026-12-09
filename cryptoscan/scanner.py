"""Walk a target file or directory, apply detection rules, and collect findings."""

import os
from dataclasses import dataclass, field
from typing import List

from . import detectors
from .knowledge import lookup, SEVERITY


@dataclass
class Occurrence:
    path: str
    line: int
    evidence: str


@dataclass
class Finding:
    algo_key: str
    occurrences: List[Occurrence] = field(default_factory=list)


GENERICS = {"ml-kem", "ml-dsa", "aes"}


def _collapse(keys: set) -> set:
    out = set(keys)
    for g in GENERICS:
        if g in out and any(k != g and k.startswith(g) for k in out):
            out.discard(g)
    return out


def _is_text_file(path: str) -> bool:
    ext = os.path.splitext(path)[1].lower()
    if ext in detectors.TEXT_EXTS:
        return True
    return ext == "" and os.path.getsize(path) < 256 * 1024


def _candidate_files(target: str):
    """Yield (filename, scan_root), supporting both files and directories."""
    scan_root = os.path.abspath(target)
    if os.path.isfile(scan_root):
        yield scan_root, os.path.dirname(scan_root)
        return
    for root, dirs, files in os.walk(scan_root):
        dirs[:] = [d for d in dirs if d not in detectors.SKIP_DIRS]
        for fname in files:
            yield os.path.join(root, fname), scan_root


def scan(target: str) -> List[Finding]:
    """Return findings aggregated by algorithm, sorted by severity then name."""
    findings = {}
    for fpath, scan_root in _candidate_files(target):
        try:
            if not _is_text_file(fpath):
                continue
            with open(fpath, "r", encoding="utf-8", errors="ignore") as handle:
                for lineno, line in enumerate(handle, 1):
                    matched = {rule.algo for rule, rx in detectors.COMPILED if rx.search(line)}
                    for algo_key in _collapse(matched):
                        finding = findings.setdefault(algo_key, Finding(algo_key))
                        finding.occurrences.append(
                            Occurrence(os.path.relpath(fpath, scan_root), lineno, line.strip()[:160])
                        )
        except (OSError, ValueError):
            continue

    def sort_key(finding: Finding):
        algo = lookup(finding.algo_key)
        severity = SEVERITY.get(algo.quantum_status, 0) if algo else 0
        return (-severity, algo.name if algo else finding.algo_key)

    return sorted(findings.values(), key=sort_key)


# Read-only scanner mode for coverage-aware readiness assessments. This does
# NOT change the historical scan() results or the published Action contract.
# Relative file paths can contain sensitive information; handle reports as
# potentially confidential.

def scan_with_coverage(target: str, max_file_bytes: int = 2 * 1024 * 1024):
    """Return (findings, coverage); fail closed on excluded/unreadable files.

    Coverage measures the reachable requested directory only. It cannot attest
    to runtime processes, upstream dependencies, secrets in external stores,
    network endpoints, or cryptographic hardware. Exclusions are explicit.
    """
    if max_file_bytes < 1 or max_file_bytes > 100 * 1024 * 1024:
        raise ValueError("max_file_bytes must be between 1 and 104857600")
    root = os.path.abspath(target)
    if not os.path.isfile(root) and not os.path.isdir(root):
        raise ValueError("assessment target must be an existing regular file or directory")
    if os.path.islink(root):
        raise ValueError("symlink assessment targets are not permitted")

    coverage = {
        "targetKind": "file" if os.path.isfile(root) else "directory",
        "discoveredFiles": 0,
        "scannedFiles": 0,
        "skippedFiles": 0,
        "excludedDirectories": 0,
        "skipReasons": {},
        "examples": [],
        "examplesTruncated": False,
        "maxFileBytes": max_file_bytes,
        "scopeCoverage": "incomplete",
    }
    found = {}

    def excluded(path, reason, directory=False):
        if directory:
            coverage["excludedDirectories"] += 1
        else:
            coverage["skippedFiles"] += 1
        coverage["skipReasons"][reason] = coverage["skipReasons"].get(reason, 0) + 1
        if len(coverage["examples"]) < 100:
            coverage["examples"].append({"path": path, "reason": reason})
        else:
            coverage["examplesTruncated"] = True

    def files_to_inspect():
        if os.path.isfile(root):
            yield root, os.path.dirname(root)
            return
        for folder, dirs, files in os.walk(root, topdown=True, followlinks=False):
            for directory in sorted(list(dirs)):
                full = os.path.join(folder, directory)
                relative = os.path.relpath(full, root)
                if os.path.islink(full):
                    dirs.remove(directory)
                    excluded(relative, "symlink-directory", directory=True)
                elif directory in detectors.SKIP_DIRS:
                    dirs.remove(directory)
                    excluded(relative, "policy-excluded-directory", directory=True)
            dirs.sort()
            for name in sorted(files):
                yield os.path.join(folder, name), root

    for path, scan_root in files_to_inspect():
        coverage["discoveredFiles"] += 1
        relpath = os.path.relpath(path, scan_root)
        if os.path.islink(path):
            excluded(relpath, "symlink-file")
            continue
        try:
            if not os.path.isfile(path):
                excluded(relpath, "non-regular-file")
                continue
            if not _is_text_file(path):
                excluded(relpath, "unsupported-file-type")
                continue
            if os.stat(path).st_size > max_file_bytes:
                excluded(relpath, "file-size-limit")
                continue

            # Stage all file matches before marking a file as successfully scanned.
            # A decoding/I/O failure must not leave partial findings in the report.
            staged = {}
            with open(path, "r", encoding="utf-8", errors="strict") as handle:
                for lineno, line in enumerate(handle, 1):
                    matched = {rule.algo for rule, rx in detectors.COMPILED if rx.search(line)}
                    for key in _collapse(matched):
                        staged.setdefault(key, []).append(
                            Occurrence(relpath, lineno, line.strip()[:160])
                        )
            coverage["scannedFiles"] += 1
            for key, occurrences in staged.items():
                found.setdefault(key, Finding(key)).occurrences.extend(occurrences)
        except (OSError, UnicodeError, ValueError):
            excluded(relpath, "read-or-decode-error")

    # A successful scan of reachable files is not a complete application
    # inventory. We only state whether the *requested traversal* had gaps.
    if (coverage["scannedFiles"] > 0 and coverage["skippedFiles"] == 0
            and coverage["excludedDirectories"] == 0):
        coverage["scopeCoverage"] = "no-local-gaps-observed"

    def sort_key(finding):
        algo = lookup(finding.algo_key)
        severity = SEVERITY.get(algo.quantum_status, 0) if algo else 0
        return (-severity, algo.name if algo else finding.algo_key)

    return sorted(found.values(), key=sort_key), coverage
