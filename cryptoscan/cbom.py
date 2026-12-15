"""Build a CycloneDX 1.6 or 1.7 Cryptographic Bill of Materials (CBOM)."""

import datetime
import uuid
from typing import List

from . import __version__
from .knowledge import lookup
from .registry import registry_name
from .scanner import Finding

SPEC_VERSION = "1.6"  # backward-compatible default
SUPPORTED_SPEC_VERSIONS = ("1.6", "1.7")
TOOL_NAME = "cryptoscan-pqc"


def _component(finding: Finding, spec_version: str = SPEC_VERSION) -> dict:
    algo = lookup(finding.algo_key)
    algo_props = {"primitive": algo.primitive if algo else "unknown"}
    if algo and algo.classical_bits is not None:
        algo_props["classicalSecurityLevel"] = algo.classical_bits
    # Unknown parameter sets must not be assigned a security category.\n    if algo and algo.nist_quantum_level is not None:\n        algo_props["nistQuantumSecurityLevel"] = algo.nist_quantum_level
    display_name = algo.name if algo else finding.algo_key
    if spec_version == "1.7":
        designation = registry_name(finding.algo_key)
        if designation:
            display_name = designation.name
            if designation.family:
                algo_props["algorithmFamily"] = designation.family
            if designation.parameter_set_identifier is not None:
                algo_props["parameterSetIdentifier"] = designation.parameter_set_identifier

    crypto_props = {"assetType": "algorithm", "algorithmProperties": algo_props}
    if algo and algo.oid:
        crypto_props["oid"] = algo.oid
    props = [{"name": "cryptoscan:quantumStatus",
              "value": algo.quantum_status if algo else "unknown"}]
    if algo and algo.recommendation:
        props.append({"name": "cryptoscan:recommendation", "value": algo.recommendation})
    if algo and algo.replacement:
        props.append({"name": "cryptoscan:replacement", "value": algo.replacement})
    occurrences = [{"location": o.path, "line": o.line} for o in finding.occurrences]
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/algorithm/{finding.algo_key}",
        "name": display_name,
        "cryptoProperties": crypto_props,
        "properties": props,
        "evidence": {"occurrences": occurrences},
    }


def build(findings: List[Finding], target_name: str,
          spec_version: str = SPEC_VERSION) -> dict:
    if spec_version not in SUPPORTED_SPEC_VERSIONS:
        raise ValueError("Unsupported CycloneDX version: " + str(spec_version))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [
                {"type": "application", "name": TOOL_NAME, "version": __version__}
            ]},
            "component": {"type": "application", "name": target_name},
        },
        "components": [_component(f, spec_version=spec_version) for f in findings],
    }
