"""Curated CycloneDX v1.7 Cryptography Registry naming for scanner findings.

Pinned to the registry family enumeration in CycloneDX specification tag 1.7.
See https://cyclonedx.org/registry/cryptography/

Only map information that the normalized detection key actually establishes.
Notably, generic RSA cannot distinguish RSAES-OAEP / PKCS1 from RSASSA-PSS /
PKCS1, and generic ECC does not determine ECDH / ECDSA. In those cases
algorithmFamily is deliberately absent. Never invent a key size, mode,
elliptic curve, digest, parameter set, or NIST variant.
"""

from typing import NamedTuple, Optional


class RegistryName(NamedTuple):
    name: str
    family: Optional[str]
    parameter_set_identifier: Optional[str] = None


# Names/families follow the upstream registry examples and accepted v1.7 enum.
# Unlisted keys retain knowledge.py's human-readable names with no family.
V17 = {
    "dsa": RegistryName("DSA", "DSA"),
    "dh": RegistryName("FFDH", "FFDH"),  # detector matches finite-field DH APIs
    "ecdh": RegistryName("ECDH", "ECDH"),
    "ecdsa": RegistryName("ECDSA", "ECDSA"),
    "ed25519": RegistryName("Ed25519", "EdDSA"),
    "x25519": RegistryName("x25519", "ECDH"),
    "elgamal": RegistryName("ElGamal", "ElGamal"),
    "aes-128": RegistryName("AES-128", "AES", "128"),
    "aes-192": RegistryName("AES-192", "AES", "192"),
    "aes-256": RegistryName("AES-256", "AES", "256"),
    "aes": RegistryName("AES", "AES"),  # no key size detected
    "chacha20": RegistryName("ChaCha20", "ChaCha20"),
    "3des": RegistryName("3DES", "3DES"),
    "des": RegistryName("DES", "DES"),
    "rc4": RegistryName("RC4", "RC4"),
    "blowfish": RegistryName("Blowfish", "Blowfish"),
    "md5": RegistryName("MD5", "MD5"),
    "sha1": RegistryName("SHA-1", "SHA-1"),
    "sha256": RegistryName("SHA-256", "SHA-2", "256"),
    "sha384": RegistryName("SHA-384", "SHA-2", "384"),
    "sha512": RegistryName("SHA-512", "SHA-2", "512"),
    "sha3": RegistryName("SHA-3", "SHA-3"),  # exact SHA-3 output length unknown
    "pbkdf2": RegistryName("PBKDF2", "PBKDF2"),
    "bcrypt": RegistryName("bcrypt", "bcrypt"),
    "ml-kem": RegistryName("ML-KEM", "ML-KEM"),  # unspecified parameter set
    "ml-kem-512": RegistryName("ML-KEM-512", "ML-KEM", "512"),
    "ml-kem-768": RegistryName("ML-KEM-768", "ML-KEM", "768"),
    "ml-kem-1024": RegistryName("ML-KEM-1024", "ML-KEM", "1024"),
    "ml-dsa": RegistryName("ML-DSA", "ML-DSA"),  # no 44/65/87 inferred
    "ml-dsa-44": RegistryName("ML-DSA-44", "ML-DSA", "44"),
    "ml-dsa-65": RegistryName("ML-DSA-65", "ML-DSA", "65"),
    "ml-dsa-87": RegistryName("ML-DSA-87", "ML-DSA", "87"),
    "slh-dsa": RegistryName("SLH-DSA", "SLH-DSA"),  # no variant inferred
}


def registry_name(algo_key: str) -> Optional[RegistryName]:
    """Return known registry metadata, or None when family is ambiguous/absent."""
    return V17.get(algo_key)
