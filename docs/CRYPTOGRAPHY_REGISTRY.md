# CycloneDX Cryptography Registry support

**Status:** Implemented on `main` as an opt-in 1.7 emitter. The published GitHub Action `v1.2.0` and PyPI package `0.1.2` have not changed.

Sources:
- [Official registry and family/variant patterns](https://cyclonedx.org/registry/cryptography/)
- [CycloneDX 1.7 JSON specification](https://cyclonedx.org/docs/1.7/json/)
- [Pinned upstream 1.7 schema tag](https://github.com/CycloneDX/specification/tree/1.7/schema)

## Use it

```bash
pqscan scan ./src --cyclonedx-version 1.7 -o cbom-1.7.json
python -m cryptoscan scan ./src --spec-version 1.7 -f json
```

The Action checked out from `main` supports:

```yaml
- uses: munnamihir/cryptoscan-pqc@main
  with:
    path: .
    cyclonedx-version: "1.7"
```

For production, **pin a reviewed commit SHA** rather than `@main` until a tagged release is published. Existing consumers receive 1.6 by default and the old tagged releases remain unchanged.

## Deterministic mapping

`cryptoscan/registry.py` contains a **curated mapping** from existing scanner finding keys to the 1.7 registry. It does not parse modes, curves, salts, key sizes, or signature algorithms from source snippets.

| Detection | CycloneDX 1.7 name | Registry family | Parameter set |
| --- | --- | --- | --- |
| `aes-128` | `AES-128` | `AES` | `128` |
| `sha256` | `SHA-256` | `SHA-2` | `256` |
| `ed25519` | `Ed25519` | `EdDSA` | Not inferred |
| `x25519` | `x25519` | `ECDH` | Not inferred |
| `ml-kem-768` | `ML-KEM-768` | `ML-KEM` | `768` |
| `ml-kem` | `ML-KEM` | `ML-KEM` | Not inferred |
| `3des` | `3DES` | `3DES` | Not inferred |
| `rsa` | `RSA` | **Omitted** | Omitted |
| `ecc` | `Elliptic-curve crypto` | **Omitted** | Omitted |
| `falcon`, `hqc`, `scrypt`, `argon2` | Existing scanner name | **Omitted** in pinned 1.7 enum | Omitted |

A generic RSA token cannot distinguish encryption schemes (`RSAES-OAEP` etc.) from signature schemes (`RSASSA-PSS` etc.). Guessing would create a misleading CBOM; we retain the generic name but leave `algorithmFamily` absent. Likewise, a detector that sees only `AES` must not infer AES-128 versus AES-256 or GCM versus CBC. Registry names for more precise algorithms are only assigned when a detector established that precise normalized key.

Some families (including variants introduced in newer registry updates) may be absent from the pinned 1.7 enum. Omission is intentional and is verified in CI. A missing family is **not** an unsupported cryptographic algorithm or a finding error; it is incomplete classification evidence.

## Validation and compatibility

- 1.6 output retains its historical component names and **does not include** 1.7-only fields.
- 1.7 output is checked against the official, vendored CycloneDX 1.7 JSON schema and matching `cryptography-defs` registry enum, using no network calls.
- Unsupported specification values fail fast.
- The interactive dashboard can display the 1.7 registry family, when present; an absent family remains "Unspecified".
- Neither output is a vulnerability verdict or proof that the algorithm is actively used.

The mapping can evolve independently from the CLI, but additions must pass tests for every known detector key against the official schema. Do not add unverified abbreviations or infer parameter sets from the recommended migration target.
