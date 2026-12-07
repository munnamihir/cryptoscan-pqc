# CycloneDX schema fixture

`bom-1.6.schema.json` is the unmodified upstream CycloneDX specification
schema from tag `1.6.2`:
https://github.com/CycloneDX/specification/blob/1.6.2/schema/bom-1.6.schema.json

The schema is published under the Apache License 2.0:
https://www.apache.org/licenses/LICENSE-2.0

This snapshot is used for **offline test-time validation**, not at runtime.

## CycloneDX v1.7 schema fixtures

The following files are unmodified JSON data parsed and reserialized from the official [CycloneDX/specification](https://github.com/CycloneDX/specification) **`1.7` git tag**:

- `bom-1.7.schema.json`
- `cryptography-defs.schema.json`
- `spdx.schema.json`
- `jsf-0.82.schema.json`

All four are Apache-2.0 licensed by their upstream project and checked in for **offline schema validation**. The registry itself may evolve independently: families available in a newer registry revision are **not automatically valid** against this pinned 1.7 schema. Do not add an unrecognized family field just because the name is cryptographic.
