# Security Policy

CryptoScan scans untrusted source text and generates reports. Treat both source repositories and CBOM data as potentially sensitive.

## Supported versions

The currently published GitHub Action is `v1.2.0`. Earlier releases may receive fixes at maintainers' discretion. Use pinned, reviewed version tags in production workflows.

## Reporting a vulnerability

**Do not post exploit details, secrets, credentials, private code or private CBOMs in public GitHub issues.**

Check the repository's **Security** tab for **Report a vulnerability** / private vulnerability reporting. If that option is enabled, submit a private report through it. If the feature isn't available, open a public issue requesting a confidential contact method *without including vulnerability details or reproduction artifacts*.

## Security and privacy model

- Detection is heuristic and does not attest that a reported algorithm is actively used or exploitable.
- The offline dashboard parses imported CBOMs in your browser; it does not post those files to a reporting backend.
- A generated standalone HTML dashboard embeds CBOM content, including file paths and line references. Treat it as sensitive if the underlying report is sensitive.
- GitHub Actions artifacts inherit repository access/retention controls; anyone who can access them may read the reports.
- The public example uses hand-curated, synthetic evidence derived from checked-in intentionally vulnerable fixture files; it is not a real customer scan.
- Scanning a repository does not require executing the scanned application's source code.

## Scope

We welcome responsible reports about Action input safety, CBOM/output injection, disclosure of sensitive data and other vulnerabilities in CryptoScan code or workflows. We do not accept reports about vulnerabilities in scanned third-party repositories through this project.
