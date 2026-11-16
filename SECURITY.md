# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities privately to the repository owner. Do not open
a public issue for an unpatched trust-root or parser problem.

## Trust-root updates

`webpkiz` is a compiled-in snapshot of the Mozilla Included CA Certificate
Report. It is not a live trust service.

- Monthly scheduled updates open a pull request with a new dated CCADB CSV and
  regenerated `src/data.zig`.
- A Mozilla distrust or removal that affects TLS server authentication should
  be shipped as a patch release as soon as it is published.
- Consumers must rebuild and redeploy to pick up a new snapshot.

## Scope

This repository owns root data generation and the Zig data surface. TLS
verification, hostname matching, and chain policy are implemented by the
consumer (`vail`/`netz`). Platform-native verification is delegated to
macOS Security.framework or Windows CryptoAPI by the consumer.
