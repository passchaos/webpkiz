# webpkiz

Compiled-in Mozilla CCADB TLS trust anchors for Zig 0.16.

`webpkiz` is the Zig counterpart of Rust's `webpki-roots` / `webpki-root-certs`
data. It lets a TLS client trust the public Web PKI without reading the
operating system certificate store. Unlike a plain PEM bundle, each anchor also
carries the Mozilla-applied name constraints that are not encoded in the root
certificate itself.

```zig
const webpkiz = @import("webpkiz");

for (webpkiz.tls_server_anchors) |anchor| {
    // anchor.der is a full DER-encoded root certificate
    // anchor.subject / anchor.spki are the webpki-style fields
    // anchor.name_constraints is the Mozilla-applied constraint, if any
}
```

## Data

- 112 TLS server trust anchors from the Mozilla Included CA Certificate Report.
- Snapshot date and CCADB SHA-256 are exported as `as_of` and `source_sha256`.
- Full DER certificates, so the same data can feed Zig's
  `std.crypto.Certificate.Bundle` and Vail's X.509 verifier.
- Mozilla-applied `NameConstraints` are kept separately because they are not
  part of the certificate. Consumers must enforce them.
- The exact CCADB CSV for each snapshot is pinned under `data/`.

## Updating

```sh
python3 tools/generate_roots.py \
  --input data/ccadb-2026-11-16.csv \
  --as-of 2026-11-16

python3 tools/generate_roots.py \
  --check \
  --input data/ccadb-2026-11-16.csv \
  --as-of 2026-11-16

zig build test
```

The generator filters roots exactly like `rustls/webpki-roots`: the `Websites`
trust bit is required, a TLS distrust date keeps the root for a 398-day grace
period, and the upstream exclusion list is honored (currently empty).

## Maintenance

- `CI` verifies the generated snapshot, runs tests, and checks formatting.
- `Update Mozilla roots` runs monthly and opens a pull request with a new dated
  CCADB CSV and regenerated `src/data.zig`.
- `Release` runs on `v*` tags and republishes only after generation checks and
  tests pass.
- Security-relevant distrust/removal changes should ship as an immediate patch
  release. See [SECURITY.md](SECURITY.md),
  [docs/updating.md](docs/updating.md), and
  [docs/publishing.md](docs/publishing.md).

## Deployment caveat

A compiled-in root set is only as current as the application binary. It does
not include enterprise CAs installed on the device, and it cannot follow OS
trust-policy changes or revocation data. Applications that cannot ship updates
promptly should use a platform certificate verifier (Vail/Netz expose macOS
Security.framework and Windows CryptoAPI verification). Applications that need
a deterministic, container-friendly trust set can opt into this data.
