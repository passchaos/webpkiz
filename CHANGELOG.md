# Changelog

## 0.1.0

- Initial Mozilla CCADB TLS trust-anchor snapshot (2026-11-16).
- 112 TLS server trust anchors.
- Full DER certificates plus Mozilla-applied name constraints.
- Deterministic generator and pinned CCADB CSV.
- CI, monthly update pull requests, and tag-based releases.

Update policy:

- Root data is refreshed monthly from CCADB.
- Security-relevant removals or distrust changes can ship immediately in a
  patch release; the generator and snapshot date are recorded in `src/data.zig`.
