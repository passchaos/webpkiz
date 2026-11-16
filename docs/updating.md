# Updating the root snapshot

The scheduled `Update Mozilla roots` workflow performs these steps monthly and
opens a pull request. The same steps work locally.

1. Fetch the current Mozilla Included CA Certificate Report into a dated
   snapshot:

   ```sh
   date="$(date -u +%F)"
   curl -fsSL -o "data/ccadb-${date}.csv" \
     'https://ccadb.my.salesforce-sites.com/mozilla/IncludedCACertificateReportPEMCSV'
   ```

2. Regenerate the Zig data with that snapshot date:

   ```sh
   python3 tools/generate_roots.py \
     --input "data/ccadb-${date}.csv" \
     --as-of "${date}"
   ```

3. Inspect the generated header. It records the source URL, snapshot date,
   CCADB CSV SHA-256, and anchor count.

4. Run the package tests:

   ```sh
   zig build test
   ```

5. Verify the committed snapshot matches the generator:

   ```sh
   python3 tools/generate_roots.py \
     --check \
     --input "data/ccadb-${date}.csv" \
     --as-of "${date}"
   ```

The generator mirrors `rustls/webpki-roots` filtering:

- the `Websites` trust bit is required;
- a TLS distrust date keeps the anchor for a 398-day grace period;
- the upstream exclusion list is honored (currently empty);
- Mozilla-applied name constraints are emitted separately because they are not
  encoded in the root certificate.

Do not hand-edit `src/data.zig`. The generated file is deterministic for a
given CSV and snapshot date. Keep the dated CSV in `data/` so CI can reproduce
the snapshot without depending on the live CCADB report.

## Release cadence

- Monthly root refresh pull request.
- Patch release immediately for a Mozilla TLS distrust/removal that affects
  server authentication.
- Tag releases as `vX.Y.Z`; the `Release` workflow reruns generation checks and
  tests before publishing.
