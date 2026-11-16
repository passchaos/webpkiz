# Updating the root snapshot

1. Fetch the current Mozilla Included CA Certificate Report:

   ```sh
   curl -fsSL -o /tmp/ccadb.csv \
     'https://ccadb.my.salesforce-sites.com/mozilla/IncludedCACertificateReportPEMCSV'
   ```

2. Regenerate the Zig data with an explicit snapshot date:

   ```sh
   python3 tools/generate_roots.py --input /tmp/ccadb.csv --as-of YYYY-MM-DD
   ```

3. Inspect the generated header. It records the source URL, snapshot date,
   CCADB CSV SHA-256, and anchor count.

4. Run the package tests:

   ```sh
   zig build test
   ```

5. Verify the committed snapshot matches the generator:

   ```sh
   python3 tools/generate_roots.py --check --input /tmp/ccadb.csv --as-of YYYY-MM-DD
   ```

The generator mirrors `rustls/webpki-roots` filtering:

- the `Websites` trust bit is required;
- a TLS distrust date keeps the anchor for a 398-day grace period;
- the upstream exclusion list is honored (currently empty);
- Mozilla-applied name constraints are emitted separately because they are not
  encoded in the root certificate.

Do not hand-edit `src/data.zig`. The generated file is deterministic for a
given CSV and snapshot date.
