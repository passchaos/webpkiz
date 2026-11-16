# Pinned CCADB snapshots

`ccadb-YYYY-MM-DD.csv` is the exact Mozilla Included CA Certificate Report used
to generate `src/data.zig` for that snapshot.

- Source:
  `https://ccadb.my.salesforce-sites.com/mozilla/IncludedCACertificateReportPEMCSV`
- Data license: CDLA-2.0-Permissive
- Usage terms: https://www.ccadb.org/rootstores/usage#ccadb-data-usage-terms
- Current snapshot SHA-256:
  `c118c158d5a67689ab2d89bf863c442a7c376d56d67d8351718743991c6b392b`

The pinned CSV makes regeneration and CI verification deterministic:

```sh
python3 tools/generate_roots.py \
  --input data/ccadb-2026-11-16.csv \
  --as-of 2026-11-16
python3 tools/generate_roots.py \
  --check \
  --input data/ccadb-2026-11-16.csv \
  --as-of 2026-11-16
```

The scheduled update workflow adds a new dated CSV and regenerates
`src/data.zig`; do not edit either by hand.
