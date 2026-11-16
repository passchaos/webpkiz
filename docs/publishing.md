# Publishing webpkiz

The repository is source-only; there is no binary artifact to upload. The
release workflow runs on `v*` tags after the generation check and tests pass.

## First push

Create the GitHub repository, then connect this checkout:

```sh
git remote add origin git@github.com:passchaos/webpkiz.git
git push -u origin main
```

If the repository is private, give `NETZ_DEPENDENCIES_TOKEN` read access so
Netz CI can check out the pinned commit.

## Release

```sh
git tag v0.1.0
git push origin v0.1.0
```

The `Release` workflow reruns:

- `python3 tools/generate_roots.py --check --input data/ccadb-2026-11-16.csv --as-of 2026-11-16`
- `zig build test`

Then it publishes release notes.

## Netz integration

Netz CI pins a webpkiz commit in `.github/workflows/ci.yml` and
`tools/release/source_archive.py`. When publishing a new webpkiz snapshot:

1. Merge the monthly root-update pull request.
2. Run `zig build test` in webpkiz.
3. Update the pinned webpkiz commit in netz CI and `source_archive.py`.
4. Run `zig build verify-release-source` in netz before tagging.
