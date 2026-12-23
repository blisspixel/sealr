# TAR compatibility pilot corpus

This directory defines a deterministic 1,500-artifact compatibility pilot (`1,000` PyPI source distributions and `500` crates.io `.crate` archives) drawn from pinned [tar-minefield](https://github.com/haampie/tar-minefield) repository sample lists at commit `d56b76fa5081b0776e44484d2bef76ac9e279f12` (Zenodo parent DOI `10.5281/zenodo.23617964`, version DOI `10.5281/zenodo.23732241`).

The pilot measures Sealr's v1 and v2 gzip-TAR profile admission matrix and investigates every refusal cluster at or above 1% of either sample without modifying parser code or adding recovery fallbacks. It is a reproducible seeded baseline, not a population-prevalence estimate.

## Provenance and safety bounds

- Upstream lists: `contrib/data/pypi/2026-10-24/sample.jsonl` (`10,000` rows, `9,991` `.tar.gz`, `8` `.tar.bz2`, `1` `.tgz`) and `contrib/data/crates/2026-10-25/sample.jsonl` (`5,000` `.crate` rows).
- Deterministic selection: candidates within each origin are ranked ascending by `sha256("sealr.tar-census-pilot.v1:" + origin + ":" + sha256)`, selecting the first `1,000` reachable PyPI `.tar.gz` archives (`<= 64 MiB`) and first `500` reachable `.crate` archives (`<= 64 MiB`). During curation, `17` PyPI entries exceeded `64 MiB`, `9` non-`.tar.gz` PyPI entries were excluded, and `4` `.crate` entries were HTTP-unavailable; all `1,500` selected archives matched their declared SHA-256 digests.
- Acquisition guardrails: [`scripts/acquire_tar_corpus.py`](../../../scripts/acquire_tar_corpus.py) allows only direct HTTPS URLs on `files.pythonhosted.org` (`pypi`) and `static.crates.io` (`crates`), rejects all HTTP redirects, enforces the `64 MiB` cap while streaming, checks exact SHA-256 digests before atomic commit into `.research/tar`, and never extracts or executes archive contents.
- Offline report bounds: `report-v1.json` and [`docs/tar-compatibility-pilot.md`](../../../docs/tar-compatibility-pilot.md) bind the manifest SHA-256, `Policy::default_v7()` digest, and all six gzip-TAR profile digests so CI verifies canonical serialization, outcome consistency, and summary rollups offline without storing raw third-party archives in Git.

## Reproduce

From the repository root:

```powershell
python scripts/acquire_tar_corpus.py fetch `
  --manifest tests/corpus/tar/manifest-v1.json `
  --cache .research/tar `
  --workers 8
cargo run --release --locked -p sealr-tar-inventory-v1 --bin tar_inventory_v1 -- analyze `
  tests/corpus/tar/manifest-v1.json `
  .research/tar `
  tests/corpus/tar/report-v1.json `
  docs/tar-compatibility-pilot.md
cargo run --locked -p sealr-tar-inventory-v1 --bin tar_inventory_v1 -- verify `
  tests/corpus/tar/manifest-v1.json `
  tests/corpus/tar/report-v1.json `
  docs/tar-compatibility-pilot.md
```
