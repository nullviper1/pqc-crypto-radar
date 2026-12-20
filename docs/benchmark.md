# What the replay measures

Can an owner distinguish the same certificate seen again from an addition or removal? The unit is a pair of certificate records across adjacent public archive dates. This study concerns inventory identity. It has no labels for incidents or business readiness.

The [manifest](../fixtures/sources.json) freezes ten [curl Mozilla CA bundle revisions](https://curl.se/docs/caextract.html) from 4 November 2025 through 3 December 2026. Acquisition checked the published SHA-256 files. Keep material governed by [MPL 2.0](https://mozilla.org/MPL/2.0/) outside the repository. The first eight dates are earlier observations. The last two are held out by target date, including the transition to 5 November 2026. All 118 unique holdout certificates also appear in the earlier data. This tests continuity and removal. It cannot measure generalization to unseen certificate families.

An independent standard-library PEM decoder produces DER bytes for the reference. A positive pair has equal DER. For every cross-date pair the measured implementation compares SHA-256 fingerprints through the cryptography X.509 parser. Baselines compare the first common name if present or the full encoded subject. Missing common names never join. Dates and keys recur, so comparisons are not independent trials. No binomial confidence claim is made. All aggregates and per-date counts are in [benchmark.json](../reports/benchmark.json).

| Holdout method | True joins | False joins | Missed joins | True nonmatches | FPR |
| --- | ---: | ---: | ---: | ---: | ---: |
| Common name | 225 | 24 | 6 | 27,003 | 0.0888% |
| Full subject | 231 | 0 | 0 | 27,027 | 0% |
| Certificate SHA-256 | 231 | 0 | 0 | 27,027 | 0% |

The stronger baseline tied. If full subjects already distinguish all the certificates in a client export, there may be no observed reduction in incorrect joins. In the [separate generated reissue test](../tests/test_intake.py), two different public certificates have the same subject. A subject join merges them and certificate identity keeps them separate. A changed fingerprint does not establish that a certificate is a successor. A manager must confirm the deployment binding and any intended overlap.

**Parser behavior.** The ten archives contain 1,268 observations and 153 distinct DER identities. All parsed in this environment. Legacy non-positive serial numbers produced deprecation warnings with the pinned library. Re-run the archive study before a parser upgrade. Never omit a failed bundle from the denominator. Repeated parses measure the local process with warm file data. The p95 is the nearest rank. Peak allocation in the largest bundle was 606,452 bytes in Python tracemalloc. That figure excludes native memory and input bytes.

**Additional evidence.** Three public CBOMs were read using [CycloneDX's CC0 example](https://github.com/CycloneDX/bom-examples/tree/7d9172d00c88c05a8f1ccb90589d111870fc9d86/CBOM/Algorithm) and [CBOMkit's Apache-2.0 examples](https://github.com/cbomkit/cbomkit/tree/f35e45d6449814d71632ec8d109d7a7b2c396841/example). The files contained 5, 11 and 56 components, of which 5, 7 and 22 were algorithm records. All three projections validated against the pinned [CycloneDX 1.7 JSON Schema](https://github.com/CycloneDX/specification/blob/52dc6af1178c975df9b4e880ed34fee682daa7de/schema/bom-1.7.schema.json). All three had unresolved labels requiring review. The schema registry operates offline and rejects unregistered references. Only the references used by this output profile are supplied.

The twenty [policy regressions](../fixtures/benchmark_data.json) are controlled examples. A separate TLS 1.3 test uses in-memory SSL connections with an ephemeral local test identity. It supplies the negotiated cipher only and checks that no key-exchange group is inferred. There is no real customer telemetry, adjudicated enterprise backlog, measured analyst time or measured client false-block rate. Hybrid and owner examples are modeled.

## Reproduction

Use Python 3.12 and the development install. Commands below run at the repository root. Only the source acquisition step uses the network. The directory is outside the checkout. The importer accepts the pinned source hashes and does not replace files.

~~~sh
python -m scripts.sources ../pqc-data
python scripts/evaluate.py ../pqc-data
python -m scripts.verify --schema ../pqc-data
crypto-radar rollover ../pqc-data/2026-11-05.pem ../pqc-data/2026-12-03.pem
python -m pytest -q
~~~

The expected last transition has 113 continuing, five removed and zero added. For the live workload, start the disposable stack from [operations](operations.md) first and retain its Compose environment variables. Then run `python -m scripts.workload ../pqc-data`. Use `--write` with the workload or evaluator only when deliberately refreshing results.

The [measured loopback workload](../reports/workload.json) reuses the oldest 148-root bundle as one modeled service with two configured roles, 296 facts and 20 successive revisions. The import clock is a modeled observation time. The original archive date remains in the report. Each iteration uses new HTTP clients, signed challenges, a SQLite transaction and an independently verified report. Both roles require review because the synthetic scope contains many identities. Times include host-to-Docker overhead. The study measures sequential latency, not a throughput target. Use the parallel-writer test to verify conflict behavior.
