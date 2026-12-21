# PQC Crypto Radar

[![CI](https://github.com/nullviper1/pqc-crypto-radar/actions/workflows/ci.yml/badge.svg)](https://github.com/nullviper1/pqc-crypto-radar/actions/workflows/ci.yml)

A payments team sees hybrid key exchange on a recent connection. Can it close the migration task for that service? Its certificate may still use a different algorithm, its application may sign records independently, and its next deployment may run an entirely different build.

PQC Crypto Radar turns approved local exports into **one decision per deployment and cryptographic role**. A service owner gets an action list with reasons, source references and review dates. An architect gets a CycloneDX 1.7 CBOM. A reviewer can sign off on the backlog and see when its evidence has changed.

[Executive PDF](reports/executive.pdf) · [Owner actions](reports/actions.json) · [Evidence register](reports/register.json) · [CBOM](reports/cbom.json) · [Benchmark](docs/benchmark.md)

## See the decision

~~~console
$ crypto-radar demo
Deployment roles 12 with current evidence 7
Observed hybrid on 2 of 4 assets
support certificate_key hold 94
support certificate_signature hold 94
gateway key_exchange review 64
ledger certificate_key hold 64
ledger certificate_signature hold 64
ledger key_exchange hold 64
payouts certificate_key plan 59
payouts certificate_signature plan 59
support key_exchange plan 54
gateway certificate_key plan 34
gateway certificate_signature plan 34
payouts key_exchange recorded 0
~~~

In this modeled register, payouts has a current hybrid session and two certificate tasks. Gateway has both classical and hybrid sessions. Ledger has only a capability list, plus an ownership gap. The scores sort the queue. They do not estimate the probability of a compromise.

<img src="docs/executive.png" alt="One-page sample showing four deployments, seven of twelve roles with current evidence, five holds, one review and five transition plans" width="560">

## Run locally

From a trusted checkout with Python 3.12, create a fresh environment. The development install includes the pinned build backend, test tools and schema validator. The release wheel is also available for runtime use.

~~~sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.txt
python -m pip install --no-deps --no-build-isolation .
crypto-radar demo
crypto-radar sample local
python -m scripts.verify
python -m pytest -q
~~~

On Windows use `py -3.12 -m venv .venv` and `.\.venv\Scripts\Activate.ps1`. Open `local/review.html` or `local/executive.pdf`. Outputs require a new directory. To exercise the image without network access after pulling or loading it, run the demo on a Docker host.

~~~sh
docker compose build
docker run --rm --read-only --network none --cap-drop ALL --tmpfs /tmp:size=32m pqc-crypto-radar:1.0.0 crypto-radar demo
~~~

### From service exports to a handoff

The [input walkthrough](docs/evidence.md) shows a single-deployment manifest using an application CBOM, image SBOM, expected configuration and filtered TLS observations. Both certificate roles are deliberately missing. Expect two holds and one transition task. Use UTF-8 when redirecting JSON.

~~~sh
crypto-radar prepare fixtures/manifest.json > local/request.json
crypto-radar build local/request.json local/service
crypto-radar build fixtures/sample.json local/recheck --live --fail-on-open
~~~

The last command intentionally exits 1 after writing the reports. Use `--live` for present-day review. Without it the CLI reproduces the supplied capture date. Use `crypto-radar diff OLD.json NEW.json` for two normalized snapshots or `crypto-radar rollover OLD.pem NEW.pem` for a fingerprint comparison of public certificate exports.

### Review in CI

The composite Action requires a protected `RADAR_SHA256` for the approved input and defaults to `inventory.json`. It uses the runner clock and blocks on open actions. See the [complete workflow, operator API and recovery runbook](docs/operations.md).

~~~yaml
- uses: nullviper1/pqc-crypto-radar@v1.0.1
~~~

## Why reconcile separate evidence?

[NIST NCCoE](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc) identifies inventory and prioritization as migration work. [BIS Project Leap](https://www.bis.org/publications/project-leap-phase-2-quantum-proofing-payment-systems) tested migration in an operational payment system. A [source inventory](https://github.com/cbomkit/sonar-cryptography) can describe declarations. A [negotiated TLS group](https://developers.cloudflare.com/changelog/post/2026-12-15-tls-client-key-exchange-group/) describes one connection. Neither answers all of a procurement team's questions.

The CLI reads local evidence. It never contacts live targets, launches images, executes candidate code, collects private keys or attempts to infer customer traffic from public roots. Customers supply a defined scope, trusted timestamps, artifact bindings and ownership records.

~~~mermaid
flowchart LR
  A[Code CBOM and image SBOM] --> P[Local projection]
  B[Certificate PEM] --> P
  C[Filtered TLS and configuration] --> P
  D[Deployment scope and owners] --> P
  P --> R[Role and build reconciliation]
  R --> F[CBOM, owner actions, HTML, PDF and SARIF]
  P --> S[Optional FastAPI service]
  S --> R
  S <--> DB[(SQLite register and audit)]
  V[Independent reviewer] --> S
  S --> H[Ed25519 signed report]
~~~

~~~mermaid
stateDiagram-v2
  [*] --> Imported
  Imported --> Hold: missing evidence or owner
  Imported --> Review: conflicting observation
  Imported --> Backlog: recorded, planned or deferred
  Hold --> Imported: newer complete snapshot
  Review --> Imported: corrected snapshot
  Backlog --> Approved: independent review
  Approved --> Recheck: expiry or revocation
  Approved --> Imported: new revision
  Recheck --> Imported: refreshed evidence
  Imported --> Withdrawn: administrator removes register
~~~

| Rule | Weight | Decision and response |
| --- | ---: | --- |
| R1 | 30 | Assign a transition plan for an identified public-key dependency. |
| R2 | 30 | Investigate stale evidence, multiple identities, mixed sessions or configuration drift. |
| R3 | 20 | Assign the missing owner or revisit a lapsed or reassigned exception. |
| R4 | 40 | Hold missing, unclassified or unobserved evidence. |
| R5 | 15 | Prioritize critical services, long planning horizons and third-party dependencies. |

[Scoring and role definitions](docs/evidence.md) specify additional business weights, the 100-point cap and exception handling. Independent approval acknowledges the backlog. It cannot override missing evidence. Evidence can age out while an approval is outstanding.

## Results

The [reproducible study](docs/benchmark.md) covers 1,268 public certificate observations, 153 distinct DER certificates, ten dates and 27,258 candidate pairs across the two held-out transitions. Equal DER bytes define a true join.

| Join method | False joins | Missed joins | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Common name | 24 | 6 | 0.9036 | 0.9740 | 0.9375 |
| Full subject | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| Exact certificate fingerprint | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |

Full subjects tied fingerprints in this sample. A separate same-subject reissue test distinguishes them. All held-out identities had appeared earlier. These figures concern certificate continuity only.

* **Windows and Python 3.12.16.** Across 30 timed bundle parses, p50 was 10.1382 ms and p95 was 16.2608 ms. A future parser may reject some legacy certificate serial numbers.
* **Interoperability.** Three public CBOM examples produced 34 algorithm observations. All exports validated against the pinned CycloneDX schema. All three inventories retained unresolved labels and required review.
* **Service workload.** Twenty modeled revisions of 296 observations each yielded 298.17 ms p95 for signed imports and 151.61 ms p95 for retrieval and verification through local Docker. [Measurements](reports/workload.json)
* **Recovery.** Tests cover concurrent writers, replay, stale source timestamps, signed report tampering, revocation, service restart and restoration with fresh authority.

## Trust boundaries

| Failure | Control | Remaining responsibility |
| --- | --- | --- |
| Wrong build or missing scope | Exact asset and environment, digest and explicit scope reduction | Validate the original scope and bindings independently. |
| Advertised capability mistaken for observed use | Distinct evidence layers and role-specific rules | Supply representative telemetry and preserve gaps. |
| Stale or repeated request | One-use server nonces, intent tickets, revision and source checks | Maintain host time and isolate operator credentials. |
| Misleading or changed approval | Separate roles, pinned signing identity, signed output and live authority check | Historical reports cannot show a later revocation. |
| Loss of sensitive inventories | Local processing, bounded projections, loopback-only service | Secure the host, storage, backups and retention. |

Start as a single-host pilot with an approved local dataset. No customer traffic, legal compliance, enterprise availability, migration completion or paid adoption has been established. Before rollout, verify source mappings and ownership with a second reviewer, test procedure recovery and measure manual review effort.

[Deployment and removal](docs/operations.md) · [Policy and data contracts](docs/evidence.md) · [Public evidence and limits](docs/benchmark.md) · [PolyForm Noncommercial license](LICENSE)

## Commercial use

The code is free for personal, research, educational and other noncommercial use under the [PolyForm Noncommercial License 1.0.0](LICENSE). Using it inside a company, a paid product or a paid service needs a commercial licence: message [@nullviperad](https://x.com/nullviperad) on X. Earlier releases stay under MIT.
