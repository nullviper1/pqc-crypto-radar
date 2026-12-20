# Evidence contract and decision rules

The primary key for a deployment is an exact pair of asset and environment, scoped to a tenant and project in service mode. Only observations tied to the deployment's selected artifact SHA-256 can count toward current evidence. Each asset specifies required roles. Extra roles are retained and evaluated. Use stable pseudonyms. Treat each import as a complete snapshot.

## Input routes

| Input | Handling | What it cannot establish |
| --- | --- | --- |
| Code CycloneDX JSON 1.6 or 1.7 | Top-level algorithm components enter the application role as declared | Reachability and use |
| Image CycloneDX JSON 1.6 or 1.7 | Same projection plus named library providers such as openssl, libssl3 and gnutls | Linkage of a particular application or negotiated protocol |
| Certificate PEM | SHA-256 of DER, public-key label and signature family with OID in two configured roles | Trust, revocation, expiry, serving endpoint or negotiated group |
| Filtered TLS JSON Lines | Optional group and cipher enter separate observed roles. The supported array enters only supported evidence. | A population-level percentage of hybrid connections |
| Configuration JSON Lines | Expected algorithm sets for application, key exchange or cipher | Successful negotiation |

Clone [the manifest](../fixtures/manifest.json) into a private directory beside the exports and edit it there. The manifest selects the artifact, evidence time, provider and source for each file. A single source file must refer to one deployment and observation time. Convert client logs outside the tool using approved projections. For example, copy an edge log's actual negotiated group such as [Cloudflare's connection field](https://developers.cloudflare.com/changelog/post/2026-12-15-tls-client-key-exchange-group/) into `group`. Do not populate it from a capability list. When a field is unknown omit it. Never copy raw application logs, IP addresses, credentials or connection identifiers.

~~~json
{"group":"X25519","cipher":"TLS_AES_128_GCM_SHA256","supported":["X25519MLKEM768"]}
~~~

The example records a classical key exchange and advertised hybrid support. Its hybrid observation count stays zero. The [TLS sample](../fixtures/tls.txt) has an actual modeled hybrid observation. The two differ intentionally.

The [input projection](../radar/intake.py) is deliberately narrower than a general CBOM validator. Use a flat components array with short ASCII labels. A provider requires an exact library name in the allowlist. Non-algorithm components are skipped except for provider names. Unknown algorithms cause a hold. Unsupported media, nested component trees, ambiguous JSON and obvious private material are rejected. Run any full validation required by the producer before submission. Never reintroduce a historical output report as a code export.

The [typed snapshot](../radar/model.py) also accepts direct sanitized input. See [a complete sample](../fixtures/sample.json). An export's raw SHA-256 becomes its evidence reference. Direct input trusts the importer to supply the original reference. The operational envelope contains snapshot, previous and optional acknowledge_scope_change. Periods are UTC epoch seconds. Each new snapshot uses an increasing integer revision. The default window is 30 days and the inclusive lower bound is the review time less the window. Maximum window and maximum exception horizon are each 90 days. For historical local replays the clock defaults to as_of. Live builds and the service re-evaluate against the host clock.

## Interpretation

1. Group by deployment and role. Deduplicate only byte-identical canonical facts. Preserve contradictory references. Sessions repeated with identical source, time and fields are evidence of presence, never traffic counts.
2. Retain stale and other-build records with reasons. Filter those from the evidence basis. For key exchange and cipher, count only observed evidence. Required role coverage is current presence, including unresolved or contested rows. If a population is unknown, do not report fleet coverage.
3. Use the explicit name families in [policy.py](../radar/policy.py). RSA, classical elliptic-curve labels and conventional key agreement trigger a transition task according to this planning profile. The named hybrid groups count only for observed key exchange. Cipher identifiers never fill the key exchange role. Other or unrecognized cipher labels stay unresolved. This mapping follows an inventory policy. It performs no cryptographic strength analysis.
4. A missing owner or missing or unclassified evidence causes a hold. Stale, conflicting, mixed or expired records require review. Multiple configured certificate identities trigger review even in a deliberate overlap. A recognized transition item gets a plan. An exception with matching owner, role, ticket and unexpired deadline may defer that plan. The customer separately verifies the original exception authorization. Missing or conflicting evidence cannot be waived.
5. Recorded means the profile has no outstanding action on that item. It is never a finding of safety. Priorities add unique rule weights R1 to R5, cap at 100 and use the rule outcomes independently. R5 applies to existing issues involving at least 60 months of retention plus lead time, a critical service or an external supplier. Where any flag applies, criticality adds 10, supplier involvement 5 and lead months up to 5. The score is a triage convention. Calibrate it with the service owner.

The signed approval attests to review of a particular migration backlog. A plan may remain open after review. A hold or review blocks approval. Any register replacement clears the previous approval. Changes in assessed evidence due to time, revocation of the importer or reviewer, withdrawal and recovery invalidate current approval. Signed files prove their recorded state at issue. Request a fresh authenticated report before relying on current status.

## Export map

* `register.json` has evidence rows, role decisions, latest qualifying dates, issue references and next steps. `actions.json` omits raw evidence and recorded-only items.
* `cbom.json` contains a CycloneDX 1.7 cryptographic algorithm component per distinct evidence record excluding provider-only observations. Custom properties carry scope, role, layer, deployment, digest, timestamp and decision. Historical components remain explicitly tagged. Missing roles generate actions without invented components. An import plus export is a projection and cannot reconstruct the original CBOM.
* `review.html` is a private offline view. `executive.pdf` is an aggregate brief with counts and a snapshot prefix. Inspect even the aggregate for disclosure risk. `example.sarif` is a SARIF 2.1.0 decision report. The rule IDs point to work in the register, without fabricated source locations.

## Bounds

One manifest accepts 200 exports, at most 8 MiB each and 32 MiB combined. A snapshot allows up to 500 deployments and 5,000 facts. A PEM bundle may contain up to 2,500 public certificates. Name, provider and location labels use restricted characters. Store only flat files under a private, trusted directory. Symbolic links and indirect export names are rejected. The API limit of 4 MiB applies to the full call envelope and may be reached first. Partition large workloads by project. Isolate parsing, monitor the host and control access to local files. Checks for private material are best effort. They cannot sanitize arbitrary documents.
