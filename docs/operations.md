# Single-host operations

Use the offline CLI for a one-off assessment. For a shared pilot, place the authenticated service on an isolated, customer-managed host with OS access controls, disk encryption, synchronized time and an independent backup location. Keep client accounts separate. Block public inbound access and unnecessary egress. Run one Compose project per security boundary. The reference configuration is loopback HTTP with local clients. Neither the service nor the CLI provides Internet-facing TLS, enterprise federation, managed key custody or multi-site failover.

## Disposable test

Install the CLI and development dependencies from the README. From the repository root with Bash, Docker Compose v2 and Python 3.12, use a fresh project name starting with radar-check-. The smoke script generates test actors, replaces its container, writes to the volume and exercises a backup restore. Never run against client state.

~~~sh
export COMPOSE_PROJECT_NAME=radar-check-demo
export APP_PORT=8790
docker compose build
docker compose run --rm -T --no-deps api crypto-radar init /state/app.db
docker compose up -d --no-build --wait
python -m scripts.smoke
curl -fsS "http://127.0.0.1:$APP_PORT/healthz"
~~~

Run the optional workload from [benchmark.md](benchmark.md) now. Use `docker compose down` when finished. The volume persists. Clean up only this disposable state after inspecting its contents and confirming the project name. Start an existing register with `docker compose up -d --no-build --wait` and omit init. Initialization fails on an occupied database path by design.

## Deploy and enroll

The image runs under UID 10001 with a read-only root, no Linux capabilities and a writable state volume. The database path determines the sibling signing key path. Keep both private. The following example starts a fresh project on an unused port. Change the project and port together for any additional instance. On a provisioned machine, point the environment at the existing instance and skip initialization.

~~~sh
export COMPOSE_PROJECT_NAME=radar-review
export APP_PORT=8790
docker compose build
docker compose run --rm -T --no-deps api crypto-radar init /state/app.db
docker compose up -d --no-build --wait
operator() { docker compose exec -T api crypto-radar "$1" /state/app.db "${@:2}"; }
generation=$(operator info)
pin=$(operator pin)
~~~

Use separate keys for importer, reviewer, reader and admin. In a real engagement each actor runs `crypto-radar keygen PATH` privately. The enrollment operator receives only public key hex. Distribute the trusted service pin and generation independently. The Bash walkthrough creates four test identities for one tenant and project.

~~~sh
umask 077
work=$(mktemp -d)
for actor in importer reviewer reader admin; do
  public_key=$(crypto-radar keygen "$work/$actor.key")
  operator enroll west "$actor" "$actor" billing "$public_key"
done
call() { crypto-radar call west "$1" "$2" "$work/$1.key" "$generation" --port "$APP_PORT"; }
crypto-radar prepare fixtures/manifest.json > "$work/import.json"
call importer import < "$work/import.json"
echo '{}' | call reader report > "$work/report.json"
crypto-radar verify "$work/report.json" west billing "$generation" "$pin"
echo '{}' | call reader metrics
~~~

The sample has missing certificate records. The server rechecks age against its clock, so historical observations may also be stale. Review the register and source records. Derive the exact approval request only after the project owner reviews the decision list. The sample deliberately returns `held` with exit code 1.

~~~sh
python -c 'import sys,json; b=json.load(sys.stdin)["body"]; print(json.dumps({k:b[k] for k in ("reference","assessment")}))' < "$work/report.json" > "$work/approval.json"
call reviewer approve < "$work/approval.json"
~~~

For the next revision update the asset list, approved observations, timestamps and revision. Use `crypto-radar prepare FILE --previous REF` with the reference returned from the register. An identical retry returns duplicate. Outdated revisions and regressing observation times on a retained source stream are refused. A removal of required roles or assets requires explicit `--acknowledge-scope-change` after external scope review. Verify the returned changes. This check compares adjacent retained revisions only. Source families removed and reintroduced later require external review. Source snapshots and the prior signed register should be archived separately.

## API and operator controls

| Route or operation | Contract |
| --- | --- |
| GET /healthz | SQLite writable state and generation/clock fence. Expect 200 and ready. |
| POST /v1/challenge | Intent with tenant, actor, operation and SHA-256 of canonical payload. Returns a 30-second server nonce and generation. |
| POST /v1/exchange | Challenge and client Ed25519 signature over the domain-separated canonical challenge. Returns a single-use 45-second ticket. |
| POST /v1/call | Original intent, ticket and exact payload. Freshness, enrollment and role are checked inside the SQLite transaction. |
| import | Importer submits a full sanitized snapshot with previous reference or null. Replaces the current register on success. |
| report, metrics | Any enrolled actor can read its project's signed register or aggregate metrics. |
| approve | Reviewer provides reference and assessment. Approval acknowledges a backlog. Open plans still require work. |
| withdraw | Project admin provides reference. Erases the active projection logically and keeps the revision floor. |
| revoke, audit | Tenant admin targets an actor or requests the next audit page. These operations span projects within that tenant. |

The [client implementation](../radar/service.py) uses canonical sorted JSON and a distinct signing domain for each protocol. Every key is unique. Use lowercase actor labels. Never reuse another person's identity. Requests require Content-Length, JSON, no query string and no browser Origin. Check the application decision even for HTTP 200. Expect 400 on invalid input, 403 on refusal and 503 on unavailable state. CLI status 1 signals a non-successful business decision, including a held approval. Status 2 signals invalid input or failed transport.

* Use `echo '{"after":0}' | call admin audit`. Poll with the greatest returned seq. Pages contain up to 100 events. Alert on repeated refusals, rollback, scope changes, stale clock, missing evidence and disk limits. The audit database is mutable by a host administrator. Send approved records to independently protected storage. External logs are required for malformed requests and host outages.
* Revoke with `echo '{"actor":"reviewer"}' | call admin revoke`. Reissue with a fresh ID and key. Revoking the old reviewer invalidates the live status. The operator must keep a second administrative identity available. A signed file remains evidence of the historical decision and cannot prove present authority.
* Control data retention separately for original exports, case evidence, backups, logs and reports. Tenant, actor, asset, supplier and algorithm metadata can be sensitive. Do not store public-facing copies of private dossiers. Withdrawal does not guarantee physical erasure from WAL files or backups. Remove the project and volume only under an approved disposal procedure.

## Backup and recovery

Take a consistent backup with a fresh filename. Export the immutable backup and verify its hash on the destination. Keep signing material out of artifact backups. The restore path intentionally rotates signing identity, clears approvals and current projections and disables restored identities. Retain complete original snapshots in separate customer-controlled storage.

~~~sh
operator backup /state/point-001.db
docker compose cp api:/state/point-001.db "$work/point-001.db"
docker compose stop api
docker compose -p radar-recovery run --rm --no-deps -T -v "$work/point-001.db:/restore.db:ro" api crypto-radar restore /state/app.db /restore.db
docker compose -p radar-recovery up -d --no-build --wait
docker compose -p radar-recovery exec -T api crypto-radar info /state/app.db
docker compose -p radar-recovery exec -T api crypto-radar pin /state/app.db
~~~

Grant UID 10001 read access to the protected backup mount before the restore. Only use an operator-created completed standalone database. Never restore from a live WAL database file. Use a unique new project and empty target volume. Re-enroll actors with new IDs and keys. Verify the rotated pin and generation. Read the empty register for its prior reference, import a newer complete revision, independently reassess and approve. Check that pre-restore tickets fail.

**Upgrade and rollback.** Freeze writes, export the signed state, verify an independent backup and run this release's smoke test on disposable storage. The service accepts only its own database marker and snapshot version 1. Future schema migrations need a compatible conversion step. Pin an approved image digest and dependency lock. On failure stop the new service, keep writes suspended, restore the prior approved image and compatible backup into fresh state, re-enroll and repeat a known review before reopening. Remove the CI gate only through a reviewed change that restores the previous control.

## GitHub Action

Use an Ubuntu runner, trusted workflow and Python 3.12. Supply the approved snapshot under the workspace and the SHA-256 of its exact file bytes independently through protected environment settings. Never compute the expected digest from a proposed untrusted file in a real gate. Do not expose signing identities or credentials. The action copies only the approved JSON into private temporary storage, builds the report with the runner clock and requires zero open items. This says nothing about deployments absent from the submitted scope. It performs no live approval query.

~~~yaml
name: Inventory review
on: workflow_dispatch
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-24.04
    environment: inventory-review
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0
        with:
          python-version: '3.12'
      - id: assess
        uses: nullviper1/pqc-crypto-radar@v1.0.0
        env:
          RADAR_INPUT: inventory.json
          RADAR_SHA256: ${{ vars.RADAR_SHA256 }}
~~~

Use the full reviewed commit SHA in production. This example expects a sanitized file already staged at the root. For private cases, obtain it from an approved internal handoff on a private ephemeral runner. Setup downloads hash-pinned Python wheels. After setup, the verifier uses local inputs. Outputs include `decision` and the runner-local `sarif` path if created. Missing or failed outputs must block downstream work. There is no automatic upload.
