# AEGIS Sidecar Workers

This directory defines isolated, egress-restricted sidecar worker services that connect to
AEGIS over NATS JetStream. Each worker performs authorized-scope exposure or posture
verification and publishes normalized `aegis_contracts::Event` JSON payloads back to the
AEGIS event bus.

## Services and NATS JetStream Subjects

| Service | Tool | Job Subject (Consume) | Event Subject (Publish) | Purpose |
| --- | --- | --- | --- | --- |
| `worker-maigret` | Maigret | `aegis.jobs.maigret` | `aegis.events.maigret` | Authorized brand-handle and username footprint exposure checks. |
| `worker-holehe` | Holehe | `aegis.jobs.holehe` | `aegis.events.holehe` | Authorized organizational email registration and shadow-SaaS checks. |
| `worker-shannon` | Shannon | `aegis.jobs.shannon` | `aegis.events.shannon` | Autonomous defensive posture validation against authorized staging targets. |
| `worker-artex` | ARTEX | `aegis.jobs.artex` | `aegis.events.artex` | Detection-validation replay and canary posture checks. |
| `worker-hexstrike-ai` | HexStrike-AI | `aegis.jobs.hexstrike_ai` | `aegis.events.hexstrike_ai` | Scoped exposure verification with read-only probes and policy approval gates. |
| `worker-egress-proxy` | Egress proxy | None | None | Allowlist-enforcing HTTP/HTTPS forward proxy for all worker outbound traffic. |

All workers use durable JetStream consumers (`AEGIS_JOB_DURABLE_NAME`) so that restarts
resume cleanly and jobs are processed at least once.

## Isolation and Hardening Controls

Every worker container enforces the following controls:

- **Non-root execution:** Runs as UID/GID `65532:65532`.
- **Read-only root filesystem:** `read_only: true` with a size-bounded `tmpfs` mount at
  `/tmp` (`noexec,nosuid,nodev,size=64m`).
- **Dropped Linux capabilities:** `cap_drop: [ALL]` and `no-new-privileges:true`.
- **Bounded resources:** Explicit `mem_limit`, `cpus`, and `pids_limit` on each service.
- **No direct internet route:** Workers attach only to `backplane` (`internal: true`) and
  `worker-egress` (`internal: true`). Outbound HTTP/HTTPS requests must pass through
  `worker-egress-proxy`, which enforces `/etc/aegis/egress-allowlist.txt` and blocks
  private RFC 1918 / link-local destinations unless explicitly allowed.

## Scope Manifest Environment Variables

Every worker refuses jobs whose targets fall outside the configured scope manifest.

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `AEGIS_NATS_URL` | No | `nats://nats:4222` | NATS JetStream endpoint on the `backplane` network. |
| `AEGIS_NATS_TOKEN` | Yes | — | Shared authentication token for NATS JetStream. |
| `AEGIS_NATS_STREAM` | No | `AEGIS` | JetStream stream name that backs `aegis.jobs.*` and `aegis.events.*`. |
| `AEGIS_SCOPE_MANIFEST_PATH` | No | `/etc/aegis/scope-manifest.json` | Container path to the read-only signed scope manifest. |
| `AEGIS_SCOPE_MANIFEST_HOST_PATH` | No | `./scope-manifest.json` | Host path mounted read-only into each worker at `AEGIS_SCOPE_MANIFEST_PATH`. |
| `AEGIS_SCOPE_ENFORCEMENT_MODE` | No | `strict` | `strict` rejects any job target not listed in the scope manifest. |
| `AEGIS_AUTHORIZED_DOMAINS` | Yes | — | Comma-separated list of operator-owned DNS domains permitted for inspection. |
| `AEGIS_AUTHORIZED_CIDRS` | Yes | — | Comma-separated list of operator-owned CIDR blocks permitted for inspection. |
| `AEGIS_AUTHORIZED_IDENTITIES` | No | Empty | Comma-separated list of authorized usernames or email patterns for Maigret and Holehe. |
| `AEGIS_ENVIRONMENT_TIER` | No | `staging` | Environment tier tag (`production`, `staging`, `canary`) attached to emitted events. |
| `AEGIS_JOB_TIMEOUT_SECONDS` | No | `300` | Maximum wall-clock runtime for a single job. |
| `AEGIS_MAX_CONCURRENT_JOBS` | No | `2` | Maximum concurrent jobs per worker container. |
| `AEGIS_EGRESS_ALLOWLIST_HOST_PATH` | No | `./egress-allowlist.txt` | Host path mounted read-only into `worker-egress-proxy`. |
| `AEGIS_EGRESS_DENY_PRIVATE_RANGES` | No | `true` | Blocks proxied egress to private or link-local IP ranges. |

## Running the Sidecar Stack

1. Create `scope-manifest.json` and `egress-allowlist.txt` with only operator-owned targets
   and approved external APIs.
2. Set `AEGIS_NATS_TOKEN`, `AEGIS_AUTHORIZED_DOMAINS`, and `AEGIS_AUTHORIZED_CIDRS` in your
   environment file.
3. Start the workers alongside the primary AEGIS stack:

```sh
docker compose \
  -f deploy/compose/compose.yaml \
  -f deploy/workers/docker-compose.workers.yml \
  --env-file deploy/compose/.env \
  up --detach
```
