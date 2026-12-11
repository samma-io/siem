# samma-siem chart

The Helm chart of the Kubernetes SIEM: ingester, Vector, detection-engine,
alert-destination and siem-storage talking over NATS JetStream, with Quickwit
and Grafana for search and dashboards.

```
ingester-<source> ─► samma.raw.<lane> ─► vector ─► samma.logs.<lane> ─► detection-engine-<lane>
   (SIEM_RAW)                              (SIEM_LOGS)
─► samma.alerts.<lane> ─► alert-destination ─► Postgres siem_alerts
     (SIEM_ALERTS)

samma.logs.<lane> ─► siem-storage ─► Postgres siem_events, S3 archive
samma.alerts.>    ─► siem-storage ─► S3 archive
grafana ─► quickwit (search; metastore in Postgres, index on S3)
        ─► Postgres siem_alerts (read-only login)
```

It installs:

- NATS with JetStream on a file store (the official `nats` chart, `nats.enabled`)
- the streams `SIEM_RAW`, `SIEM_LOGS`, `SIEM_ALERTS` and `INGESTER_SLICES` (plus `SIEM_SERVICES` with service lanes), and
  their durable consumers, created by a hook Job
- the pipeline workloads and siem-storage (see "Workloads")
- Quickwit and Grafana, off by default (see "Storage, search and dashboards")
- MinIO and an archive bucket (the official `minio` chart, `minio.enabled`), or
  any S3-compatible store you point it at
- a reference to the existing TimescaleDB through a Secret (no Postgres is deployed)

The message contract is in
`samma-io/aws-siem`: `docs/contracts/detection-alert-v1.md` ("NATS transport")
and `docs/contracts/nats-transport.md`.

Nothing is exposed outside the cluster. Every Service is ClusterIP and the chart
renders no Ingress.

## Install

The dependencies are pinned in `Chart.yaml` and `Chart.lock`. Their archives
(`charts/*.tgz`) are not committed, so fetch them first:

```bash
helm repo add nats https://nats-io.github.io/k8s/helm/charts/
helm repo add minio https://charts.min.io/
helm dependency build chart/samma-siem
# The Postgres Secret (postgres.existingSecret, default siem-postgres) must
# exist first; see "Postgres" below.
helm upgrade --install samma-siem chart/samma-siem -n samma-siem --create-namespace \
  --set minio.existingSecret=samma-siem-minio
kubectl -n samma-siem logs job/samma-siem-streams
```

The chart refuses to render the bundled MinIO without credentials it can keep
stable: set `minio.existingSecret` (a Secret with the keys `rootUser` and
`rootPassword`) or both `minio.rootUser` and `minio.rootPassword`. For a
throwaway install, `--set minio.allowGeneratedCredentials=true` restores the old
behaviour (credentials generated at install).

**Installers that wait (`helm --wait`, Ankra stack profiles).** The streams and
bucket Jobs are post-install hooks, which Helm runs only after `--wait` has seen
the workloads Ready, and the workloads cannot be Ready before the Jobs have run.
Set `--set jobs.asHooks=false`: the Jobs then ship as ordinary release resources
(named `<release>-streams-r<revision>` and `<release>-bucket-r<revision>`), Helm
creates them with everything else and `--wait` waits for them to complete.

**Published chart.** A `chart-v<version>` tag (matching `Chart.yaml`) publishes the
chart to `oci://ghcr.io/samma-io/charts/samma-siem` (`.github/workflows/release-chart.yml`).

To use a NATS you already run (the JetStream NATS in `samma`, for example):

```bash
helm upgrade --install samma-siem chart/samma-siem -n samma \
  --set nats.enabled=false --set externalNats.url=nats://nats.samma.svc:4222
```

The streams Job then edits the streams that `samma-io/deploy` `siem/00-streams-job.yaml`
created. With the default values the configs are identical except `SIEM_RAW`'s
duplicate window, which that Job sets to 2h and this chart to 8h (see "Streams and
consumers"); the Job edits it to 8h.

## Detections

Choose what you want detected; the chart deploys the whole lane for each one.

```yaml
detections:
  workspace: {enabled: true}                        # the default
  traefik: {enabled: true, namespaces: [traefik]}
  osquery: {enabled: true}
  wazuh: {enabled: true}
osqueryGateway:
  existingSecret: osquery-gateway-tls               # server.crt, server.key, ca.crt
```

| Detection | Lane and stream | What the chart deploys | Input |
|---|---|---|---|
| `workspace` | `workspace`, `SIEM_RAW` + `SIEM_LOGS` | ingester `google-workspace`, Vector, engine | Google Admin Reports API (credential in `ingester.perSource`) |
| `slack` | `slack`, `SIEM_RAW` + `SIEM_LOGS` | ingester `slack`, engine | Slack audit API. Not detected yet: the baked Vector config normalises `workspace` only |
| `onepassword` | `onepassword`, `SIEM_RAW` + `SIEM_LOGS` | ingester `onepassword`, engine | 1Password Events API. Not detected yet, as `slack` |
| `cloudflare` | `cloudflare`, `SIEM_RAW` + `SIEM_LOGS` | ingester `cloudflare`, engine | Cloudflare APIs. Not detected yet, as `slack` |
| `osquery` | `osquery`, `SIEM_LOGS` | osquery gateway (mutual TLS), engine | osquery-client hosts ([samma-io/osquery-client](https://github.com/samma-io/osquery-client)) |
| `wazuh` | `wazuh`, `SIEM_LOGS` | engine | a Wazuh manager publishing `samma.logs.wazuh` (samma-io/wazuh-kubernetes collector) |
| `k8s` | `k8s`, `SIEM_AUDIT` | k8s-audit-collector (control-plane DaemonSet), engine | the API server audit log, filtered on the node to what rules use (see "API server audit") |
| `scanner` | `scanner`, `SIEM_LOGS` | engine | Samma scanner findings on `samma.logs.scanner` |
| `traefik` | `traefik`, `SIEM_SERVICES` | k8s-log-router, engine | Traefik JSON access log from labelled pods, through a node shipper (see "Service lanes") |
| `keycloak` | `keycloak`, `SIEM_SERVICES` | k8s-log-router, engine | Keycloak user events (`org.keycloak.events`) from labelled pods; every other Keycloak log line is dropped by the router |
| `falco` | `falco`, `SIEM_SERVICES` | k8s-log-router, engine | Falco JSON alerts (`json_output: true`) from labelled Falco pods |
| `gatekeeper` | `gatekeeper`, `SIEM_SERVICES` | k8s-log-router, engine | OPA Gatekeeper logs with `--log-denies` from labelled pods |
| `openappsec` | `openappsec`, `SIEM_SERVICES` | k8s-log-router, engine | open-appsec agent security logs (JSON stdout) from labelled pods |
| `trivy` | `trivy`, `SIEM_SERVICES` | k8s-log-router push endpoint, engine | trivy-operator reports pushed over HTTP (see "Push lanes"); needs `logRouter.push.existingSecret` |

- The catalog is `files/detections.yaml`. An unknown name is refused, and so is a
  SIEM with no detection at all.
- After install, `NOTES` lists every enabled detection and what still has to feed
  it: the router and gateway addresses, and the subject for the inputs this chart
  does not run (`wazuh`, `scanner`).
- **osquery gateway.** It needs `osqueryGateway.existingSecret`. Its Service is
  ClusterIP unless you set `osqueryGateway.service.type` to `NodePort` (with
  `nodePort`) or `LoadBalancer`, which hosts outside the cluster need. The config in
  `files/osquery-gateway/` is a verbatim copy of osquery-client `gateway/`.
- **Advanced.** `lanes`, `serviceLanes` and `ingester.sources` still add lanes,
  service lanes and sources beyond the detections; they default to empty. An entry
  in `lanes` replaces a detection's lane of the same name (for example to set
  `raw: false`). A name in both `detections` and `serviceLanes` is refused.
- **Storage.** siem-storage runs only when some detection uses `SIEM_LOGS`; service
  lanes are detection only.
- **Upgrading from 0.4.** `lanes` and `ingester.sources` now default to empty, and
  `detections.workspace` is on, so the default install is unchanged. If you set
  `lanes` to leave Workspace out, also set `detections.workspace.enabled: false`.

## Lanes

A lane is on NATS when its subjects are captured by the streams. **List only the
lanes that are deployed**, never a wildcard. The legacy pipeline publishes
`samma.logs.k8s` and `samma.logs.k8s.audit` on core NATS at about 11 MiB/min, and
a stream on `samma.logs.>` would fill its byte cap within the hour.

Each entry in `lanes` gives:

| What | Name |
|---|---|
| subject in `SIEM_RAW` | `samma.raw.<lane>` |
| subject in `SIEM_LOGS` | `samma.logs.<lane>` |
| consumer on `SIEM_RAW` (Vector) | `vector-<lane>` |
| consumer on `SIEM_LOGS` (detection-engine) | `detection-engine-<lane>` |

```yaml
lanes:
  - workspace
  - {name: k8s, raw: false}   # no raw records: SIEM_LOGS and the engine consumer only
```

`raw: false` is for lanes without vendor records from the ingester (`k8s` and
`scanner` in the contract). Lane names are lowercase, as in `lane-names.md`.

Independent of lanes:

| Stream | Subjects | Consumer |
|---|---|---|
| `SIEM_ALERTS` | `samma.alerts.>` | `alert-destination` |
| `INGESTER_SLICES` (work queue) | `samma.ingester.slices.>` | `ingester-<source>` on `samma.ingester.slices.<source>`, for each ingester source (enabled detections plus `ingester.sources`) |

Adding a lane is a values change and an upgrade. The Job adds the subject to the
stream and creates the consumers. Size the stream's byte cap for the new lane's
volume.

**The k8s lane's byte cap.** `streams.logs.laneMaxBytes.<lane>` is added to
`SIEM_LOGS`'s `max_bytes` for each lane in `lanes` that has one. The default is
`k8s: 2GiB`, about three hours of the ~11 MiB/min audit volume. JetStream caps a
stream, not a subject, so this is room in the one `SIEM_LOGS` stream: once it is
full the oldest records go, whatever their lane, and at full audit volume
`SIEM_LOGS` (Workspace included) keeps about three hours instead of `maxAge`.
siem-storage's Postgres and S3 copies are the long-term ones. **The JetStream PVC
must grow with the cap**: with `k8s` the caps add up to 710 MiB + 2GiB, so set
`nats.config.jetstream.fileStore.pvc.size` to `4Gi`. With `nats.enabled` the chart
refuses caps that add up to more than `fileStore.maxSize`, or else the PVC size.
On an installed release the NATS StatefulSet's claim template cannot change:
expand the PVC itself (`kubectl patch pvc`, a StorageClass with
`allowVolumeExpansion`), delete the StatefulSet with `--cascade=orphan`, then
upgrade.

**Raw lanes Vector does not read yet.** The `slack`, `onepassword` and
`cloudflare` sources need their lanes with raw records, which also gives each a
`vector-<lane>` consumer on `SIEM_RAW`. The baked Vector config (`vector-k8s.yaml`)
filters only `workspace`, so those lanes' records are not normalised: they stay
unfiltered in `SIEM_RAW` until its `maxAge`, and nothing reaches their
`samma.logs.<lane>` or detection-engine until a Vector image reads them.

## Service lanes

A service lane carries the logs of chosen Kubernetes workloads, such as Traefik's
access log, into detection. Opt a workload in by labelling its **pod template**
`samma.io/detection: <lane>`, and turn on its detection with the namespaces allowed
to feed it (or, for a lane with no detection yet, list it in `serviceLanes`):

```yaml
detections:
  traefik: {enabled: true, namespaces: [traefik]}
```

```
pod (label samma.io/detection: traefik)
  → node shipper (fluent-bit or a Vector agent, not part of this chart)
  → <release>-k8s-log-router (allowlist = serviceLanes)
  → samma.logs.svc.traefik (stream SIEM_SERVICES)
  → <release>-detection-engine-traefik → samma.alerts.traefik → alert-destination
```

Each entry gives:

| What | Name |
|---|---|
| subject in `SIEM_SERVICES` | `samma.logs.svc.<lane>` |
| consumer on `SIEM_SERVICES` | `detection-engine-<lane>` |
| Deployment and Service | `<release>-detection-engine-<lane>` |
| allowlist entry in the router | `<lane>` from the listed namespaces only |
| router parser | `parse`: `json` (default) or `keycloak` |

- **The allowlist is the security boundary.** A label is only a request: a record
  whose lane is not listed, or whose pod runs in a namespace not listed for that
  lane, is dropped. Otherwise anyone allowed to label a pod could write into any
  lane and forge its alerts.
- **The router** (`logRouter`, [samma-io/k8s-log-router](https://github.com/samma-io/k8s-log-router))
  is rendered when `serviceLanes` is not empty. It is one Vector Deployment with a
  ClusterIP Service: port `24224` takes Fluent forward (fluent-bit), port `6000`
  Vector native. It has no Kubernetes API access and no host mounts. The config in
  `files/k8s-log-router/` is a verbatim copy of that repo's `router/`; the chart only
  writes the lanes object.
- **`SIEM_SERVICES`** (`streams.services`, 24h, 100 MiB) is a stream of its own so
  that a burst of access logs never pushes other lanes out of `SIEM_LOGS`. Its cap
  counts towards the JetStream PVC check. siem-storage does not read it:
  detection only.
- **Shippers.** Point fluent-bit at the router with an extra output (its kubernetes
  filter must be able to read pods, or every record arrives without labels and is
  dropped):

  ```
  [OUTPUT]
      Name          forward
      Match         kube.*
      Host          <release>-k8s-log-router.<namespace>.svc.cluster.local
      Port          24224
      Retry_Limit   5
  ```

- **Parsers.** `json` keeps every line, a JSON line's fields at the top level.
  `keycloak` keeps only `org.keycloak.events` lines and lifts their `key="value"`
  pairs (`type`, `clientId`, `ipAddress`, `error`, ...) to fields. Keycloak logs
  failed events only, unless the container sets
  `KC_SPI_EVENTS_LISTENER_JBOSS_LOGGING_SUCCESS_LEVEL=info`.
- **The engine image** must know the lane: `traefik` needs detection-engine `5a4e082`
  or later; `keycloak`, `falco`, `trivy`, `gatekeeper` and `openappsec`, and the `k8s`
  exec/secret tuning, need `98dd141` or later (the chart default).
  A name in both
  `lanes` and `serviceLanes` is refused.

The guide `samma-io/guide` `10-kubernetes-service-logs` walks through Traefik end
to end.

## Push lanes

Some tools send findings instead of logging them. A push lane takes them over HTTP
on the log router's port `8080`:

```
tool ──POST /v1/<lane>, Authorization: Bearer <token>──► <release>-k8s-log-router:8080
  → samma.logs.svc.<lane> (SIEM_SERVICES) → <release>-detection-engine-<lane>
```

- `detections.trivy` is one; `serviceLanes` takes others as `{name, push: true}`
  (parser `json` or `trivy`).
- **Tokens.** `logRouter.push.existingSecret` names a Secret, created by hand, with
  `PUSH_TOKEN_<LANE>` (upper case, `-` as `_`) per lane. A lane without a token
  answers 401, and so does a wrong token. The chart refuses a push lane without
  the Secret.
- **trivy-operator:** set `operator.webhookBroadcastURL` to
  `http://<release>-k8s-log-router.<namespace>.svc:8080/v1/trivy` and send the token
  as an `Authorization: Bearer` header (`operator.webhookBroadcastCustomHeaders`).
  The router's `trivy` parser keeps the report's kind, resource, image, summary
  and up to 20 critical or high findings, and never a matched secret's text.

## API server audit

`detections.k8s` runs `<release>-k8s-audit-collector`, a DaemonSet on control-plane
nodes (`auditCollector`), from [samma-io/k8s-log-router](https://github.com/samma-io/k8s-log-router)
`audit/` (copied to `files/k8s-audit-collector/`):

```
<auditCollector.logDir>/<logFile> (hostPath, read-only)
  → filter VRL → samma.audit.k8s (SIEM_AUDIT, 3d, 64 MiB)
  → <release>-detection-engine-k8s → samma.alerts.k8s
```

- **The filter** keeps 401/403 responses, anonymous requests, writes and the
  sensitive reads (secrets, `pods/exec`, `attach`, `portforward`, `log`,
  `serviceaccounts/token`), and drops node and controller churn. On a small
  cluster that is about 20 MB a day out of several GB. `responseObject` is never
  forwarded, and `requestObject` only for pods, services and RBAC objects.
- **Not `samma.logs.k8s`:** older Samma pipelines publish container logs there.
  An explicit `lanes` entry `{name: k8s, raw: false}` still selects that older
  path (an outside publisher on `samma.logs.k8s`, `SIEM_LOGS`, 4Gi PVC) instead
  of the collector.
- **The node.** It runs as uid 65534 (Talos writes the log as `nobody`, 0600),
  with no Kubernetes API access and no service account token. On kubeadm set
  `auditCollector.logDir` and `logFile` from `--audit-log-path`. The API server
  must have an audit policy; Metadata level is enough for every rule except the
  `requestObject` ones (privileged pod, NodePort).
- **Restarts.** Its checkpoint is an emptyDir and it starts at the end of the
  file, so a restart never replays old events; events written while it is down
  are missed.

## Streams and consumers

The ConfigMap `<release>-streams` holds one JSON config per stream
(`stream.<NAME>.json`) and per consumer (`consumer.<STREAM>.<name>.json`). The
post-install/post-upgrade Job `<release>-streams` runs
`nats stream add|edit --config` and `nats consumer add|edit --config` over them.
It creates what is missing and edits what exists to match, so running it again
changes nothing. It runs nats-box, pinned by digest, as a non-root user with a
read-only root filesystem, no capabilities and the RuntimeDefault seccomp profile.

**Under ArgoCD.** ArgoCD maps Helm's post-install/post-upgrade hooks to
PostSync, which would start the workloads before their consumers exist. The
streams and bucket Jobs therefore also carry `argocd.argoproj.io/hook: Sync`, and
the sync runs in waves: wave 0 is NATS, MinIO and every ConfigMap, Secret and
Service; wave 1 the two Jobs; wave 2 this chart's Deployments. ArgoCD waits for
each wave to be healthy, and for the Jobs to complete, before the next. The
subcharts stay in wave 0 because the minio chart cannot annotate its Secret,
ServiceAccount and ConfigMap. Helm ignores the ArgoCD annotations, so a plain
`helm install` behaves as before.

| Stream | Retention | `maxAge` | `maxBytes` | `duplicateWindow` |
|---|---|---|---|---|
| `SIEM_RAW` | limits, discard old | 24h | 100MiB | 8h |
| `SIEM_LOGS` | limits, discard old | 7d | 400MiB, plus `laneMaxBytes` (`k8s`: 2GiB) | 2m |
| `SIEM_ALERTS` | limits, discard old | 30d | 200MiB | 2m |
| `INGESTER_SLICES` | work queue | 24h | 10MiB | 2h |

All streams are file storage with one replica. These are the numbers running on
v2, except `SIEM_RAW`'s duplicate window. **The byte caps must fit the JetStream
PVC.** They add up to 710 MiB against the 1Gi default of
`nats.config.jetstream.fileStore.pvc.size` (2758 MiB with the `k8s` lane, see
"Lanes"). Raise the caps and the PVC together, never the caps alone; the chart
refuses a sum above it. A work-queue stream's retention cannot be changed after it
is created.

**`SIEM_RAW`'s duplicate window is 8h.** The ingester republishes every record a
reconcile pass re-reads with the same `Nats-Msg-Id`, and JetStream drops the copy
only inside the window. A Workspace pass re-reads `[previous pass's end - lookback,
now]`; the longest lookback is 6h (`token`, `groups`, `groups_enterprise`,
`calendar`, `user_accounts`; `drive` 3h), so a record is re-read up to 6h plus one
reconcile interval (1h) after its event. With the old 2h window those late
re-reads were stored again under a new stream sequence and alerted twice
(samma-io/ingester#8). 8h is 6h + 1h + 1h of margin. The chart refuses
`streams.raw.duplicateWindow` below 6h plus the Workspace `reconcileInterval`, and
any stream's window above its `maxAge`. JetStream keeps the id of every record in
the window in memory, so the cost grows with the window. The longer window also
means a reconcile pass never replaces a record Vector lost (samma-io/vector
README, "What the ingester's reconcile pass recovers").

The consumers are durable pull consumers, explicit ack, deliver all,
`maxDeliver` 5. When a message exhausts `maxDeliver`, it stays in the stream
until its age or byte limit, and JetStream emits a max-deliveries advisory. That
is the DLQ of this transport.

| Consumer | `consumers.ackWait.*` | Default | Rule |
|---|---|---|---|
| `vector-<lane>` | `vector` | 60s | Vector acks once the record is in `SIEM_LOGS` |
| `detection-engine-<lane>` | `detectionEngine` | 300s | equal to `ENGINE_VISIBILITY_TIMEOUT` |
| `alert-destination` | `alertDestination` | 120s | above `ALERTDEST_DAEMON_MESSAGE_TIMEOUT` (60s) |
| `ingester-<source>` | `ingester` | 20m | above the daemon's 15m message timeout |
| `storage-logs` | `storage` | 60s | a batch of `storage.batchSize` committed to `siem_events` well within it |
| `storage-s3-logs` | `storageS3Logs` | 6m | above `storage.s3.flushInterval` (5m): a message is acked only once its object is written. The chart refuses an AckWait at or below the interval |
| `storage-s3-alerts` | `storageS3Alerts` | 2m | one object per alert; the service's own value |
| `vector-alerts-quickwit` | `vectorAlertsQuickwit` | 120s | only with `vector.quickwitAlerts`; above the alerts sink's 5s batch plus 30s request retried for 30s |
| `vector-quickwit-k8s`, `vector-quickwit-scanner` | `vectorQuickwitLogs` | 60s | only with `quickwit.enabled` and the lane; Vector acks on hand-off, the sinks are best-effort |

The storage consumers exist only with `storage.enabled`, and only for the
configured `storage.backends`: `storage-logs` (on `SIEM_LOGS`) for `postgres`,
`storage-s3-logs` (on `SIEM_LOGS`) and `storage-s3-alerts` (on `SIEM_ALERTS`)
for `s3`. The two on `SIEM_LOGS` filter on every lane's `samma.logs.<lane>`
(`filter_subjects`). The S3 ones hold messages unacked for up to a flush
interval, so they have `max_ack_pending` 10000, as the service creates them;
every other consumer has 1000.

`vector-alerts-quickwit` (on `SIEM_ALERTS`, filter `samma.alerts.>`) exists only
with `quickwit.enabled`, `vector.quickwitAlerts` and a rendered Vector: Vector's
alerts overlay reads it and does not start without it. Likewise
`vector-quickwit-k8s` and `vector-quickwit-scanner` (on `SIEM_LOGS`, filters
`samma.logs.k8s`, `samma.logs.scanner`) exist only with `quickwit.enabled`,
`vector.enabled` and that lane in `lanes`.

## Workloads

Each workload is a Deployment with no Ingress and at most a ClusterIP Service.
Every pod runs as uid 65532 (`workloads.runAsUser`; Grafana as its image's
472, `grafana.runAsUser`), non-root, with a read-only
root filesystem, all capabilities dropped, the RuntimeDefault seccomp profile, no
service account token, requests and limits, and `kubernetes.io/arch: amd64` (the
images are linux/amd64 only). The env, args, probes and ports are those of the
deployment running on v2 (`samma-io/deploy` `siem/`).

| Deployment | One per | Reads | Writes | Notes |
|---|---|---|---|---|
| `<release>-ingester-<source>` | ingester source of a detection, or `ingester.sources` | `INGESTER_SLICES` (`ingester-<source>`) | `samma.raw.<lane>`, `ingester_checkpoint` | `daemon`, `INGESTER_TRANSPORT=nats`, `Recreate`, at most one replica |
| `<release>-vector` | release, if a lane has raw records | `SIEM_RAW` (`vector-<lane>`); with `vector.quickwitAlerts` also `SIEM_ALERTS` (`vector-alerts-quickwit`); with `quickwit.enabled` and the k8s or scanner lane also `SIEM_LOGS` (`vector-quickwit-<lane>`) | `samma.logs.<lane>`; with `quickwit.enabled` also Quickwit | `--config /etc/vector/vector-k8s.yaml`, the config baked into the image, plus the Quickwit overlays (see "Quickwit") |
| `<release>-detection-engine-<lane>` | entry of `lanes` | `SIEM_LOGS` (`detection-engine-<lane>`) | `samma.alerts.<lane>` | `ENGINE_TRANSPORT=nats`, rules baked in at `/rules`, ClusterIP Service on `:9090` |
| `<release>-alert-destination` | release | `SIEM_ALERTS` (`alert-destination`) | `siem_alerts`, `alert_ledger`; Slack and GitHub when routed | `ALERTDEST_TRANSPORT=nats`, routes from ConfigMap `<release>-alert-routes`, tokens from `alertDestination.existingSecret` |
| `<release>-siem-storage` | release, `storage.enabled` | `SIEM_LOGS` (`storage-logs`, `storage-s3-logs`), `SIEM_ALERTS` (`storage-s3-alerts`) | `siem_events`, the S3 archive | `STORAGE_BACKENDS=postgres,s3`, binds to the Job's consumers |
| `<release>-quickwit` | release, `quickwit.enabled` | ingest API | index on S3, metastore in Postgres | `QW_MODE=k8s`, `Recreate`, one replica, ClusterIP Service on `:7280` |
| `<release>-grafana` | release, `grafana.enabled` | Quickwit, `siem_alerts` | nothing | k8s provisioning, runs as uid 472, ClusterIP Service on `:3000` |
| `<release>-reporter` | release, `dashboard.enabled` | each engine's `:9090`, consumer info on `SIEM_LOGS`, a count of `siem_alerts`, this namespace's Deployments and StatefulSets | one HTTPS POST to `dashboard.url` every `reporter.intervalSeconds` | `Recreate`, one replica. The only workload with a Kubernetes API token: a projected token for a namespaced Role (`get`, `list` on Deployments and StatefulSets) |

All of them use the chart's NATS URL: the in-release Service with
`nats.enabled`, else `externalNats.url`. Until the streams Job has created their
consumers on a first install, the workloads exit at start and are restarted.

**Images** are `ghcr.io/samma-io/<repo>` at a commit tag, set per component
(`<component>.tag`, or `.digest`, which wins). `latest` is refused. The defaults
are the tags running on v2:

| Component | Tag | Note |
|---|---|---|
| `ingester` | `89ed408` | NATS transport (ingester#5); no token files (Slack, 1Password and Cloudflare need `b4c844c` or later) |
| `vector` | `f2f2dea` | `config/vector-k8s.yaml`, the Workspace lane; no Quickwit overlays (needs `34806c1` or later with `quickwit.enabled`, `5fbdb00` or later with it and the k8s or scanner lane) |
| `detectionEngine` | `98dd141` | NATS transport; knows the SaaS, k8s, scanner, wazuh, osquery, traefik, keycloak, falco, trivy, gatekeeper and openappsec lanes |
| `alertDestination` | `779befa` | NATS transport, Postgres ledger and destination; no Slack or GitHub (needs `e9987eb` or later to route to them) |
| `storage` | `sha-6c3f143` | siem-storage `main` with the Postgres and S3 backends, built by its CI |
| `quickwit` | none, required | pushed by hand, see "Images built by hand" |
| `grafana` | none, required | pushed by hand, see "Images built by hand" |

**Lanes that need a newer image.** The `k8s` and `scanner` lanes and their rules
are in detection-engine `main` from `0c5b5ce` on, and the `wazuh` lane from
`65cbbd0` on, `osquery` from `659dc4a`, `traefik` from `5a4e082`, and `keycloak`, `falco`, `trivy`, `gatekeeper` and `openappsec` from `98dd141`. An older image refuses a lane it does not know, so keep
`detectionEngine.tag` at or above those when overriding it. The baked Vector config reads only `vector-workspace`, so a
raw lane other than `workspace` needs a Vector image whose config reads it.
With `quickwit.enabled`, Vector gets the Quickwit overlays, which are in
samma-io/vector `main` from `34806c1` on (the k8s and scanner ones from `5fbdb00`
on); `f2f2dea` does not have the files and would not start. Routing alerts to Slack or GitHub needs alert-destination
`main` from `e9987eb` on; `779befa` refuses such a table.

**Ingester sources.** A source publishes to `samma.raw.<lane>` (`workspace` for
`google-workspace`), so its lane must be in `lanes` with raw records; the chart
refuses to render otherwise. Every source ships at `replicas: 0`. To take the
Workspace ingester live:

1. Create the Secret named in `ingester.perSource.google-workspace.existingSecret`
   (default `ingester-google`, key `key.json`): a service-account key that may
   impersonate the delegated service account (`samma-io/ingester` README,
   "Credential setup"). It is mounted at `/var/run/secrets/ingester`.
2. Set `ingester.perSource.google-workspace.env.INGESTER_GWS_SUBJECT` and
   `INGESTER_GCP_TARGET_SERVICE_ACCOUNT`, and `replicas: 1`. The chart refuses
   `replicas: 1` without them, and more than one replica.

`slack`, `onepassword` and `cloudflare` read a token from a file
(`samma-io/ingester` README, "Token secrets"), which needs an ingester image from
`b4c844c` on. Add the source to `ingester.sources` and its lane (`slack`,
`onepassword`, `cloudflare`, with raw records) to `lanes`, then:

1. Create the Secret named in `ingester.perSource.<source>.existingSecret`
   (defaults `ingester-slack`, `ingester-onepassword`, `ingester-cloudflare`) with
   the token under the key `token`:
   `kubectl -n <namespace> create secret generic ingester-slack --from-file=token=./slack-token`.
   With `existingSecret` set the chart sets `INGESTER_SECRETS=file` and
   `INGESTER_<SOURCE>_TOKEN_FILE=/var/run/secrets/ingester/token`.
2. For Cloudflare, set `ingester.perSource.cloudflare.env.INGESTER_CLOUDFLARE_ACCOUNT_ID`
   and `INGESTER_CLOUDFLARE_ZONE_IDS` (1 to 10, comma-separated); for 1Password,
   `INGESTER_ONEPASSWORD_BASE_URL` if the account is not in the US region.
3. Set `replicas: 1`. The chart refuses it without `existingSecret`, and for
   Cloudflare without the account and zone ids.

`INGESTER_SECRETS` and the three `*_TOKEN_FILE` names are the chart's; setting
them in `env` is refused. `*_TOKEN_PARAM` is left alone: the ingester refuses it
under file mode at start. Until a Vector image reads those lanes their records
are not normalised (see "Lanes").

**Routes.** The default table sends everything to the `postgres` destination,
table `siem_alerts`, with `require_slack: false`. `alertDestination.routes`
replaces it with a whole table. Slack and GitHub need an alert-destination
image from `e9987eb` on (`779befa` builds only `postgres` and refuses a table
that names `slack` or `github`) and a Secret, `alertDestination.existingSecret`,
with the keys:

| Key | Holds | File (`ALERTDEST_*_TOKEN_FILE`) |
|---|---|---|
| `slack-token` | the Slack bot token | `/var/run/secrets/alert-destination/slack-token` |
| `github-token` | the GitHub fine-grained PAT | `/var/run/secrets/alert-destination/github-token` |

```sh
kubectl -n <namespace> create secret generic siem-alert-destination \
  --from-file=slack-token=./slack-token --from-file=github-token=./github-token
```

The Secret is mounted whole (not by `subPath`), so a rotated token reaches the
file and is re-read after an authentication failure without a restart. With
`existingSecret` set the chart sets both `ALERTDEST_SLACK_TOKEN_FILE` and
`ALERTDEST_GITHUB_TOKEN_FILE`, whatever the table routes to: alert-destination
builds a destination only when a route names it and ignores the other file, so
a key no route uses may be left out of the Secret, while a routed one that is
missing stops the pod at start. The chart refuses `alertDestination.slack.enabled`,
or a `routes` table with a `deliveries` entry `to: slack` or `to: github`,
without `existingSecret`. Tokens never go in values.

**Extra env.** `vector.env`, `detectionEngine.env`, `alertDestination.env` and
`storage.env`, `quickwit.env`, `grafana.env` and
`ingester.perSource.<source>.env` take `NAME: value` settings from the service's
README. A name the chart sets (the transport, NATS, Postgres, routes, token files, `INGESTER_SECRETS`, `QUICKWIT_URL`) is refused,
and an empty value is left out.

## Reporting to the Samma dashboard

Off by default. With `dashboard.enabled`, `siem-reporter` tells the Samma
dashboard every five minutes which detection lanes run and on which engine
version, whether this release's workloads are ready and on which image tag, and
how many alerts fired per level in the last 24 hours, 7 days and per day for 14
days. It sends counts and versions only: no rule names, hosts, log lines or
alert content leave the cluster. The connection is outbound HTTPS to
`dashboard.url`; nothing connects in.

1. In the dashboard: **SIEM**, **New SIEM**, **Connect a running SIEM**. The
   key is shown once.
2. Put the key in a Secret (paste, Enter, Ctrl-D), so it is in no values file:

   ```sh
   kubectl -n <namespace> create secret generic siem-dashboard-key --from-file=key=/dev/stdin
   ```

3. Set the values and upgrade:

   ```yaml
   dashboard:
     enabled: true
     existingSecret: siem-dashboard-key
   ```

`dashboard.key` takes the key in values instead; the chart then creates the
Secret. The reporter Deployment is Ready when the dashboard accepted its last
report, so a wrong key shows as `0/1`. After a key rotation on the dashboard,
update the Secret; the next report uses it without a restart.

Workloads of other charts (a NATS of your own, a collector) are reported next
to this release's when their label selector is in `reporter.componentSelectors`.

## Storage, search and dashboards

**siem-storage** is on by default with both backends. It needs nothing beyond
what the pipeline already has: the DSN from `postgres.existingSecret` (it
writes `siem_events`, created by its migrations at start, and never touches
`siem_alerts`, which is alert-destination's) and the S3 settings from `s3.*`
(the bundled MinIO by default, path-style, bucket `s3.bucket`). The service has
no file setting for the DSN, so it gets `STORAGE_POSTGRES_DSN` from the Secret
with `secretKeyRef`; it never logs it. `storage.backends: [postgres]` or `[s3]`
runs one backend; `elasticsearch` is refused, there is none in this SIEM.

**Quickwit** and **Grafana** are off by default: their images have no tag to
default to, and each needs a Secret that only you can create. Turn them on
together; Grafana's Quickwit datasources point at this release's Quickwit
Service.

### Quickwit

```yaml
quickwit:
  enabled: true
  tag: <short sha of samma-io/quickwit, 10d8377 or later>
  metastore:
    existingSecret: siem-quickwit-metastore   # key uri
```

- **Metastore.** A Secret with `QW_METASTORE_URI`,
  `postgres://<user>:<password>@<host>:5432/<db>`, under `quickwit.metastore.uriKey`
  (`uri`). Give Quickwit a database of its own; it runs its own migrations
  there. The chart creates neither the Secret nor the database.
- **Index data** goes to `quickwit.indexRootUri`, by default
  `s3://<s3.bucket>/quickwit/indexes`, with the S3 endpoint and keys of `s3.*`.
- The image's auto-bootstrap creates the four k8s indexes (`logs-saas`,
  `logs-k8s`, `logs-scanner`, `alerts`) once `/health/readyz` answers.
- One replica, `Recreate`: the node has no peers. `QW_DATA_DIR` (staged
  splits, ingest WAL) is an emptyDir (`quickwit.dataSizeLimit`), `/tmp` another;
  the root filesystem is read-only.
- **Quickwit has no authentication.** Its Service is ClusterIP, and a
  NetworkPolicy (`quickwit.networkPolicy.enabled`, on) admits port 7280 only
  from this release's Grafana and Vector pods. It needs a CNI that enforces
  NetworkPolicy.
- **Vector feeds it.** With `quickwit.enabled` Vector runs with
  `--config /etc/vector/vector-k8s-quickwit.yaml` after its base config and
  `QUICKWIT_URL=http://<release>-samma-siem-quickwit.<namespace>.svc:7280` (no
  `/api/v1`): the filtered Workspace records go to the `logs-saas` index,
  best-effort (retried, buffered, then dropped; NATS is never held up).
  `vector.quickwitAlerts: true` adds `vector-k8s-quickwit-alerts.yaml`: alerts
  from consumer `vector-alerts-quickwit` on `SIEM_ALERTS`, which the streams Job
  creates, into the `alerts` index; that path blocks while Quickwit is down and
  the alerts wait in the stream. Both need a Vector image from `34806c1` on
  (samma-io/vector README, "Quickwit (optional)"). `vector.quickwitAlerts`
  without `quickwit.enabled` is refused.
- **The k8s and scanner lanes.** For each of them in `lanes`, Vector also gets
  `vector-k8s-quickwit-<lane>.yaml` (into `logs-k8s`, `logs-scanner`,
  best-effort), reading consumer `vector-quickwit-<lane>` on `SIEM_LOGS`, which the
  streams Job creates (AckWait `consumers.ackWait.vectorQuickwitLogs`). They need
  a Vector image from `5fbdb00` on. These overlays layer on the base config and
  `vector-k8s-quickwit.yaml` (its Prometheus exporter) and cannot run alone, and
  the base config reads `vector-workspace` on `SIEM_RAW`, without which Vector does
  not start. A base config without the Workspace lane would be a new file in the
  Vector image, so the chart instead **requires the `workspace` lane, with raw
  records, whenever it would load the k8s or scanner overlay**, and refuses
  otherwise; set `vector.enabled: false` for a release without it. Records reach
  `samma.logs.k8s` and `samma.logs.scanner` only once something publishes there
  (the scanner relay and k8s audit collection are not in this chart).

### Grafana

```yaml
grafana:
  enabled: true
  tag: <short sha of samma-io/grafana with provisioning-k8s>
  existingSecret: siem-grafana
```

`GF_PATHS_PROVISIONING=/etc/grafana/provisioning-k8s`, `QUICKWIT_URL` is
`http://<release>-samma-siem-quickwit.<namespace>.svc:7280/api/v1`. Everything
else comes from `grafana.existingSecret`, a Secret of Grafana's own (key names
in `grafana.keys`):

| Key | Env | |
|---|---|---|
| `admin-password` | `GF_SECURITY_ADMIN_PASSWORD` | required |
| `admin-user` | `GF_SECURITY_ADMIN_USER` | optional, `admin` |
| `postgres-host` | `SIEM_POSTGRES_HOST` | required |
| `postgres-port` | `SIEM_POSTGRES_PORT` | optional, `5432` |
| `postgres-database` | `SIEM_POSTGRES_DB` | required, the database alert-destination writes `siem_alerts` into (`siem`) |
| `postgres-user` | `SIEM_POSTGRES_USER` | required, **a read-only login** |
| `postgres-password` | `SIEM_POSTGRES_PASSWORD` | required |
| `postgres-sslmode` | `SIEM_POSTGRES_SSLMODE` | optional, `require` |

The Postgres datasource runs whatever SQL a dashboard editor types, so
read-only is enforced by the database: create the `siem_alerts_reader` role and
its login as in the samma-io/grafana README, "The read-only database user"
(`CONNECT`, `USAGE` on the schema, `SELECT` on `siem_alerts`, and
`default_transaction_read_only`). **Never** point Grafana at
`postgres.existingSecret`: that is the `siem` role, which owns and writes the
tables. The chart refuses `grafana.existingSecret` equal to it.

```bash
kubectl -n samma-siem create secret generic siem-grafana \
  --from-literal=admin-password="$(openssl rand -base64 24)" \
  --from-literal=postgres-host=<timescaledb host> \
  --from-literal=postgres-database=siem \
  --from-literal=postgres-user=grafana_siem \
  --from-literal=postgres-password='<the role password>'
```

Nothing persists: the dashboards and datasources are provisioned from the
image, and the data directory (`GF_PATHS_DATA=/var/lib/grafana-data`, users
and sessions) is an emptyDir, so a restart forgets UI-made users. The plugins
are baked in, and preinstalled-plugin downloads are off. Grafana runs as uid
472, the owner of its files in the image.

### Reaching Grafana and Quickwit

Neither has an Ingress or a hostname; both are ClusterIP. Use
`kubectl port-forward` (release `samma-siem` in namespace `samma-siem`; the
names are `<release>-samma-siem-*` unless the release name contains
`samma-siem`):

```bash
kubectl -n samma-siem port-forward svc/samma-siem-grafana 3000:3000
# http://localhost:3000, user admin, the admin-password of grafana.existingSecret

kubectl -n samma-siem port-forward svc/samma-siem-quickwit 7280:7280
# http://localhost:7280/ui/search, and the REST API under /api/v1
```

`helm status` prints the exact commands. Exposing either beyond that is a
separate decision and not part of this chart.

### Images built by hand

`ghcr.io/samma-io/quickwit` and `ghcr.io/samma-io/grafana` are not built by CI.
They are pushed with `samma-io/aws-siem`'s `hack/build-images.sh`, which runs
each repo's `make image push` for linux/amd64 and tags with the repo's short
git sha:

```bash
# Sibling checkouts of aws-siem, quickwit and grafana, each on the commit to ship:
# quickwit main at 10d8377 or later (QW_MODE=k8s), grafana with provisioning-k8s
# (samma-io/grafana#3).
echo "$GHCR_TOKEN" | docker login ghcr.io -u <github-user> --password-stdin
aws-siem/hack/build-images.sh quickwit grafana
# tags: git -C quickwit rev-parse --short HEAD, git -C grafana rev-parse --short HEAD
```

Set `quickwit.tag` and `grafana.tag` to those shas (or `.digest`). The chart
fails the render when either is enabled without one, and refuses `latest`.
If the packages are private, list a pull Secret in `workloads.imagePullSecrets`.

## Response policy

How far this SIEM trusts the community blocklist (signed, pulled from samma.io
by siem-reporter) and which addresses are never blocked. The chart renders it
as the ConfigMap `<release>-response-policy` (`policy.yaml`) for the gate and
the response destination. **Neither ships in this chart yet**, so today the
ConfigMap is inert data and nothing is enforced.

```yaml
response:
  community:
    mode: alert-only      # or enforce
  ttlCap: 24h
  allowlist: ["198.18.0.7"]               # never blocked, from any source
  exclusions:
    extraRanges: []                       # on top of the built-in private ranges
    cdnRanges: ["173.245.48.0/20"]        # your CDN's published ranges
```

- **Defaults are alert-only.** Community entries raise alerts and are never
  blocked until `response.community.mode: enforce`.
- **Allowlist and exclusions beat every block**, community or local. The
  built-in private ranges (loopback, RFC 1918, CGNAT, link-local, ULA,
  multicast, documentation, reserved) cannot be turned off. CDN ranges are
  yours to list: they change, and behind a CDN the client address is the CDN's,
  so blocking it blocks everyone using it.
- **`ttlCap`** is the longest any block lasts (at most 168h). A longer request
  is refused, not shortened.
- The chart refuses an unknown mode, a bad duration, an entry that is not an
  address or CIDR, and `0.0.0.0/0` or `::/0` in any list.
- `response.alertDestination.mount: true` mounts the policy into
  alert-destination and sets `ALERTDEST_RESPONSE_POLICY_PATH`. Leave it off
  until the image reads the file (samma-io/alert-destination#16); turning it on
  rolls the pods.

## Values

| Key | Default | What |
|---|---|---|
| `detections.<name>.enabled` | `workspace` on, the rest off | Detections to deploy, see "Detections" |
| `detections.traefik.namespaces` | `[traefik]` | Namespaces allowed to feed the Traefik lane |
| `detections.keycloak.namespaces` | `[keycloak]` | Namespaces allowed to feed the Keycloak lane |
| `detections.{falco,gatekeeper,openappsec}.namespaces` | `[falco]`, `[gatekeeper-system]`, `[open-appsec]` | Namespaces allowed to feed each security tool lane |
| `logRouter.push.existingSecret` | `""` | Secret with `PUSH_TOKEN_<LANE>` per push lane; required with `detections.trivy` |
| `auditCollector.logDir`, `.logFile` | `/var/log/audit/kube`, `kube-apiserver.log` | Where the API server writes its audit log (Talos default) |
| `auditCollector.nodeSelector`, `.tolerations` | control-plane | Where the audit collector runs |
| `streams.audit.maxAge`, `.maxBytes` | `3d`, `64MiB` | `SIEM_AUDIT` limits (with `detections.k8s`) |
| `response.community.mode` | `alert-only` | `alert-only` or `enforce` for community blocklist entries, see "Response policy" |
| `response.ttlCap` | `24h` | Longest block, at most `168h` |
| `response.allowlist` | `[]` | Addresses and CIDRs never blocked |
| `response.exclusions.{extraRanges,cdnRanges}` | `[]` | More ranges never blocked, and your CDN's ranges |
| `response.alertDestination.mount` | `false` | Mount the policy into alert-destination |
| `lanes` | `[]` | Advanced: lanes beyond the detections, see "Lanes" |
| `serviceLanes` | `[]` | Advanced: `{name, namespaces}` per service lane beyond the detections, see "Service lanes" |
| `osqueryGateway.existingSecret` | empty | TLS Secret of the osquery gateway, required with `detections.osquery` |
| `osqueryGateway.service.{type,port,nodePort}` | `ClusterIP`, `8443`, none | How osquery hosts reach the gateway |
| `osqueryGateway.{image,tag,replicas,resources}` | `timberio/vector`, `0.53.0-distroless-libc`, 1 | Gateway image and size |
| `logRouter.enabled` | `true` | Render the log router when `serviceLanes` is not empty |
| `logRouter.{image,tag,digest}` | `timberio/vector`, `0.53.0-distroless-libc` | Router image |
| `logRouter.{replicas,resources}` | `1`, 50m/64Mi, 256Mi limit | Router size |
| `ingester.sources` | `[]` | Advanced: ingester sources beyond the detections |
| `nats.enabled` | `true` | Install the `nats` chart (2.15.0) with JetStream |
| `nats.config.jetstream.fileStore.pvc.size` | `1Gi` | JetStream PVC; must hold the stream caps (`4Gi` with the `k8s` lane) |
| `nats.config.jetstream.fileStore.pvc.storageClassName` | empty | StorageClass of the PVC |
| `nats.natsBox.enabled` | `false` | The upstream chart's always-on nats-box Deployment |
| `nats.*` | | Passed to the [nats chart](https://github.com/nats-io/k8s/tree/main/helm/charts/nats) |
| `externalNats.url` | empty | NATS URL when `nats.enabled` is false (required then) |
| `streams.enabled` | `true` | Render the streams ConfigMap and Job |
| `streams.{raw,logs,services,alerts,ingesterSlices}.maxAge` | see table | Whole number with `s`, `m`, `h` or `d` |
| `streams.{raw,logs,services,alerts,ingesterSlices}.maxBytes` | see table | Whole number with `B`, `KiB`, `MiB`, `GiB` or `TiB` |
| `streams.{raw,logs,alerts,ingesterSlices}.duplicateWindow` | see table | Duration as above; `raw` at least 6h plus the Workspace `reconcileInterval` |
| `streams.logs.laneMaxBytes` | `{k8s: 2GiB}` | Added to `SIEM_LOGS`'s cap per lane in `lanes`; grow the PVC with it |
| `consumers.maxDeliver` | `5` | Deliveries before a message is given up |
| `consumers.ackWait.*` | see table | Per consumer kind |
| `natsBox.image`, `.tag`, `.digest` | `natsio/nats-box` `0.18.1` + digest | Image of the streams Job; a digest wins over the tag |
| `natsBox.runAsUser` | `65532` | uid of the streams Job |
| `s3.endpoint` | empty | S3 endpoint; empty with `minio.enabled` means the bundled MinIO |
| `s3.bucket` | `samma-siem-archive` | Archive bucket (`s3://<bucket>/<lane>/date=YYYY-MM-DD/...`) |
| `s3.region` | `us-east-1` | Region |
| `s3.existingSecret` | empty | Secret with the S3 keys; empty with `minio.enabled` means the MinIO root Secret |
| `s3.accessKeyIdKey`, `s3.secretAccessKeyKey` | `accessKeyId`, `secretAccessKey` | Key names in `s3.existingSecret` |
| `s3.forcePathStyle` | `true` | Path-style addressing (MinIO); siem-storage and Quickwit |
| `minioClient.image`, `.tag`, `.digest` | `cgr.dev/chainguard/minio-client` + digest | Image of the bucket Job |
| `minio.enabled` | `true` | Install the `minio` chart (5.4.0), standalone, one 10Gi PVC |
| `minio.existingSecret` | empty | Secret with `rootUser` and `rootPassword`; required unless `minio.rootUser` and `rootPassword` are set or `minio.allowGeneratedCredentials` is true |
| `minio.allowGeneratedCredentials` | `false` | Dev opt-in: let the minio chart generate the root credentials |
| `jobs.asHooks` | `true` | Run the streams and bucket Jobs as Helm hooks; `false` for installers that wait for Ready |
| `dashboard.enabled` | `false` | Report to the Samma dashboard, see "Reporting to the Samma dashboard" |
| `dashboard.url` | `https://www.samma.io` | Dashboard base URL; must be `https` |
| `dashboard.key` | empty | The SIEM key; the chart makes Secret `<release>-samma-siem-reporter-key` |
| `dashboard.existingSecret`, `dashboard.secretKey` | empty, `key` | A Secret holding the SIEM key instead of `dashboard.key` |
| `reporter.image`, `.tag`, `.digest` | `ghcr.io/samma-io/siem-reporter` `1588beb` | Image of the reporter |
| `reporter.intervalSeconds` | `300` | Seconds between reports, at least 60 |
| `reporter.componentSelectors` | `[]` | Label selectors of more workloads to report |
| `reporter.env` | `{}` | Extra `REPORTER_*` env |
| `minio.*` | | Passed to the [minio chart](https://github.com/minio/minio/tree/master/helm/minio) |
| `postgres.existingSecret` | `siem-postgres` | Secret holding a DSN for the existing TimescaleDB (database `siem`, never `scan_results`); required by the ingester and alert-destination |
| `postgres.dsnKey` | `dsn` | Key of the DSN in that Secret |
| `workloads.runAsUser` | `65532` | uid of every workload |
| `workloads.nodeSelector` | `kubernetes.io/arch: amd64` | Node selector of every workload |
| `workloads.tolerations`, `.affinity`, `.podAnnotations` | empty | Scheduling and pod annotations |
| `workloads.imagePullSecrets` | `[]` | Pull Secrets, by name, for private ghcr.io packages |
| `<component>.enabled` | `true` | `ingester`, `vector`, `detectionEngine`, `alertDestination`, `storage`; `false` for `quickwit`, `grafana` |
| `<component>.image`, `.tag`, `.digest`, `.pullPolicy` | see "Workloads" | A digest wins over the tag; `latest` is refused |
| `<component>.resources` | as on v2 | Requests and limits |
| `vector.replicas`, `detectionEngine.replicas`, `alertDestination.replicas` | `1` | Replicas |
| `vector.configPath` | `/etc/vector/vector-k8s.yaml` | Config file in the image |
| `vector.quickwitAlerts` | `false` | With `quickwit.enabled`: alerts into Quickwit, consumer `vector-alerts-quickwit` |
| `detectionEngine.workers` | `2` | `ENGINE_WORKERS` |
| `alertDestination.messageTimeout` | `60s` | `ALERTDEST_DAEMON_MESSAGE_TIMEOUT`; must be below `consumers.ackWait.alertDestination` |
| `alertDestination.routes` | empty | A whole routing table; empty is the postgres-only table |
| `alertDestination.slack.enabled` | `false` | `require_slack`; needs `routes`, `existingSecret` and an image from `e9987eb` on |
| `alertDestination.existingSecret` | empty | Secret with keys `slack-token`, `github-token`; required when Slack or GitHub is routed |
| `ingester.replicas`, `.scheduleInterval`, `.reconcileInterval` | `0`, `10m`, `1h` | Defaults for every source |
| `ingester.perSource.<source>.replicas` | `0` | 0 or 1 |
| `ingester.perSource.<source>.existingSecret`, `.secretOptional` | `ingester-<google, slack, onepassword, cloudflare>`, `true` | Credential Secret of the source (key `key.json` for Workspace, `token` for the others) |
| `ingester.perSource.<source>.env` | Workspace subject and service account, 1Password base URL, Cloudflare account and zone ids, empty | Extra `INGESTER_*` settings |
| `storage.backends` | `[postgres, s3]` | `STORAGE_BACKENDS`; also which storage consumers exist |
| `storage.batchSize`, `.batchWait` | `100`, `1s` | Postgres batches |
| `storage.eventsRetention` | `30 days` | TimescaleDB retention of `siem_events` |
| `storage.s3.flushInterval`, `.flushBytes` | `5m`, `16777216` | S3 object flush; the interval must stay below `consumers.ackWait.storageS3Logs` |
| `storage.replicas` | `1` | Replicas |
| `quickwit.metastore.existingSecret`, `.uriKey` | empty (required), `uri` | Secret with the `postgres://` metastore URI |
| `quickwit.indexRootUri` | empty: `s3://<s3.bucket>/quickwit/indexes` | `QW_DEFAULT_INDEX_ROOT_URI` |
| `quickwit.networkPolicy.enabled` | `true` | Admit 7280 only from this release's Grafana and Vector |
| `quickwit.dataSizeLimit` | `2Gi` | emptyDir size of `QW_DATA_DIR` |
| `grafana.existingSecret` | empty (required) | Admin password and read-only Postgres login; never `postgres.existingSecret` |
| `grafana.keys.*` | see "Grafana" | Key names in that Secret |
| `grafana.runAsUser` | `472` | uid of the Grafana pod |
| `grafana.replicas` | `1` | Replicas |
| `<component>.env` | `{}` | Extra env, see "Workloads" |

Notes:

- **MinIO image.** MinIO no longer publishes images on quay.io or Docker Hub, and
  the minio chart's defaults no longer pull. The chart therefore uses Chainguard's
  `minio` and `minio-client` images, pinned by digest. To mirror your own, set
  `minio.image` and `minioClient`.
- **MinIO users.** The upstream default creates a `console` / `console123`
  consoleAdmin user. This chart sets `minio.users`, `policies`, `svcaccts` and
  `buckets` to empty. The bucket is created by this chart's own Job.
- **Credentials and GitOps.** With empty `minio.rootUser` / `rootPassword`, the
  minio chart keeps the Secret already in the cluster, or generates one at install.
  `helm template` cannot read the cluster, so it generates new credentials on every
  render. The chart refuses this by default: set `minio.existingSecret`, or opt in with `minio.allowGeneratedCredentials`.
- **The bucket Job** has no shell. mc reads `MC_HOST_s3`, which the kubelet builds
  from the Secret, so the access key and secret must be URL-safe. MinIO's
  generated ones are alphanumeric. The Job runs only with `minio.enabled`. With
  another S3, create the bucket there.
- **Postgres.** The ingester keeps `ingester_checkpoint` there, and
  alert-destination `alert_ledger` and `siem_alerts`, and siem-storage
  `siem_events`; each creates its tables at start. The ingester and
  alert-destination mount the DSN from `postgres.existingSecret` as a file
  (`*_POSTGRES_DSN_FILE`); siem-storage, which has no file setting, reads it
  with `secretKeyRef`. It is never in values. The chart creates neither the
  Secret nor the database: create the role, database and Secret as in
  `samma-io/deploy` `siem/README.md` ("First install").

## Checking a change

```bash
helm dependency build   # after the two `helm repo add` above chart/samma-siem
helm lint --strict chart/samma-siem --set minio.allowGeneratedCredentials=true
helm lint --strict chart/samma-siem --set minio.allowGeneratedCredentials=true -f chart/samma-siem/ci/all-lanes-values.yaml
helm lint --strict chart/samma-siem --set minio.allowGeneratedCredentials=true -f chart/samma-siem/ci/all-enabled-values.yaml
helm template ci chart/samma-siem --namespace samma --set minio.allowGeneratedCredentials=true
hack/check-chart.sh            # streams, consumers, workloads and refusals: default, all lanes, all enabled
```

CI (`.github/workflows/chart.yml`) runs the same steps with Helm 3 and Helm 4.
