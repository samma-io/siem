{{- /*
samma-siem.fullname is the prefix of every object this chart (not its
subcharts) creates.
*/ -}}
{{- define "samma-siem.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "samma-siem.labels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: siem
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- /*
samma-siem.image renders an image reference from a values block with image,
tag and digest: image@sha256:... when a digest is set, else image:tag.

  {{ include "samma-siem.image" .Values.natsBox }}
*/ -}}
{{- define "samma-siem.image" -}}
{{- if .digest -}}
{{- $digest := .digest -}}
{{- if not (hasPrefix "sha256:" $digest) }}{{ $digest = printf "sha256:%s" $digest }}{{ end -}}
{{ .image }}@{{ $digest }}
{{- else -}}
{{ .image }}:{{ required "an image needs a tag or a digest" .tag }}
{{- end -}}
{{- end -}}

{{- /*
samma-siem.subchartFullname mirrors the fullname helper of the nats and
minio charts, which is how their Services and Secrets are named.

  {{ include "samma-siem.subchartFullname" (dict "name" "nats" "values" .Values.nats "release" .Release) }}
*/ -}}
{{- define "samma-siem.subchartFullname" -}}
{{- if .values.fullnameOverride -}}
{{- .values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .name .values.nameOverride -}}
{{- if contains $name .release.Name -}}
{{- .release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /*
samma-siem.natsUrl: the subchart's Service with nats.enabled, else
externalNats.url.
*/ -}}
{{- define "samma-siem.natsUrl" -}}
{{- if .Values.nats.enabled -}}
{{- $port := 4222 -}}
{{- with .Values.nats.config }}{{ with .nats }}{{ with .port }}{{ $port = . }}{{ end }}{{ end }}{{ end -}}
nats://{{ include "samma-siem.subchartFullname" (dict "name" "nats" "values" .Values.nats "release" .Release) }}.{{ .Release.Namespace }}.svc:{{ $port }}
{{- else -}}
{{- required "externalNats.url is required when nats.enabled is false" .Values.externalNats.url -}}
{{- end -}}
{{- end -}}

{{- /*
samma-siem.minioFullname names the MinIO Service and root Secret.
*/ -}}
{{- define "samma-siem.minioFullname" -}}
{{- include "samma-siem.subchartFullname" (dict "name" "minio" "values" .Values.minio "release" .Release) -}}
{{- end -}}

{{- /*
samma-siem.s3Endpoint: s3.endpoint, else the bundled MinIO.
*/ -}}
{{- define "samma-siem.s3Endpoint" -}}
{{- if .Values.s3.endpoint -}}
{{- .Values.s3.endpoint -}}
{{- else if .Values.minio.enabled -}}
http://{{ include "samma-siem.minioFullname" . }}.{{ .Release.Namespace }}.svc:{{ .Values.minio.service.port | default 9000 }}
{{- else -}}
{{- fail "s3.endpoint is required when minio.enabled is false" -}}
{{- end -}}
{{- end -}}

{{- /*
samma-siem.s3Credentials returns a dict (as JSON) with secret, idKey and
secretKey: s3.existingSecret with its key names, else the MinIO root Secret.
*/ -}}
{{- define "samma-siem.s3Credentials" -}}
{{- if .Values.s3.existingSecret -}}
{{- dict "secret" .Values.s3.existingSecret "idKey" .Values.s3.accessKeyIdKey "secretKey" .Values.s3.secretAccessKeyKey | toJson -}}
{{- else if .Values.minio.enabled -}}
{{- dict "secret" (.Values.minio.existingSecret | default (include "samma-siem.minioFullname" .)) "idKey" "rootUser" "secretKey" "rootPassword" | toJson -}}
{{- else -}}
{{- fail "s3.existingSecret is required when minio.enabled is false" -}}
{{- end -}}
{{- end -}}

{{- /*
samma-siem.nanos converts a duration like 300s, 20m, 24h or 7d to
nanoseconds, the unit of JetStream's JSON configs.
*/ -}}
{{- define "samma-siem.nanos" -}}
{{- $s := toString . -}}
{{- $units := dict "s" 1 "m" 60 "h" 3600 "d" 86400 -}}
{{- $n := regexFind "^[0-9]+" $s -}}
{{- $u := trimPrefix $n $s -}}
{{- if or (not $n) (not (hasKey $units $u)) -}}
{{- fail (printf "duration %q: use a whole number with s, m, h or d, like 7d" $s) -}}
{{- end -}}
{{- mul (atoi $n) (get $units $u) 1000000000 -}}
{{- end -}}

{{- /*
samma-siem.bytes converts a size like 400MiB to bytes.
*/ -}}
{{- define "samma-siem.bytes" -}}
{{- $s := toString . -}}
{{- $units := dict "B" 1 "KiB" 1024 "MiB" 1048576 "GiB" 1073741824 "TiB" 1099511627776 -}}
{{- $n := regexFind "^[0-9]+" $s -}}
{{- $u := trimPrefix $n $s -}}
{{- if or (not $n) (not (hasKey $units $u)) -}}
{{- fail (printf "size %q: use a whole number with B, KiB, MiB, GiB or TiB, like 400MiB" $s) -}}
{{- end -}}
{{- mul (atoi $n) (get $units $u) -}}
{{- end -}}

{{- /*
samma-siem.lanes returns the lanes as a JSON list of {name, raw}. A lane is
a lowercase name (lane-names.md); a plain string has raw: true.
*/ -}}
{{- define "samma-siem.lanes" -}}
{{- $out := list -}}
{{- $seen := dict -}}
{{- range include "samma-siem.detections" . | fromJsonArray -}}
{{- if not (or .service .audit) -}}
{{- $_ := set $seen .lane true -}}
{{- $out = append $out (dict "name" .lane "raw" .raw) -}}
{{- end -}}
{{- end -}}
{{- range .Values.lanes | default list -}}
{{- $lane := dict "name" "" "raw" true -}}
{{- if kindIs "map" . -}}
{{- $_ := set $lane "name" (toString (.name | default "")) -}}
{{- if hasKey . "raw" }}{{ $_ := set $lane "raw" .raw }}{{ end -}}
{{- else -}}
{{- $_ := set $lane "name" (toString .) -}}
{{- end -}}
{{- if not (regexMatch "^[a-z0-9]+(-[a-z0-9]+)*$" $lane.name) -}}
{{- fail (printf "lane %q: a lane is a lowercase name like workspace, never a wildcard" $lane.name) -}}
{{- end -}}
{{- /* An entry here replaces a detection's lane of the same name (its raw wins). */ -}}
{{- if hasKey $seen $lane.name -}}
{{- $kept := list -}}
{{- range $out }}{{ if eq .name $lane.name }}{{ $kept = append $kept $lane }}{{ else }}{{ $kept = append $kept . }}{{ end }}{{ end -}}
{{- $out = $kept -}}
{{- else -}}
{{- $_ := set $seen $lane.name true -}}
{{- $out = append $out $lane -}}
{{- end -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{- /*
samma-siem.detections: the enabled entries of .Values.detections, each merged
with its catalog entry in files/detections.yaml and its own name as .name,
as a JSON list in catalog order. An unknown name is refused.
*/ -}}
{{- define "samma-siem.detections" -}}
{{- $catalog := .Files.Get "files/detections.yaml" | fromYaml -}}
{{- $want := .Values.detections | default dict -}}
{{- range $name, $d := $want -}}
{{- if not (hasKey $catalog $name) -}}
{{- fail (printf "detections.%s: not a detection this chart knows; one of %s" $name (join ", " (keys $catalog | sortAlpha))) -}}
{{- end -}}
{{- if not (kindIs "map" $d) }}{{ fail (printf "detections.%s: a map like {enabled: true}" $name) }}{{ end -}}
{{- end -}}
{{- $out := list -}}
{{- range $name := keys $catalog | sortAlpha -}}
{{- $d := get $want $name | default dict -}}
{{- if $d.enabled -}}
{{- $entry := merge (dict "name" $name) (deepCopy (get $catalog $name)) -}}
{{- if and (get $catalog $name).service (hasKey $d "namespaces") }}{{ $_ := set $entry "namespaces" $d.namespaces }}{{ end -}}
{{- $out = append $out $entry -}}
{{- end -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{- /*
samma-siem.auditOn: "true" when detections.k8s is enabled and lanes does not
list k8s (an explicit lanes entry keeps the older SIEM_LOGS path, fed from
outside the chart). The chart then runs k8s-audit-collector, the SIEM_AUDIT
stream and detection-engine-k8s on samma.audit.k8s.
*/ -}}
{{- define "samma-siem.auditOn" -}}
{{- $explicit := false -}}
{{- range .Values.lanes | default list -}}
{{- $n := "" -}}
{{- if kindIs "map" . }}{{ $n = toString (.name | default "") }}{{ else }}{{ $n = toString . }}{{ end -}}
{{- if eq $n "k8s" }}{{ $explicit = true }}{{ end -}}
{{- end -}}
{{- if not $explicit -}}
{{- range include "samma-siem.detections" . | fromJsonArray -}}
{{- if .audit }}true{{ end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /*
samma-siem.storageOn: "true" when siem-storage runs: storage.enabled and at
least one lane in SIEM_LOGS (service lanes are not stored).
*/ -}}
{{- define "samma-siem.storageOn" -}}
{{- if and .Values.storage.enabled (include "samma-siem.lanes" . | fromJsonArray) }}true{{ end -}}
{{- end -}}

{{- /*
samma-siem.detectionEnabled: "true" when detections.<name>.enabled.
  {{ if include "samma-siem.detectionEnabled" (dict "root" . "name" "osquery") }}
*/ -}}
{{- define "samma-siem.detectionEnabled" -}}
{{- $d := get (.root.Values.detections | default dict) .name | default dict -}}
{{- if $d.enabled }}true{{ end -}}
{{- end -}}

{{- /*
samma-siem.ingesterSources: the ingester sources of the enabled detections
plus ingester.sources, without duplicates, as a JSON list.
*/ -}}
{{- define "samma-siem.ingesterSources" -}}
{{- $out := list -}}
{{- range include "samma-siem.detections" . | fromJsonArray -}}
{{- if .ingester }}{{ $out = append $out .ingester }}{{ end -}}
{{- end -}}
{{- range .Values.ingester.sources | default list -}}
{{- $out = append $out (toString .) -}}
{{- end -}}
{{- toJson ($out | uniq) -}}
{{- end -}}

{{- /*
samma-siem.serviceLanes: serviceLanes as a JSON list of {name, namespaces},
validated. A name is also a lane name, so it may not be in lanes too.
*/ -}}
{{- define "samma-siem.serviceLanes" -}}
{{- $out := list -}}
{{- $seen := dict -}}
{{- $lanes := list -}}
{{- range include "samma-siem.lanes" . | fromJsonArray }}{{ $lanes = append $lanes .name }}{{ end -}}
{{- $entries := list -}}
{{- range include "samma-siem.detections" . | fromJsonArray -}}
{{- if .service }}{{ $entries = append $entries (dict "name" .lane "namespaces" (.namespaces | default list) "parse" (.parse | default "json") "push" (.push | default false)) }}{{ end -}}
{{- end -}}
{{- range .Values.serviceLanes | default list }}{{ $entries = append $entries . }}{{ end -}}
{{- range $entries -}}
{{- if not (kindIs "map" .) }}{{ fail (printf "serviceLanes entry %v: a map like {name: traefik, namespaces: [traefik]}" .) }}{{ end -}}
{{- $name := toString (.name | default "") -}}
{{- if not (regexMatch "^[a-z0-9]+(-[a-z0-9]+)*$" $name) -}}
{{- fail (printf "serviceLanes %q: a lowercase name like traefik, never a wildcard" $name) -}}
{{- end -}}
{{- if hasKey $seen $name }}{{ fail (printf "serviceLanes %q is listed twice (also check detections.%s)" $name $name) }}{{ end -}}
{{- $_ := set $seen $name true -}}
{{- if has $name $lanes }}{{ fail (printf "serviceLanes %q is also in lanes: one engine per lane name" $name) }}{{ end -}}
{{- $push := .push | default false -}}
{{- $ns := .namespaces | default list -}}
{{- if and (not $push) (not $ns) }}{{ fail (printf "serviceLanes %q needs namespaces: the namespaces whose pods may feed it" $name) }}{{ end -}}
{{- range $ns -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" (toString .)) }}{{ fail (printf "serviceLanes %q: namespace %q is not a namespace name" $name (toString .)) }}{{ end -}}
{{- end -}}
{{- $parse := toString (.parse | default "json") -}}
{{- $parsers := ternary (list "json" "trivy") (list "json" "keycloak") $push -}}
{{- if not (has $parse $parsers) }}{{ fail (printf "serviceLanes %q: parse %q is not a k8s-log-router %s parser; one of %s" $name $parse (ternary "push" "log" $push) (join ", " $parsers)) }}{{ end -}}
{{- $out = append $out (dict "name" $name "namespaces" $ns "parse" $parse "push" $push) -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{- /*
samma-siem.engines: every detection engine, {name, stream, subject}: one per
lane on SIEM_LOGS, one per service lane on SIEM_SERVICES and, with the audit
collector, k8s on SIEM_AUDIT.
*/ -}}
{{- define "samma-siem.engines" -}}
{{- $out := list -}}
{{- range include "samma-siem.lanes" . | fromJsonArray -}}
{{- $out = append $out (dict "name" .name "stream" "SIEM_LOGS" "subject" (printf "samma.logs.%s" .name)) -}}
{{- end -}}
{{- range include "samma-siem.serviceLanes" . | fromJsonArray -}}
{{- $out = append $out (dict "name" .name "stream" "SIEM_SERVICES" "subject" (printf "samma.logs.svc.%s" .name)) -}}
{{- end -}}
{{- if include "samma-siem.auditOn" . -}}
{{- $out = append $out (dict "name" "k8s" "stream" "SIEM_AUDIT" "subject" "samma.audit.k8s") -}}
{{- end -}}
{{- if not $out }}{{ fail "enable at least one detection (detections.<name>.enabled), or list a lane in lanes or serviceLanes" }}{{ end -}}
{{- toJson $out -}}
{{- end -}}

{{- /*
samma-siem.podSecurity / samma-siem.containerSecurity: the hardened
contexts every hook Job here runs with.
*/ -}}
{{- define "samma-siem.podSecurity" -}}
runAsNonRoot: true
runAsUser: {{ .runAsUser }}
runAsGroup: {{ .runAsUser }}
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "samma-siem.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}

{{- /*
samma-siem.workloadImage: samma-siem.image for a workload, which must be
pinned: a tag that is a commit (never latest) or a digest.

  {{ include "samma-siem.workloadImage" (dict "name" "vector" "values" .Values.vector) }}
*/ -}}
{{- define "samma-siem.workloadImage" -}}
{{- $v := .values -}}
{{- if not $v.image }}{{ fail (printf "%s.image is required" .name) }}{{ end -}}
{{- if and (not $v.digest) (or (not $v.tag) (eq (toString $v.tag) "latest")) -}}
{{- fail (printf "%s.tag must be an image tag like a commit sha, never latest (or set %s.digest)" .name .name) -}}
{{- end -}}
{{- include "samma-siem.image" (dict "image" $v.image "tag" (toString ($v.tag | default "")) "digest" $v.digest) -}}
{{- end -}}

{{- /*
samma-siem.workloadName: <fullname>-<suffix>, at most 63 characters, so it
is also a valid Service name.
*/ -}}
{{- define "samma-siem.workloadName" -}}
{{- printf "%s-%s" (include "samma-siem.fullname" .root) .suffix | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- /*
samma-siem.selectorLabels: the immutable selector of a workload, from
component (detection-engine) and an optional lane or source.

  {{ include "samma-siem.selectorLabels" (dict "root" $ "component" "ingester" "instance" "google-workspace") }}
*/ -}}
{{- define "samma-siem.selectorLabels" -}}
app.kubernetes.io/name: {{ .root.Chart.Name }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- with .instance }}
siem.samma.io/instance: {{ . }}
{{- end }}
{{- end -}}

{{- /*
samma-siem.workloadPodSpec: the pod-level fields every workload shares:
scheduling, pull Secrets, no service account token and the hardened pod
security context, as workloads.runAsUser.
*/ -}}
{{- define "samma-siem.workloadPodSpec" -}}
{{- include "samma-siem.workloadPodSpecAs" (dict "root" . "runAsUser" .Values.workloads.runAsUser) -}}
{{- end -}}

{{- /*
samma-siem.workloadPodSpecAs: samma-siem.workloadPodSpec as another non-root
uid, for an image whose files belong to its own user (Grafana, 472).

  {{ include "samma-siem.workloadPodSpecAs" (dict "root" . "runAsUser" 472) }}
*/ -}}
{{- define "samma-siem.workloadPodSpecAs" -}}
{{- $w := .root.Values.workloads -}}
{{- if not (gt (int .runAsUser) 0) }}{{ fail "a workload runs as a non-root uid" }}{{ end -}}
automountServiceAccountToken: false
{{- with $w.imagePullSecrets }}
imagePullSecrets:
  {{- range . }}
  - name: {{ if kindIs "map" . }}{{ .name }}{{ else }}{{ . }}{{ end }}
  {{- end }}
{{- end }}
{{- with $w.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with $w.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with $w.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
securityContext:
  {{- include "samma-siem.podSecurity" (dict "runAsUser" .runAsUser) | nindent 2 }}
{{- end -}}

{{- /*
samma-siem.extraEnv renders a name: value map as env entries, sorted, and
leaves out empty values. A name the chart sets itself is refused.

  {{ include "samma-siem.extraEnv" (dict "env" .Values.vector.env "reserved" (list "NATS_URL") "what" "vector.env") }}
*/ -}}
{{- define "samma-siem.extraEnv" -}}
{{- $env := .env | default dict -}}
{{- range $name := keys $env | sortAlpha }}
{{- if has $name $.reserved }}{{ fail (printf "%s.%s is set by the chart" $.what $name) }}{{ end -}}
{{- $value := get $env $name -}}
{{- if not (eq (toString $value) "") }}
- name: {{ $name }}
  value: {{ toString $value | quote }}
{{- end }}
{{- end }}
{{- end -}}

{{- /*
samma-siem.postgresSecret: postgres.existingSecret, required by the
workloads that keep state in Postgres.
*/ -}}
{{- define "samma-siem.postgresSecret" -}}
{{- required "postgres.existingSecret (a Secret with the DSN of the siem database) is required by the ingester, alert-destination and siem-storage" .Values.postgres.existingSecret -}}
{{- end -}}

{{- /*
samma-siem.seconds: a duration like 60s or 2m in whole seconds.
*/ -}}
{{- define "samma-siem.seconds" -}}
{{- div (include "samma-siem.nanos" .) 1000000000 -}}
{{- end -}}


{{- /*
samma-siem.storageBackends: storage.backends, checked, as a JSON list.
*/ -}}
{{- define "samma-siem.storageBackends" -}}
{{- $b := .Values.storage.backends | default list -}}
{{- if not $b }}{{ fail "storage.backends must list postgres, s3 or both" }}{{ end -}}
{{- range $b }}{{ if not (has (toString .) (list "postgres" "s3")) }}{{ fail (printf "storage.backends: %q is not supported by this chart (postgres, s3)" (toString .)) }}{{ end }}{{ end -}}
{{- toJson (uniq $b) -}}
{{- end -}}

{{- /*
samma-siem.quickwitUrl: the in-cluster REST base of the quickwit Service.
*/ -}}
{{- define "samma-siem.quickwitUrl" -}}
http://{{ include "samma-siem.workloadName" (dict "root" . "suffix" "quickwit") }}.{{ .Release.Namespace }}.svc:7280
{{- end -}}

{{- /*
ArgoCD ordering. Helm runs the streams and bucket Jobs as post-install and
post-upgrade hooks, which ArgoCD would map to PostSync, after the workloads
had already started and crash-looped on missing consumers. Under ArgoCD the
Jobs are Sync hooks instead, and the sync goes in three waves:

  0  NATS, MinIO and everything else (ConfigMaps, Secrets, Services)
  1  the streams and bucket Jobs (samma-siem.argocdJobHook)
  2  this chart's Deployments (samma-siem.argocdWorkloadWave)

The subcharts stay in the default wave 0: the MinIO chart cannot annotate
its Secret, ServiceAccount or ConfigMap, so a negative wave on its Deployment
would leave it waiting for them. ArgoCD ignores the helm.sh/hook annotations
when argocd.argoproj.io/hook is set, and Helm ignores these, so a plain
`helm install` still runs the Jobs as post-install/post-upgrade hooks.
*/ -}}
{{- define "samma-siem.argocdJobHook" -}}
argocd.argoproj.io/hook: Sync
argocd.argoproj.io/hook-delete-policy: BeforeHookCreation
argocd.argoproj.io/sync-wave: "1"
{{- end -}}

{{- /*
samma-siem.helmJobHook / samma-siem.jobNameSuffix: the streams and bucket Jobs
are post-install/post-upgrade hooks by default. Helm's --wait does not run a
post-install hook until the release's workloads are Ready, and the workloads
cannot be Ready before the Jobs have created the consumers and the bucket, so
an install with --wait (or an engine that always waits) deadlocks. With
jobs.asHooks=false the Jobs are ordinary release resources instead: Helm applies
them with everything else and --wait waits for them to complete. A Job's spec
is immutable, so the name then carries the release revision, and every upgrade
creates a fresh Job (the old one is pruned by Helm).
*/ -}}
{{- define "samma-siem.helmJobHook" -}}
{{- if .Values.jobs.asHooks -}}
helm.sh/hook: post-install,post-upgrade
helm.sh/hook-weight: "0"
helm.sh/hook-delete-policy: before-hook-creation
{{- end -}}
{{- end -}}

{{- define "samma-siem.jobNameSuffix" -}}
{{- if not .Values.jobs.asHooks }}-r{{ .Release.Revision }}{{ end -}}
{{- end -}}

{{- define "samma-siem.argocdWorkloadWave" -}}
argocd.argoproj.io/sync-wave: "2"
{{- end -}}

{{- /*
samma-siem.alertTokenDestinations: the token-holding destinations (slack,
github) alert-destination will build, as a JSON list. Mirrors its
routedDestinations: every deliveries[].to of routes[] and default. The
default table names none; slack.enabled counts as slack.
*/ -}}
{{- define "samma-siem.alertTokenDestinations" -}}
{{- $v := .Values.alertDestination -}}
{{- $named := list -}}
{{- if $v.slack.enabled }}{{ $named = append $named "slack" }}{{ end -}}
{{- if $v.routes -}}
{{- $t := fromYaml (toString $v.routes) -}}
{{- if hasKey $t "Error" }}{{ fail (printf "alertDestination.routes is not a YAML routing table: %s" (get $t "Error")) }}{{ end -}}
{{- $deliveries := list -}}
{{- range ($t.routes | default list) }}{{ if kindIs "map" . }}{{ $deliveries = concat $deliveries (.deliveries | default list) }}{{ end }}{{ end -}}
{{- with $t.default }}{{ if kindIs "map" . }}{{ $deliveries = concat $deliveries (.deliveries | default list) }}{{ end }}{{ end -}}
{{- range $deliveries -}}
{{- if kindIs "map" . -}}
{{- $to := toString (.to | default "") -}}
{{- if has $to (list "slack" "github") }}{{ $named = append $named $to }}{{ end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- toJson (uniq $named | sortAlpha) -}}
{{- end -}}

{{- /*
samma-siem.vectorQuickwitAlerts: "true" when Vector reads SIEM_ALERTS into
Quickwit (vector.quickwitAlerts), which also needs the consumer
vector-alerts-quickwit. Only with quickwit.enabled, and only when the Vector
Deployment renders (vector.enabled and a lane with raw records): without a
reader the consumer would only track unacked alerts.
*/ -}}
{{- define "samma-siem.vectorQuickwitAlerts" -}}
{{- if .Values.vector.quickwitAlerts -}}
{{- if not .Values.quickwit.enabled }}{{ fail "vector.quickwitAlerts needs quickwit.enabled: the alerts overlay posts to this release's Quickwit" }}{{ end -}}
{{- $raw := false -}}
{{- range include "samma-siem.lanes" . | fromJsonArray }}{{ if .raw }}{{ $raw = true }}{{ end }}{{ end -}}
{{- if and .Values.vector.enabled $raw }}true{{ end -}}
{{- end -}}
{{- end -}}

{{- /*
samma-siem.vectorQuickwitLanes: the NATS-only lanes (k8s, scanner) whose
Quickwit overlay Vector loads, as a JSON list: with quickwit.enabled and
vector.enabled, for each of them in lanes. Each overlay reads its own
consumer vector-quickwit-<lane> on SIEM_LOGS, which the streams Job creates
for exactly these lanes; Vector does not start if one is missing.

The overlays are layered on vector-k8s.yaml and vector-k8s-quickwit.yaml
(its Prometheus exporter) and cannot run without them, and vector-k8s.yaml
reads consumer vector-workspace on SIEM_RAW. So they need the workspace lane
with raw records; without it the chart refuses rather than render a Vector
that would not start.
*/ -}}
{{- define "samma-siem.vectorQuickwitLanes" -}}
{{- $out := list -}}
{{- if and .Values.quickwit.enabled .Values.vector.enabled -}}
{{- $workspace := false -}}
{{- range include "samma-siem.lanes" . | fromJsonArray -}}
{{- if and (eq .name "workspace") .raw }}{{ $workspace = true }}{{ end -}}
{{- if has .name (list "k8s" "scanner") }}{{ $out = append $out .name }}{{ end -}}
{{- end -}}
{{- if and $out (not $workspace) -}}
{{- fail (printf "vector: the Quickwit overlays of lanes %s layer on vector-k8s.yaml, which reads consumer vector-workspace on SIEM_RAW; add lane workspace (with raw records) to lanes, or set vector.enabled: false" (join ", " $out)) -}}
{{- end -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{- /*
samma-siem.logsMaxBytes: max_bytes of SIEM_LOGS in bytes, streams.logs.maxBytes
plus streams.logs.laneMaxBytes.<lane> for every lane in lanes that has one.
JetStream caps a stream, not a subject, so a lane's cap is room added to the
one stream, shared by every lane in it.
*/ -}}
{{- define "samma-siem.logsMaxBytes" -}}
{{- $total := include "samma-siem.bytes" .Values.streams.logs.maxBytes | int64 -}}
{{- $extra := .Values.streams.logs.laneMaxBytes | default dict -}}
{{- range include "samma-siem.lanes" . | fromJsonArray -}}
{{- with get $extra .name }}{{ $total = add $total (include "samma-siem.bytes" . | int64) }}{{ end -}}
{{- end -}}
{{- $total -}}
{{- end -}}

{{- /*
samma-siem.quantityBytes: a Kubernetes quantity like 1Gi, 500M or 1073741824
in bytes, or "" when it is not one of those forms (the chart then cannot
check it).
*/ -}}
{{- define "samma-siem.quantityBytes" -}}
{{- $s := toString . -}}
{{- $units := dict "" 1 "k" 1000 "K" 1000 "M" 1000000 "G" 1000000000 "T" 1000000000000 "Ki" 1024 "Mi" 1048576 "Gi" 1073741824 "Ti" 1099511627776 -}}
{{- $n := regexFind "^[0-9]+" $s -}}
{{- $u := trimPrefix $n $s -}}
{{- if and $n (hasKey $units $u) -}}
{{- mul (atoi $n) (get $units $u) -}}
{{- end -}}
{{- end -}}
