# Migrating From v1.39.0 to main

This file contains migration guides for breaking changes that have happened on
the main branch since the latest release. These guides are evolving and may not
be polished yet. See `docs/migration-guides/README.md`.

Add your changes below here until release.
As an example, see the [avian crate migration docs](https://github.com/avianphysics/avian/blob/a693f2b7cec0955770fabfa45a8e0fae355c449f/migration-guides/0.7-to-0.8.md).

## Helm chart values standardization

With the addition of other Kubewarden projects such as SBOM Scanner, Network
Enforcer, and Runtime Enforcer, we are standardizing the Values of all
Kubewarden charts.

How to migrate: read the explanation at the top of the `values.yaml` file,
read the sections below here for specifics. Most old keys still work, but they are
deprecated and will be removed in a future release.

### Helm upgrade: do not use `--reuse-values`

> [!IMPORTANT]
> Do `helm upgrade --reset-then-reuse-values` instead of `helm upgrade --reuse-values`

To upgrade, use `--reset-then-reuse-values` (Helm 3.14 or later), or give the
full values file with `-f`:

```console
helm upgrade kubewarden-controller kubewarden/admission-controller \
  --reset-then-reuse-values --set controller.logLevel=debug
```

Do not use `--reuse-values`, as Helm will not read the defaults of the new
chart but use the deprecated values that have precedence, which results in
doing no migration.

### Old values still work, and have precedence

Most old keys stay as deprecated aliases. When an old key is set, it wins over
its new key. The section [Deprecated keys](#deprecated-keys) lists them.

Thus, if your values file sets an old key, a change to the new key has no
effect. For example, setting these new values has no effect, as we still
set the old deprecated values:

```yaml
# new values. Don't take into effect because you must remove
# deprecated keys first:
controller:
  logLevel: debug      # no effect
  replicas: 3          # no effect
  image:
    tag: v1.40         # no effect
    
# deprecated values: 
logLevel: info         # deprecated, wins
replicas: 1            # deprecated, wins
image:
  tag: v1.39           # deprecated, wins 

```


How to migrate: move each old key to its new key, and remove the old key.


### Image registry: `global.imageRegistry` replaces `global.cattle.systemDefaultRegistry`

Before, the chart took the registry of all images and of the recommended
policies from `global.cattle.systemDefaultRegistry`. The default was
`ghcr.io`. For the policies, the chart replaced it with
`recommendedPolicies.defaultPoliciesRegistry`.

Now:
- The chart ignores `global.cattle.systemDefaultRegistry`, and the render
  does not fail.
- If `global.imageRegistry` is set, it replaces the registry of every image. It
  also sets the registry of the recommended policies, as
  `global.cattle.systemDefaultRegistry` did.
  `recommendedPolicies.defaultPoliciesRegistry` still wins for the policies.
- Each image has its own registry in `<workload>.image.registry`, with the
  default `ghcr.io`.

How to migrate: if you use a private registry or an air-gapped installation,
set `global.imageRegistry`. In Rancher, set "Container image registry" in the
form. For the policies, set `recommendedPolicies.defaultPoliciesRegistry`:

```yaml
global:
  imageRegistry: registry.example.com
recommendedPolicies:
  defaultPoliciesRegistry: registry.example.com # or ghcr.io
```

### Images move into the workload blocks

Before, `image.repository`, `image.tag` and `image.pullPolicy` held the
controller image. `preDeleteJob.image` held the `kuberlr-kubectl` image of the
post-install Job, not the image of the pre-delete Job.

Now, the images are in `controller.image` and `postInstallJob.image`. The old
keys are deprecated, and they are empty by default. As before, the init
container of the controller, the pre-delete Job and the pre-upgrade Job run
the controller image, so they take it from `controller.image`.

How to migrate:

- In your values file, move `image.*` to `controller.image.*`, and move
  `preDeleteJob.image.*` to `postInstallJob.image.*`.
- If a tool reads the image tags from the `values.yaml` of the chart, read
  `controller.image.tag` and `postInstallJob.image.tag`. The old keys are now
  empty. For example: release automation, Hauler manifests, and version
  checks.

### Hook Job names

Before, the pre-delete Job had the name `<release>`, and the post-install Job
had the name `<release>-delete-controller-job`.

Now, the names come from the chart fullname: `<fullname>-pre-delete` and
`<fullname>-post-install`. The pre-upgrade Job keeps
`<fullname>-pre-upgrade`.

How to migrate: if a tool finds the hook Jobs by name, use the new names.

### Labels

Before, `additionalLabels` could replace the fixed chart labels, for example
`app.kubernetes.io/name` or `app.kubernetes.io/version`. The audit scanner
CronJob had the label `app.kubernetes.io/component: controller`. The hook Jobs
had no component label.

Now, the fixed chart labels win over `additionalLabels`. Each workload has its
own component label:

| Workload | label |
| --- | --- |
| audit scanner CronJob | `app.kubernetes.io/component: audit-scanner` |
| pre-delete Job | `app.kubernetes.io/component: pre-delete-job` |
| pre-upgrade Job | `app.kubernetes.io/component: pre-upgrade-job` |
| post-install Job | `app.kubernetes.io/component: post-install-job` |

How to migrate: if a selector, a NetworkPolicy, or a monitoring rule finds the
audit scanner with `app.kubernetes.io/component=controller`, change it to
`audit-scanner`.

### Scheduling keys reach more workloads

Before:

- `global.affinity` reached the controller (when `affinity` was empty), the
  audit scanner, and the default PolicyServer (when `policyServer.affinity`
  was empty). It did not reach the hook Jobs.
- `global.priorityClassName` reached the controller and the default
  PolicyServer only.
- `policyServer.affinity` replaced `global.affinity`.
- `global.tolerations` reached every workload.

Now:

- `global.affinity` and `global.priorityClassName` reach every workload: the
  controller, the audit scanner, the default PolicyServer, and the hook Jobs.
- `policyServer.affinity` merges with `global.affinity`. On a duplicate key,
  `policyServer.affinity` wins.
- The deprecated top-level `affinity` still replaces `global.affinity` on the
  controller.
- `global.tolerations` reaches every workload, as before.

How to migrate: if a global value must not reach a workload, set the key in
the workload blocks, not in `global`. If `policyServer.affinity` must not get
the rules of `global.affinity`, move these rules from `global.affinity` to the
other workload blocks.

### Default PolicyServer annotations

Before, `policyServer.annotations` went to `spec.annotations` of the default
PolicyServer, and from there it got reconciled to its pods.

Now, `policyServer.annotations` also goes to `metadata.annotations` of the
PolicyServer resource. For the pods, the new key is
`policyServer.podAnnotations`. When `policyServer.annotations` is set, it
still replaces the pod annotations of `global`, `common` and `policyServer`.

How to migrate: move the pod annotations to `policyServer.podAnnotations`.
Keep in `policyServer.annotations` only the annotations for the PolicyServer
resource.

### `null` on a deprecated map key

Before, a map key set to `null` removed the field. For example,
`containerSecurityContext: null` rendered no `securityContext` on the
controller and on the audit scanner.

Now, the defaults are in the workload blocks. A deprecated map key set to
`null` counts as unset, so the workload gets the new default.

This applies to `containerSecurityContext`, `podSecurityContext`,
`preDeleteHook.containerSecurityContext`, `preDeleteHook.podSecurityContext`
and `resources.<workload>`.

How to migrate: set the new key to `null`. The old `preDeleteHook` keys set
the pre-delete, pre-upgrade and post-install Jobs. Now `preDeleteJob` sets the
pre-delete and pre-upgrade Jobs, and `postInstallJob` sets the post-install
Job. Set `postInstallJob` only if you use the deprecated telemetry sidecar
mode, because the post-install Job runs only in this mode.

```yaml
# Before
containerSecurityContext: null
podSecurityContext: null
preDeleteHook:
  containerSecurityContext: null
resources:
  controller: null
  
# Now
controller:
  containerSecurityContext: null
  podSecurityContext: null
  resources: null
auditScanner:
  containerSecurityContext: null
  podSecurityContext: null
preDeleteJob:
  containerSecurityContext: null
postInstallJob:              # only in the telemetry sidecar mode
  containerSecurityContext: null
```

A `null` leaf inside a deprecated map still removes that leaf, for example
`resources.controller.limits.cpu: null`.

### Log levels: only `debug`, `info` and `error`

Before, the chart gave any log level to the workloads, and each binary
accepted its own levels, some `warn`, others `warning`, etc.
A level that the binary did not accept, for example `logLevel: warn`, stopped
the controller at start.

Now, every log level Helm chart key accepts only `debug`, `info` and `error`:
`global.logLevel`, `common.logLevel`, `<workload>.logLevel`, and the
deprecated `logLevel`. All Kubewarden charts use these three levels. The
render fails for any other level.

The binaries still accept their own specific log levels, but they aren't
exposed via the Helm chart. One can set them using the env vars of the
container. In the future, the binaries will also standardize their log
level values.

How to migrate:

- Change `auditScanner.logLevel: warning` to `info` or `error`.
- For the `trace` or `warn` level on the default PolicyServer, set
  `KUBEWARDEN_LOG_LEVEL` in `policyServer.extraEnv`. When an entry has this
  name, the chart does not set the variable from the log level.

```yaml
policyServer:
  extraEnv:
    - name: KUBEWARDEN_LOG_LEVEL
      value: trace
```

### Telemetry: `telemetry` is deprecated, use `global.otel`

Before, the `telemetry` block configured an OpenTelemetry sidecar
(`telemetry.mode: sidecar`) or a remote collector (`telemetry.mode: custom`).
`telemetry.metrics` and `telemetry.tracing` turned on metrics and tracing
separately.

Now, the `otel` block configures a remote collector. It is in `global`,
`common` and `controller`. The chart reads `controller.otel`, then
`common.otel`, then `global.otel`. When an `otel.endpoint` is set, the
controller and every PolicyServer export metrics and traces to it. A
top-level `otel` key has no effect.

The `telemetry` block still works. When `telemetry.metrics` or
`telemetry.tracing` is `true`, the chart uses `telemetry` and ignores all the
`otel` blocks.

| Old key | New key |
| --- | --- |
| `telemetry.custom.endpoint` | `global.otel.endpoint` |
| `telemetry.custom.otelCollectorCertificateSecret` | `global.otel.caSecretName` |
| `telemetry.custom.otelCollectorClientCertificateSecret` | `global.otel.clientCertificateSecretName` |
| `telemetry.custom.insecure: true` | an `http://` endpoint. An `https://` endpoint turns TLS on. |
| `telemetry.metrics`, `telemetry.tracing` | none. Both are on when an `otel.endpoint` is set. |
| `telemetry.mode: sidecar`, `telemetry.sidecar.*` | none. Run a collector, and set `global.otel.endpoint`. |
| `ports.metrics` | none. Metrics go through OTLP. |

How to migrate:

1. Move the `telemetry.custom.*` keys to `global.otel.*`. If a parent chart
   installs this chart, and only this chart must export telemetry, use
   `controller.otel.*`.
2. Remove the `telemetry` block from your values file. If you upgrade with
   `--reset-then-reuse-values`, Helm keeps the old values, so also set
   `telemetry.metrics=false` and `telemetry.tracing=false`.

```yaml
# Before
telemetry:
  mode: custom
  metrics: true
  tracing: true
  custom:
    endpoint: https://otel-collector.monitoring:4317
    otelCollectorCertificateSecret: otel-ca
# Now
global:
  otel:
    endpoint: https://otel-collector.monitoring:4317
    caSecretName: otel-ca
```

For other OTLP settings, for example headers or compression, set the
`OTEL_EXPORTER_OTLP_*` environment variables in `controller.extraEnv`. The
controller copies them to every PolicyServer.

The `otel` blocks turn on metrics and tracing together. To turn on only one of
them, keep the deprecated `telemetry` block for now. When a later release
removes `telemetry`, you cannot turn on metrics or tracing separately.

#### Rancher: the answers of the old Questions form win

The Rancher form now uses the new keys, for example `controller.replicas`,
`policyServer.replicas`, `auditScanner.enabled`, `installOptionalCRDs.*` and
`global.otel.*`. The form has no questions for `telemetry.*` now.

After an upgrade, Rancher keeps the values of the old release. These values
can hold the answers of the old form, for example `replicas`,
`policyServer.replicaCount`, `auditScanner.enable` or `telemetry.metrics`.
These old answers win over the new form fields. If `telemetry.metrics` or
`telemetry.tracing` is `true`, the chart ignores `global.otel.*`.

How to migrate: after the upgrade, open "Edit YAML", and remove the old keys.

### Deprecated keys

| Deprecated key | New key |
| --- | --- |
| `image.repository`, `image.tag`, `image.pullPolicy` | `controller.image.repository`, `controller.image.tag`, `controller.image.pullPolicy` |
| `preDeleteJob.image.repository`, `preDeleteJob.image.tag` | `postInstallJob.image.repository`, `postInstallJob.image.tag` |
| `imagePullSecrets` | `global.imagePullSecrets`, or `<workload>.imagePullSecrets` |
| `replicas` | `controller.replicas` |
| `policyServer.replicaCount` | `policyServer.replicas` |
| `resources.controller`, `resources.auditScanner`, `resources.preDeleteJob`, `resources.postInstallJob` | `controller.resources`, `auditScanner.resources`, `preDeleteJob.resources`, `postInstallJob.resources` |
| `policyServer.limits`, `policyServer.requests` | `policyServer.resources.limits`, `policyServer.resources.requests` |
| `podSecurityContext`, `containerSecurityContext` | `controller.*` and `auditScanner.*` with the same names |
| `preDeleteHook.podSecurityContext`, `preDeleteHook.containerSecurityContext` | `preDeleteJob.*` and `postInstallJob.*` with the same names |
| `policyServer.securityContexts.pod`, `policyServer.securityContexts.container` | `policyServer.podSecurityContext`, `policyServer.containerSecurityContext` |
| `policyServer.minAvailable`, `policyServer.maxUnavailable` | `policyServer.podDisruptionBudget.minAvailable`, `policyServer.podDisruptionBudget.maxUnavailable` |
| `auditScanner.enable` | `auditScanner.enabled` |
| `logLevel` | `controller.logLevel` and `preDeleteJob.logLevel`, or `global.logLevel`. The old key sets the controller and the hook Jobs only, as in v1.39.0. `global.logLevel` also sets the audit scanner and the default PolicyServer. |
| `podAnnotations` | `controller.podAnnotations` |
| `policyServer.annotations`, for the pods | `policyServer.podAnnotations`. `policyServer.annotations` stays for the PolicyServer resource. |
| `nodeSelector` | `global.nodeSelector`, or `<workload>.nodeSelector` |
| `affinity` | `controller.affinity` |
| `additionalEnvironmentVariables` | `controller.extraEnv` and `preDeleteJob.extraEnv` |
| `policyServer.env` | `policyServer.extraEnv` |
| `global.skipNamespaces` | `skipNamespaces`, at the top level. `common` and the workload blocks ignore `skipNamespaces`. |
| `installPolicyReportCRDs` | `installOptionalCRDs.policyReports` |
| `installOpenReportsCRDs` | `installOptionalCRDs.openReports` |
| `telemetry.*`, `ports.metrics` | `global.otel.*`. Read the section "Telemetry". |

A later release removes the deprecated keys. Then the render fails with a
message that names the new key.

### Removed keys

The chart ignores these keys, and the render does not fail.

| Removed key | New key |
| --- | --- |
| `global.cattle.systemDefaultRegistry` | `global.imageRegistry`. Read the section "Image registry". |
