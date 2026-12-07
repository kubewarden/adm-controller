# Migrating From v1.39.0 to main

This file contains migration guides for breaking changes that have happened on
the main branch since the latest release. These guides are evolving and may not
be polished yet. See `docs/migration-guides/README.md`.

Add your changes below here until release.

## Helm chart: values contract

The `admission-controller` Helm chart now follows the values contract shared
between all Kubewarden charts. This is done so a user can set a value once, in
`global`, and every Kubewarden component gets it, since there's only one key
name and one place for each shared setting.

The keys are:

- `global.*` applies to every workload of the chart, and to every chart of a
  parent chart.
- `common.*` applies to every workload of this chart. A parent chart uses it.
- One block per workload applies to one workload: `controller`,
  `auditScanner`, `policyServer` (the default PolicyServer), `preDeleteJob`
  (the pre-delete and pre-upgrade hook Jobs), and `postInstallJob`.

The most specific block that is not empty wins. Map keys (`labels`,
`nodeSelector`, `affinity`) merge. The lists `extraEnv`, `extraVolumes`,
`extraVolumeMounts` and `imagePullSecrets` concatenate. See the comments in
`values.yaml`.


### Old keys still work, and they win

Most old keys stay as deprecated aliases. When an old key is set, it wins over
its new key. The section [Deprecated keys](#deprecated-keys) lists them.

Thus, if your values file sets an old key, a change to the new key has no
effect. For example, these values render `--zap-log-level=info` and 1 replica:

```yaml
logLevel: info         # deprecated, wins
replicas: 1            # deprecated, wins

controller:
  logLevel: debug      # no effect
  replicas: 3          # no effect
```

To migrate, move each old key to its new key, and remove the old key.

#### Do `helm upgrade --reset-then-reuse-values` instead of `helm upgrade --reuse-values`

To upgrade, use `--reset-then-reuse-values` (Helm 3.14 or later), or give the
full values file with `-f`:

```console
helm upgrade kubewarden-controller kubewarden/admission-controller \
  --reset-then-reuse-values --set controller.logLevel=debug
```

If you wrongly use `--reuse-values`, Helm uses the values of the old release as
the defaults of the new chart. The old chart defaults include old keys, for
example `logLevel: info`, `image.tag`, `resources.controller` and
`containerSecurityContext`. These old keys win, so a new key that you set on
the command line has no effect.


#### 3rd party installers (E.g: Rancher)

The Rancher form now uses the new keys, for example `controller.replicas`,
`policyServer.replicas`, `auditScanner.enabled`, `installOptionalCRDs.*` and
`global.otel.*`. Rancher keeps the answers of the old form after an upgrade,
for example `replicas` or `policyServer.replicaCount`. These old answers win
over the new form fields.

After the upgrade, open "Edit YAML" and remove the old keys. The form has no
questions for `telemetry.*` now.

### Image registry: `global.cattle.systemDefaultRegistry` is removed

Before, the chart took the registry of all images and of the recommended
policies from `global.cattle.systemDefaultRegistry`. The default was
`ghcr.io`.

Now, the chart does not read `global.cattle.systemDefaultRegistry`. Each image
has its own registry in `<workload>.image.registry`, with the default
`ghcr.io`. If `global.imageRegistry` is set, it replaces the registry of every
image. The recommended policies use `recommendedPolicies.defaultPoliciesRegistry`,
then `global.imageRegistry`, then `ghcr.io`.

How to migrate: if you use a private registry or an air-gapped installation,
set `global.imageRegistry`. Some providers may not set this for you yet (e.g:
Rancher). If you do not set it, the images come from `ghcr.io`.

```yaml
global:
  imageRegistry: registry.example.com
```

### Images move into the workload blocks

Before, `image.repository` and `image.tag` held the controller image, and
`preDeleteJob.image` held the `kuberlr-kubectl` image of the post-install Job.

Now, the images are in `controller.image` and `postInstallJob.image`. The old
keys are deprecated and empty by default. The init container of the
controller, the pre-delete Job and the pre-upgrade Job run the controller
image.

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

| Workload | `app.kubernetes.io/component` |
| --- | --- |
| audit scanner CronJob | `audit-scanner` |
| pre-delete Job | `pre-delete-job` |
| pre-upgrade Job | `pre-upgrade-job` |
| post-install Job | `post-install-job` |

How to migrate: if a selector, a NetworkPolicy, or a monitoring rule finds the
audit scanner with `app.kubernetes.io/component=controller`, change it to
`audit-scanner`.

### Scheduling keys reach more workloads

Before:

- `global.affinity` reached the controller (when `affinity` was empty), the
  audit scanner, and the default PolicyServer (when `policyServer.affinity`
  was empty).
- `global.priorityClassName` reached the controller and the default
  PolicyServer.
- `policyServer.affinity` replaced `global.affinity`.

Now:

- `global.affinity`, `global.priorityClassName`, `global.tolerations` and
  `global.nodeSelector` reach every workload: the controller, the audit
  scanner, the default PolicyServer, and the hook Jobs. The default
  PolicyServer does not take `nodeSelector`, because its CRD has no field for
  it.
- `policyServer.affinity` merges with `global.affinity`. On a duplicate key,
  `policyServer.affinity` wins.
- The deprecated top-level `affinity` still replaces `global.affinity` on the
  controller.

How to migrate: if a global value must not reach a workload, set the key in
the workload blocks, not in `global`.

### Default PolicyServer annotations

Before, `policyServer.annotations` went to `spec.annotations` of the default
PolicyServer, that is to its pods.

Now, `policyServer.annotations` also goes to `metadata.annotations` of the
PolicyServer resource. For the pods, the new key is
`policyServer.podAnnotations`. When `policyServer.annotations` is set, it
still replaces the pod annotations.

How to migrate: move the pod annotations to `policyServer.podAnnotations`.

### `null` on a deprecated map key

Before, a deprecated map key set to `null` removed the field. For example,
`containerSecurityContext: null` rendered no `securityContext`.

Now, the defaults are in the workload blocks. A deprecated map key set to
`null` does not remove the field: the workload gets the new default.

This applies to `containerSecurityContext`, `podSecurityContext`,
`preDeleteHook.containerSecurityContext`, `preDeleteHook.podSecurityContext`
and `resources.<workload>`.

How to migrate: set the new key to `null`.

```yaml
# Before
containerSecurityContext: null
podSecurityContext: null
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
```

A `null` leaf inside a deprecated map still removes that leaf, for example
`resources.controller.limits.cpu: null`.

### Telemetry: `telemetry` is deprecated, use `otel`

Before, the `telemetry` block configured an OpenTelemetry sidecar
(`telemetry.mode: sidecar`) or a remote collector (`telemetry.mode: custom`).
`telemetry.metrics` and `telemetry.tracing` turned on metrics and tracing
separately.

Now, the `otel` block configures a remote collector. When `otel.endpoint` is
set, the controller and every PolicyServer export metrics and traces to it.
The `telemetry` block still works. When `telemetry.metrics` or
`telemetry.tracing` is `true`, the chart uses `telemetry` and ignores `otel`.

| Old key | New key |
| --- | --- |
| `telemetry.custom.endpoint` | `otel.endpoint` |
| `telemetry.custom.otelCollectorCertificateSecret` | `otel.caSecretName` |
| `telemetry.custom.otelCollectorClientCertificateSecret` | `otel.clientCertificateSecretName` |
| `telemetry.custom.insecure: true` | an `http://` endpoint. An `https://` endpoint turns TLS on. |
| `telemetry.metrics`, `telemetry.tracing` | none. Both are on when `otel.endpoint` is set. |
| `telemetry.mode: sidecar`, `telemetry.sidecar.*` | none. Run a collector, and set `otel.endpoint`. |
| `ports.metrics` | none. Metrics go through OTLP. |

How to migrate:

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
otel:
  endpoint: https://otel-collector.monitoring:4317
  caSecretName: otel-ca
```

For other OTLP settings, for example headers or compression, set the
`OTEL_EXPORTER_OTLP_*` environment variables in `controller.extraEnv`. The
controller copies them to every PolicyServer.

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
| `logLevel` | `global.logLevel`, or `controller.logLevel` and `preDeleteJob.logLevel` |
| `podAnnotations` | `controller.podAnnotations` |
| `nodeSelector` | `global.nodeSelector`, or `<workload>.nodeSelector` |
| `affinity` | `controller.affinity` |
| `additionalEnvironmentVariables` | `controller.extraEnv` and `preDeleteJob.extraEnv` |
| `policyServer.env` | `policyServer.extraEnv` |
| `global.skipNamespaces` | `skipNamespaces` |
| `installPolicyReportCRDs` | `installOptionalCRDs.policyReports` |
| `installOpenReportsCRDs` | `installOptionalCRDs.openReports` |
| `telemetry.*`, `ports.metrics` | `otel.*`. See [Telemetry](#telemetry-telemetry-is-deprecated-use-otel). |

A later release removes the deprecated keys. Then the render fails with a
message that names the new key.
