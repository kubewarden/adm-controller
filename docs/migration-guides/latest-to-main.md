# Migrating From v1.39.0 to main

<!--
This file contains migration guides for breaking changes that have happened on
the main branch since the latest release. These guides are evolving and may not
be polished yet. See `docs/migration-guides/README.md`.
As an example, see the [avian crate migration docs](https://github.com/avianphysics/avian/blob/a693f2b7cec0955770fabfa45a8e0fae355c449f/migration-guides/0.7-to-0.8.md).

Add your changes below until release.
-->

## Default PolicyServer: an empty PolicyServer `spec.namespacedPoliciesCapabilities` denies all

Before, `policyServer.namespacedPoliciesCapabilities: []` rendered no field
on the default PolicyServer. The PolicyServer allowed all host capabilities
to namespaced policies. The same happened when a Go client sent an empty
`spec.namespacedPoliciesCapabilities`.

Now, `[]` denies all host capabilities to namespaced policies. `null` allows
all of them, as before. `["*"]` also allows all of them.

Why: `[]` must deny all, as the CRD documentation says. The old behavior
gave namespaced policies more access than the configuration allowed.

How to migrate: if you set `[]` and your namespaced policies need host
capabilities, list the capabilities, or set `["*"]`. On the command line, set
an empty list with
`--set-json 'policyServer.namespacedPoliciesCapabilities=[]'`.

## `http://` and `https://` policy URLs need `--enable-http-policies`

Before, kwctl and policy-server pulled policies from `http://` and `https://`
URLs. Now, they reject these URLs by default. The deprecated flag
`--enable-http-policies` gives the earlier behavior. A future release removes
the flag and the support. `registry://`, `file://`, and `insecure_sources` do
not change.

Why: the store keys these policies by the URL path only. Two URLs that differ
only in the query (`policy.wasm?v=1`, `policy.wasm?v=2`) share one store
entry, so one policy can load the module of another.

How to migrate: move the policies to an OCI registry:

```console
kwctl --enable-http-policies pull https://example.com/policy.wasm
kwctl --enable-http-policies push https://example.com/policy.wasm \
  registry://registry.example.com/policies/my-policy:v1.0.0
```

### kwctl

Without the flag, `pull`, `run`, `bench`, `scaffold manifest`, `inspect`,
`push`, `save`, and `rm` fail for an `http(s)://` URI. `kwctl policies` hides
the store entries from these URLs, and warns. To keep the earlier behavior,
add the global flag, for example `kwctl --enable-http-policies pull <uri>`.
For the airgap scripts, pass `--enable-http-policies` to both scripts.

### policy-server

Without the flag, policy-server does not start when a policy `module` is an
`http(s)://` URL. To keep the earlier behavior, set the variable on the
PolicyServer. For the default PolicyServer of the Helm chart, use
`policyServer.env`, and keep its default entries:

```yaml
spec:
  env:
    - name: KUBEWARDEN_ENABLE_HTTP_POLICIES
      value: "true"
```

### controller

The controller accepts policies with an `http(s)://` module, but it returns a
warning when you create or update them. For example, `kubectl apply` prints
the warning.
