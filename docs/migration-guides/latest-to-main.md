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

## Sigstore verification requires modern Cosign bundles (planned for v1.41)

Before, Kubewarden looked up legacy Cosign signatures stored under `.sig`
tags. With this change, `kwctl`, policy-server, and image verification in
Wasm and CEL policies accept only modern Sigstore bundles attached to the
artifact digest. If both formats exist, only the modern bundle counts.

A bundle must contain evidence that Kubewarden can verify from Rekor, the
Sigstore transparency log, or a trusted timestamp service. This also applies
when you configure a specific public key. If a certificate check sets
`requireRekorBundle: true`, a timestamp alone is not enough. A certificate
check also needs a verified signing time. The default public Sigstore
configuration supplies this time. If you sign with Cosign and that default
configuration, you do not need to do anything. If you use a custom Sigstore
configuration with Rekor v2, include a timestamp service in it. Rekor v2 does
not supply a signing time.

If you use an artifact that someone else publishes and Kubewarden cannot verify
a signing time, ask the publisher for a new bundle.

Required annotations must come from the same signature as the signer and must
apply to the artifact that Kubewarden checks. These rules prevent Kubewarden
from accepting unverified evidence or claims from a different signature.

If a policy supplies a signing certificate, use the exact leaf certificate
from the bundle. A different certificate with the same public key does not
match. If the policy also supplies a chain, put the trusted CA certificate
last and the intermediate certificates before it. This order and trust-anchor
rule differ from the previous behavior, which treated every chain certificate
as an independent trust anchor. The chain is now checked at each verified
signing time. If you sign with a custom certificate, publish a v0.3 bundle
with the leaf certificate only. Supply any additional chain certificates to
the policy, not in the v0.3 bundle.

A `githubAction` verification rule now matches the repository in the signed
source repository claim (`source_repository_uri`, with a fallback to the
deprecated workflow repository claim). It does not use the repository in the
certificate's SAN workflow path to select the repository. This supports
reusable workflows; check that the source repository claim matches the
repository configured in your rule.

Before you upgrade:

1. Run `kwctl inspect --show-signatures` with the new `kwctl` on each third-party
   policy you depend on. This command lists modern bundles but does not check
   their signatures. Use your verification policy to test whether a bundle
   meets your requirements.
2. If a policy or image has only legacy signatures, or if its bundles have no
   verifiable evidence, ask the publisher to sign it again and publish a modern
   bundle with the required evidence. Cosign's migration tool for container
   attestations cannot convert legacy image signatures.
3. If you use an air-gapped registry, copy the artifact and its bundles to that
   registry. Configure the publisher's public key when your policy requires it.
   Supply the trust material for the evidence with `--sigstore-trust-config`.
   Kubewarden can then check that evidence without contacting Rekor or the
   timestamp service.

If signature verification is configured and policy-server cannot load its
trust material, policy-server stops instead of downloading unverified policies.

If you set an explicit Sigstore trust configuration, policy-server, `kwctl run`,
and `kwctl bench` stop when they cannot load it, even when signature
verification is not configured. Fix the trust configuration or remove it if you
do not need it.

Discovery of Sigstore bundles limits the work done for one image. It reads at
most 64 distinct referrer manifests (those that can hold a Cosign signature),
keeps at most 64 bundles, skips a bundle over 1 MiB, and stops with an error
after downloading 4 MiB of bundles. If an image has been signed again many
times, remove the old signature referrers from the registry.

If a script reads `kwctl inspect --show-signatures -o yaml`, update it to read
`signatures` as a list of bundle layer descriptors instead of an OCI manifest.
An empty list means no supported bundles were found. Registry errors go to
standard error.
