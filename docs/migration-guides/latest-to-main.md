# Migrating From v1.39.0 to main

This file contains migration guides for breaking changes that have happened on
the main branch since the latest release. These guides are evolving and may not
be polished yet. See `docs/migration-guides/README.md`.

Add your changes below here until release.
As an example, see the [avian crate migration docs](https://github.com/avianphysics/avian/blob/a693f2b7cec0955770fabfa45a8e0fae355c449f/migration-guides/0.7-to-0.8.md).

## Default PolicyServer: an empty `namespacedPoliciesCapabilities` denies all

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
