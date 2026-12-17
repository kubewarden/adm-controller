# Migration Guide Process

*Adapted from [Avian's migration guide process](https://github.com/avianphysics/avian/tree/release-v0.6.0/migration-guides)*

A PR you made contained breaking changes?

When we make breaking changes, sometimes we need to communicate them to
users (Kubernetes Operators, Policy Authors, Policy Users, Integrators), so
they can update to the new version. To do this, when needed, we ship a
migration guide. To not need to remember nor re-review changelog, we ask PR
authors and reviewers to add to the draft migration guide for the `main`
branch. This also helps when reverting PRs, or working in feature branches.

## Where to put your migration changes


Add them to `docs/migration-guides/latest-to-main.md` draft.
If it doesn't exist, copy `docs/migration-guides/template-latest-to-main.md` to
`docs/migration-guides/latest-to-main.md`.

When we release version `x`, the automation promotes the
`docs/migration-guides/latest-to-main.md`  draft
to `docs/migration-guides/y-to-x.md` (`y` is previous version, `x` is latest).

## What to include

Migration guides should reflect the complete experience of migrating from the
last Helm chart stack to the next one:

- What breaking change has been made since the last release?
- Why did we do the breaking change?
- How can users migrate?

The draft `latest-to-main.md` *does not need to be polished*. We edit prior to
the release.

### Grouping changes

Each migration should be given its own section and clear name. If there are
*multiple* breaking changes layered on top each other, edit the existing guide
approach rather than writing a new section. 

### Style guide

- Short and sweet: what, then why, then how to migrate.
- Use terse, technical language (e.g: ASD-STE100).
- Mention "before, we had behavior A. Now, we have behavior B".
- Include terms that users might search for.
- If needed to reference versions of crates, policy SDKs, or APIs, reference
  the published version.
- Provide values.yaml or code examples where needed.
