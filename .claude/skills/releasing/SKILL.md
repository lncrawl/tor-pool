---
name: releasing
description: Release tor-pool, or change its workflows. Use for a version, an image tag, the weekly rebuild, the docs site or a failed publish.
---

# Releasing tor-pool

**Publishing an image and releasing are two different things.** A push to `main` moves only `edge`.

| Workflow           | When                                   | Publishes                                |
| ------------------ | -------------------------------------- | ---------------------------------------- |
| `publish-edge.yml` | a push to `main` that touches code     | `edge`, `sha-<short>`                    |
| `release.yml`      | a `v*` tag, or by hand with a version  | `X.Y.Z`, `X.Y`, `X`, `latest`            |
| `rebuild.yml`      | every Monday, or by hand               | `edge`, and `latest`, `X.Y`, `X` again   |
| `docs.yml`         | a push to `main` or a PR with docs     | the docs site                            |

`build-image.yml` says how the image is built, `verify-image.yml` starts one to see that it works, and `.github/version-parts.sh` decides
which tags move. Change each thing there, once.

## A release

The version is in **`CHANGELOG.md`** and nowhere else. Choose the number by hand.

1. Move `[Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD` and commit it. `.github/release-notes.sh X.Y.Z` prints what will be published.
2. `gh workflow run release.yml -f version=X.Y.Z`. It makes the tag only after the image was built. Pushing the tag `vX.Y.Z` does the same.

## Tags

- **`X.Y.Z` and `sha-<short>` never change.** The rebuild leaves them alone.
- A prerelease (`v0.3.0-rc.1`) publishes only its own tag.
- There is no bare major tag while it is `0`, as 0.2 may break what 0.1 did.
- `latest` is the newest *release*, never `main`. `README.md` and `docs/operations.md` have to say so too.

## The weekly rebuild

It brings a new `tor` from Alpine to users between releases. The code stays that of the release, and the digest changes each time.

- **The `apk` layer has to be dropped on purpose**, or the cache ships the old tor: the stage is named `runtime`, and
  `refresh-packages: true` sets `pull` and `no-cache-filters: runtime`. Neither fails aloud when it is missing.
- Each image is started (`verify-image.yml`) before it is published.

## The docs site

`.github/docs-site.sh` rewrites the relative links, and `mkdocs` is strict, so a link that leads nowhere fails the pull request. The
site follows `main`.

## When a publish fails

- **"has no '## [X.Y.Z]' section"**: move `[Unreleased]` and commit first.
- **"is not a semantic version"**: it wants `0.2.0` or `0.2.0-rc.1`.
- **`denied: permission_denied`**: `packages: write` is missing, or the run is from a fork.
- **A 403 on the first pull of a new package**: GHCR makes it private. Package settings, Change visibility, Public.
- **Only arm64 fails**: emulation is slow, so look for a timeout first.
- **The dashboard is a placeholder**: the `web` stage made nothing. Check `npm run build`, and that `outDir` is `internal/server/dist`.
- **A push to `main` ran nothing**: markdown, `docs/`, `.claude/` and `LICENSE` are ignored.
- **The rebuild finds no release**: it needs one that is neither a draft nor a prerelease.

Do not add release-please, semantic-release or a second registry.
