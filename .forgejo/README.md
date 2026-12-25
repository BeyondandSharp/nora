# CI (Forgejo Actions, action-template)

The CI is installed from `BeyondandSharp/action-template` as frozen entries;
updates happen in the template repository, not here.

- `.forgejo/workflows/` — entry workflows (release tag/manual/delete/promote,
  docker tag/manual/promote). Forgejo reads `.forgejo/workflows`; the old
  `.github` directory and its GitHub Actions workflows were removed.
- `.forgejo/release/preflight.sh` — checks the tag equals the repository-root
  `VERSION` file and that HEAD is the tagged commit.
- `.forgejo/release/prepare.sh` — builds the source archive and (when a Rust
  toolchain is available) the release binary, listing assets in
  `$RELEASE_ASSETS_FILE`.
- `.forgejo/scripts/` is generated at run time by the reusable workflow and is
  ignored by `.forgejo/.gitignore`.

## Version

The only place a version is set is the repository-root `VERSION` file. The
binary, health, backup and OpenAPI inherit it at compile time through
`crate::version()` (`include_str!("../../VERSION")` in
`nora-registry/src/main.rs`); `Cargo.toml`/`Cargo.lock` keep the placeholder
`0.0.0`. To bump a release edit `VERSION` only, then tag that exact version
(`git tag -a 0.1.0 -m "Release 0.1.0"`).

## Repository variables / secrets

Docker (`.forgejo/workflows/docker-*.yml`):

- secrets: `GHCR_TOKEN` (and/or `DOCKERHUB_USERNAME` + `DOCKERHUB_TOKEN`)
- variants: this repository keeps only the Alpine variant (`Dockerfile.alpine`,
  default variant carrying `latest`); set the `DOCKER_VARIANTS` repository
  variable to the alpine-only table (the action-template default table also
  names a `trixie-slim` Dockerfile this repository no longer carries)
- platforms: default `linux/amd64,linux/arm64`; set `DOCKER_PLATFORMS` to narrow

Release (`.forgejo/workflows/release*.yml`):

- secrets: `RELEASE_FORGEJO_TOKEN` (optional; falls back to `github.token`);
  `RELEASE_GITHUB_TOKEN` when GitHub is targeted
- if there is no GitHub mirror, set `RELEASE_TO_GITHUB=false` and
  `RELEASE_ASSETS_TO_GITHUB=false` (otherwise the action waits for tag sync)
- optional: `RELEASE_JOB_PACKAGES`, `RELEASE_IMAGE`, `RELEASE_BRANCHES`
