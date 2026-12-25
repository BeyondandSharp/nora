# NORA

**One binary, twenty package formats, no database.** NORA is a self-hosted artifact registry and pull-through cache for Docker, Maven, npm, PyPI, Cargo, Go and more, with supply-chain controls built in.

[![Release](https://img.shields.io/github/v/release/getnora-io/nora)](https://github.com/getnora-io/nora/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Docker Pulls](https://img.shields.io/docker/pulls/getnora/nora)](https://hub.docker.com/r/getnora/nora)
[![Artifact Hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/nora)](https://artifacthub.io/packages/helm/nora/nora)
[![CI](https://img.shields.io/github/actions/workflow/status/getnora-io/nora/ci.yml?label=CI)](https://github.com/getnora-io/nora/actions)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/getnora-io/nora/badge)](https://scorecard.dev/viewer/?uri=github.com/getnora-io/nora)
[![CII Best Practices](https://www.bestpractices.dev/projects/12207/badge)](https://www.bestpractices.dev/projects/12207)
[![Docs](https://img.shields.io/badge/docs-getnora.dev-green)](https://getnora.dev)
[![Telegram](https://img.shields.io/badge/Telegram-community-blue?logo=telegram)](https://t.me/getnora)

```bash
docker run -d -p 4000:4000 -v nora-data:/data getnora/nora:latest
```

Open [http://localhost:4000/ui/](http://localhost:4000/ui/): the registry is ready.

<p align="center">
  <img src="assets/dashboard.png" alt="NORA dashboard" width="960" />
</p>

## Why NORA

- **Small and quick to start.** A static binary of about 31 MB with no database and no runtime to install; it answers in under a second and idles at about 20 MB of memory ([BENCHMARKS.md](BENCHMARKS.md)).
- **Twenty formats, hosted and proxied.** One registry for containers, language packages, OS packages and Hugging Face models, on local disk, S3-compatible storage or Google Cloud Storage.
- **What you publish stays yours.** A package, crate or image published to NORA is never replaced by an upstream package of the same name. Curation — allowlist, blocklist, minimum release age, quarantine of new versions, internal namespaces — decides what reaches your builds.
- **Ready to operate.** A web UI in English, Russian and Chinese — browsing, API tokens with read, write and admin roles, and an admin settings page that also edits every format's upstream sources — keyless publishing from GitHub Actions and GitLab CI with OIDC, rate limits, an audit log and Prometheus metrics.
- **Works without the internet.** `nora mirror` prefetches what your lockfiles name for air-gapped networks, `nora import` moves an Artifactory or Nexus repository in, and `nora backup` / `nora restore` keep a copy.

## What's new in 0.1.11

- **Source statistics page.** `/ui/stats` shows every enabled registry and repository with each source's activity count, progress bar and share since restart (English, Russian and Chinese).
- **Source shares on the dashboard.** The dashboard's mount points table has a separate Share / 占比 column whose percentages line up with each proxy upstream address of that row (per registry for flat formats, per repository for Docker prefix groups, rpm, deb, apk and openwrt). `/api/ui/dashboard` exposes the same values in `proxy_upstream_shares` next to `proxy_upstreams`.
- **Dashboard layout and activity source names.** Mount points and recent activity are stacked vertically instead of side by side, and recent activity has a source-name column showing which configured source served the artifact (local, the upstream that succeeded, or the recorded cache origin). The same `source_name` is in the dashboard JSON API.
- **One-line installer with system detection.** `dist/install.sh` is a POSIX `sh` installer that detects the Linux distribution, architecture, libc (glibc/musl) and init system (systemd, OpenRC or SysV), downloads a matching binary from GitHub Releases (`BeyondandSharp/nora`, glibc and musl amd64 assets), verifies `nora-<tag>-SHA256SUMS`, writes `/etc/nora/nora.env`, configures autostart and checks `/health`. It accepts options such as `--port`, `--host`, `--public-url`, `--base-url`, `--binary`, `--init` and `--no-start`.

## Supported formats

| Format | Proxy & cache | Hosted |
|--------|:---:|:---:|
| Docker / OCI | ✅ | ✅ |
| Maven | ✅ | ✅ |
| npm | ✅ | ✅ |
| PyPI | ✅ | ✅ |
| Cargo | ✅ | ✅ |
| Go modules | ✅ | — |
| Raw files | — | ✅ |
| RubyGems | ✅ | — |
| Terraform | ✅ | — |
| Ansible Galaxy | ✅ | — |
| NuGet | ✅ | — |
| Pub (Dart, Flutter) | ✅ | — |
| Conan (C, C++) | ✅ | — |
| CPAN | ✅ | — |
| Composer (PHP) | ✅ | ✅ |
| RPM (yum, dnf) | opt-in | ✅ |
| Debian / APT | opt-in | ✅ |
| Alpine / APK | opt-in | — |
| OpenWrt (opkg) | opt-in | — |
| Hugging Face Hub | opt-in | — |

Opt-in: the Hugging Face proxy (`NORA_HF_ENABLED=true`), RPM/Debian pull-through (`[rpm.proxies]`, `[deb.proxies]`), the Alpine APK proxy (`NORA_APK_ENABLED=true` / `[apk] enabled = true`; the official Alpine repository is preset and `[apk.proxies]` replaces the preset) and the OpenWrt opkg proxy (`NORA_OPENWRT_ENABLED=true` / `[openwrt] enabled = true` with `[openwrt.proxies]`; no upstream is preset). Default upstreams, protocol coverage and client notes for each format: [COMPAT.md](COMPAT.md).

## Install

- **One-line installer (GitHub, recommended):** downloads the installer from GitHub Releases (or the repo's `main` branch), then detects the Linux distribution, architecture, libc (glibc/musl) and init system (systemd, OpenRC or SysV), downloads the matching binary from the [GitHub Releases](https://github.com/BeyondandSharp/nora/releases) of `BeyondandSharp/nora`, verifies its `SHA256SUMS`, writes `/etc/nora/nora.env`, enables autostart and checks `/health`. Works on Debian/Ubuntu and Alpine (POSIX `sh`, no bash needed; glibc and musl amd64 assets are published; arm64 is selected automatically when an asset is available).

  ```sh
  # Installer asset from the latest GitHub release
  curl -fsSL https://github.com/BeyondandSharp/nora/releases/latest/download/install.sh | sh -s -- --port 4000

  # Or the installer from the repository's main branch
  curl -fsSL https://raw.githubusercontent.com/BeyondandSharp/nora/main/dist/install.sh | sh -s -- --port 4000

  # Examples: pick another port/public URL, or install without starting yet
  curl -fsSL https://github.com/BeyondandSharp/nora/releases/latest/download/install.sh | sh -s -- \
    --port 4100 --public-url https://registry.example.com
  curl -fsSL https://github.com/BeyondandSharp/nora/releases/latest/download/install.sh | sh -s -- --no-start
  ```

  Options: `--port`, `--host`, `--public-url`, `--data-dir`, `--config-dir`, `--log-dir`, `--install-dir`, `--storage-path`, `--base-url`, `--version`, `--binary FILE`, `--binary-url URL`, `--init auto|systemd|openrc|sysv|none`, `--no-start`, `--help`. `--version TAG` selects a GitHub release tag (default: the latest release); `--base-url URL` downloads from a custom mirror instead. The script source is [dist/install.sh](dist/install.sh); binaries and checksums are attached to each [GitHub release](https://github.com/BeyondandSharp/nora/releases).
- **Docker:** `getnora/nora` on Docker Hub and `ghcr.io/getnora-io/nora` (amd64, arm64), with RED OS and Astra Linux SE variants (`<version>-redos`, `<version>-astra`).
- **Kubernetes:** `helm repo add nora https://getnora-io.github.io/helm-charts && helm install nora nora/nora` ([Helm guide](https://getnora.dev/deployment/helm/)).
- **Binary, `.deb` / `.rpm` packages, from source:** [installation guide](https://getnora.dev/getting-started/installation/).

Upgrading: [upgrade guide](https://getnora.dev/deployment/upgrade-guide/).

## Use

```bash
# Docker
docker tag myapp:latest localhost:4000/myapp:latest
docker push localhost:4000/myapp:latest

# npm
npm config set registry http://localhost:4000/npm/

# pip
pip install --index-url http://localhost:4000/simple/ requests
```

Every format has its own page with client setup, publishing and proxy options: [registries](https://getnora.dev/registries/docker/).

## Configure

NORA reads environment variables or a `config.toml`. A registry that proxies upstream packages should say how they are checked:

```bash
NORA_CURATION_MODE=enforce NORA_CURATION_MIN_RELEASE_AGE=7d \
NORA_CURATION_QUARANTINE=enforce \
  docker run -d -p 4000:4000 -v nora-data:/data getnora/nora:latest
```

All settings: [configuration reference](https://getnora.dev/configuration/settings/), [curation](https://getnora.dev/configuration/curation/), [authentication](https://getnora.dev/configuration/authentication/), [S3 storage](https://getnora.dev/configuration/s3-storage/). Metrics and dashboards: [MONITORING.md](MONITORING.md).

## Security

Releases are signed with cosign and ship SBOMs (SPDX, CycloneDX) and SLSA provenance. Advisories are published on [GitHub](https://github.com/getnora-io/nora/security/advisories); report a vulnerability as described in [SECURITY.md](SECURITY.md).

## Roadmap

Next is 1.5.0: an explicit `curation.mode` whenever a proxy registry is enabled, and one definition of an artifact count across the dashboard, the API and the metrics. See [ROADMAP.md](ROADMAP.md) and [CHANGELOG.md](CHANGELOG.md).

## Ecosystem

- [**Dozor**](https://github.com/getnora-io/dozor) compiles the OSV advisory feed and an inventory of your registry into a curation blocklist that NORA enforces.
- [**Helm chart**](https://github.com/getnora-io/helm-charts) for Kubernetes.

## Community

Questions and ideas: [Telegram](https://t.me/getnora) and [issues](https://github.com/getnora-io/nora/issues). Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) and [GOVERNANCE.md](GOVERNANCE.md).

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 The NORA Authors.
