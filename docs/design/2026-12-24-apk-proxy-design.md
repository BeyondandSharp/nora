# Alpine APK Proxy — Design

## Overview

Alpine Linux APK support for NORA (#1427): a read-only pull-through proxy for
traditional Alpine repositories (`APKINDEX.tar.gz` + `.apk`), served under
`/apk/{repo}/`. It reuses NORA's existing proxy machinery (upstream selection,
caching, revalidation, circuit breaker, size limits, quarantine) rather than
introducing a new storage model. There is no hosted APK publishing and the
apk3 native ADB index format is not parsed or generated: `packages.adb`
indexes are passed through verbatim, which is what OpenWrt 25.12+ feeds use.

## Registry Identity

- **RegistryType:** `Apk` → `"apk"`, mount point `/apk/`, display
  `"Alpine (APK)"`. `from_str_opt` also accepts `alpine`.
- **Default upstream:** the official Alpine repository is preset as
  `alpine = "https://dl-cdn.alpinelinux.org/alpine"`; writing `[apk.proxies]`
  (or `NORA_APK_PROXIES`) replaces the preset wholesale, it does not merge.
- **Default state:** disabled (`enabled = false`; also needs
  `NORA_APK_ENABLED=true` / `[apk] enabled = true`); included in `all`, like
  rpm and deb.
- **Type:** proxy only, read-only. No upload, delete or reindex endpoints.
- **Protocol:** `APKINDEX.tar.gz` metadata and `.apk` packages. Branch,
  component and architecture are part of the client path, not the repository
  name.

## Configuration

`config/registry/apk.rs`:

```rust
pub struct ApkConfig {
    pub enabled: bool,                       // false
    pub max_file_size: u64,                  // 1 GiB
    pub proxies: BTreeMap<String, RepoProxyEntry>, // preset alpine -> official; replaced wholesale
    pub proxy_timeout: u64,                  // 30
    pub metadata_ttl: i64,                   // 300
    pub upstream_429_retryable: bool,        // true
}
```

Env: `NORA_APK_{ENABLED,MAX_FILE_SIZE,PROXIES,PROXY_TIMEOUT,METADATA_TTL,UPSTREAM_429_RETRYABLE}`;
curation `[curation.apk]` / `NORA_CURATION_APK_*`.

`[apk.proxies]` maps a local repository name to one or more upstream roots
as a string, an ordered array or `{ url, auth, name }` tables;
`NORA_APK_PROXIES` uses the `repo=url|auth,...` form (one repo's upstreams
separated by `;`). By default it contains `alpine` pointing at
`https://dl-cdn.alpinelinux.org/alpine`; a configured `[apk.proxies]` map or
`NORA_APK_PROXIES` replaces that preset wholesale (no merge). `enabled`
defaults to false. Like rpm and deb, APK is grouped
by repository: no `local` source, no `source_order`, no `package_sources`
rules; entries accept `name` and `ignore_version`, and `explicit` has no
effect without rules.

## Routes and caching

- `GET`/`HEAD /apk/{repo}/{path}` maps to `{upstream}/{path}` for the repo
  named `repo` in `[apk.proxies]`. Write methods are refused.
- `.apk` packages are immutable and cached forever; metadata such as
  `APKINDEX.tar.gz` is fresh within `apk.metadata_ttl` seconds and is
  revalidated afterwards (304 handling as in the deb/rpm proxies).
- ADB indexes (`packages.adb`) and other non-`.apk` objects are metadata too:
  fresh within `apk.metadata_ttl`, then revalidated, with bytes unchanged
  (NORA neither parses nor generates ADB).
- Bytes are passed through unchanged: NORA does not rewrite, recompress or
  re-sign indexes. The client verifies the `.SIGN.RSA.*` signature inside
  `APKINDEX.tar.gz`; NORA serves no key and never signs.
- A package above `apk.max_file_size` answers `413` and is not stored.
- An upstream `429` on a miss follows `apk.upstream_429_retryable` (true:
  answer `429` with `Retry-After`; false: answer `404`).
- Path validation rejects `..`, empty segments, absolute paths, control
  characters and backslashes, including percent-encoded traversal.

## Client setup

`apk` appends the architecture directory (`x86_64`, `aarch64`, ...) itself, so the
repository line stops at the component; writing the architecture into it makes
`apk` request `…/x86_64/x86_64/APKINDEX.tar.gz` and the update fails.

```bash
echo 'http://nora:4000/apk/alpine/v3.22/main' >> /etc/apk/repositories
apk update
apk add <package>
```

## OpenWrt 25.12+

OpenWrt switched from opkg to apk-tools 3; its feeds are ADB indexes
(`packages.adb`) and `.apk` packages, served by this same `apk` format.
Configure a mirror root such as
`[apk.proxies] openwrt = "https://downloads.openwrt.org"` and point the
repository line directly at `packages.adb`, e.g.
`http://nora:4000/apk/openwrt/releases/packages-25.12/x86_64/packages/packages.adb`
(a directory line makes apk fall back to a v2 `APKINDEX.tar.gz`). Installing
also needs the target feed, which provides `libc`.

## Boundaries

- No hosted publishing (no upload, delete or reindex).
- ADB indexes (`packages.adb`) are passed through verbatim; NORA does not
  parse or generate ADB.
- No signature rewriting or key management.
- No `nora mirror apk` offline prefetch in this release.
