# OpenWrt (opkg) Proxy — Design

## Overview

OpenWrt opkg support for NORA (#1428): a read-only pull-through proxy for
OpenWrt 24.10 and earlier package feeds, served under `/openwrt/{repo}/`.
It shares the pull-through engine with the Alpine APK format (see
[the APK proxy design](2026-12-24-apk-proxy-design.md)): immutable `.ipk`
packages, metadata revalidated by TTL, byte-for-byte passthrough and no hosted
publishing. OpenWrt 25.12+ switched to apk-tools 3 and uses the `apk` format
with `packages.adb` indexes instead.

## Registry Identity

- **RegistryType:** `Openwrt` → `"openwrt"`, mount point `/openwrt/`, display
  `"OpenWrt (opkg)"`. `from_str_opt` also accepts `opkg`.
- **Default upstream:** none — repositories are mapped in `[openwrt.proxies]`.
- **Default state:** disabled (`enabled = false`; also needs
  `NORA_OPENWRT_ENABLED=true` / `[openwrt] enabled = true`); included in
  `all`, like rpm and deb.
- **Type:** proxy only, read-only. No upload, delete or reindex endpoints.
- **Protocol:** opkg metadata (`Packages`, `Packages.gz`, `Packages.sig`,
  `Packages.asc`, `Packages.manifest`, `Packages.bom.cdx.json`, `index.json`,
  ...) and `.ipk` packages. Target and architecture are part of the client
  path, not the repository name.

## Configuration

`config/registry/openwrt.rs`:

```rust
pub struct OpenwrtConfig {
    pub enabled: bool,                       // false
    pub max_file_size: u64,                  // 1 GiB
    pub proxies: BTreeMap<String, RepoProxyEntry>, // repo name -> upstream root(s); empty by default
    pub proxy_timeout: u64,                  // 30
    pub metadata_ttl: i64,                   // 300
    pub upstream_429_retryable: bool,        // true
}
```

Env: `NORA_OPENWRT_{ENABLED,MAX_FILE_SIZE,PROXIES,PROXY_TIMEOUT,METADATA_TTL,UPSTREAM_429_RETRYABLE}`;
curation `[curation.openwrt]` / `NORA_CURATION_OPENWRT_*`.

`[openwrt.proxies]` maps a local repository name to one or more upstream
package repository root directories (e.g.
`https://downloads.openwrt.org/releases/24.10.6/targets/x86/64/packages`), as a
string, an ordered array or `{ url, auth, name }` tables; `NORA_OPENWRT_PROXIES`
uses the `repo=url|auth,...` form (one repo's upstreams separated by `;`).
Like rpm, deb and apk, OpenWrt is grouped by repository: no `local` source, no
`source_order`, no `package_sources` rules; entries accept `name` and
`ignore_version`, and `explicit` has no effect without rules.

## Routes and caching

- `GET`/`HEAD /openwrt/{repo}/{path}` maps to `{upstream}/{path}` for the repo
  named `repo` in `[openwrt.proxies]`. Write methods are refused.
- `.ipk` packages are immutable and cached forever; metadata (`Packages`,
  `Packages.gz`, `Packages.sig`, `Packages.asc`, `Packages.manifest`,
  `Packages.bom.cdx.json`, `index.json` and any other non-`.ipk` object) is
  fresh within `openwrt.metadata_ttl` seconds and revalidated afterwards
  (`If-None-Match` / `If-Modified-Since`, 304).
- Bytes are passed through unchanged: NORA does not rewrite, recompress or
  re-sign indexes. The opkg client verifies `Packages.sig` itself (its default
  `option check_signature`); NORA serves no key and never signs.
- A package above `openwrt.max_file_size` answers `413` and is not stored.
- An upstream `429` on a miss follows `openwrt.upstream_429_retryable` (true:
  answer `429` with `Retry-After`; false: answer `404`).
- Digest quarantine of `[curation.openwrt]` applies to `.ipk` packages only
  (cache hits and misses, and `HEAD` while quarantine is on); metadata is not
  quarantined. `Range` is not supported.
- Path validation rejects `..`, empty segments, absolute paths, hidden
  segments, control characters and backslashes, including percent-encoded
  traversal.
- Upstream selection does not rank by version: OpenWrt indexes have no
  repository generation, so upstreams keep the written order, with a recorded
  origin (`.nora-origins`) or the source of the repository's most recently
  served index (`Packages`, `Packages.gz`, `index.json`, ...) asked first.
- Version comparison uses the APK version grammar and accepts `~` before a
  source stamp (e.g. `2024.07.14~408c2cc4-r1`).
- Proxy-cached files under `openwrt/` count toward the proxy-cache LRU
  (`[gc] proxy_cache_max_bytes`) with rpm, deb, apk and hf; served index files
  are never evicted. OpenWrt has no hosted packages, so retention rules
  (`keep_last`, ...) do not apply.

## Client setup

`opkg` takes a feed line pointing at the repository **directory** and fetches
`Packages.gz` from it itself. The target/architecture path below is an example.

```bash
echo 'src/gz openwrt_core http://nora:4000/openwrt/openwrt/releases/24.10.6/targets/x86/64/packages' | sudo tee -a /etc/opkg/distfeeds.conf
opkg update
opkg install <package>
```

Measured with the OpenWrt 24.10.6 x86/64 rootfs opkg (2024-10-16):
`opkg update` reported `Signature check passed`, `opkg install dropbearconvert`
succeeded through NORA, and the index and `.ipk` bytes matched the upstream.

## Boundaries

- No hosted publishing (no upload, delete or reindex).
- No ADB indexes here: OpenWrt 25.12+ feeds use the `apk` format instead.
- No signature rewriting or key management.
- No `nora mirror openwrt` offline prefetch in this release.
