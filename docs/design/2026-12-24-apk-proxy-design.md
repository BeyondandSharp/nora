# Alpine APK Proxy — Design

## Overview

Alpine Linux APK support for NORA (#1427): a read-only pull-through proxy for
traditional Alpine repositories (`APKINDEX.tar.gz` + `.apk`), served under
`/apk/{repo}/`. It reuses NORA's existing proxy machinery (upstream selection,
caching, revalidation, circuit breaker, size limits, quarantine) rather than
introducing a new storage model. There is no hosted APK publishing and the
apk3 native ADB index format is out of scope.

## Registry Identity

- **RegistryType:** `Apk` → `"apk"`, mount point `/apk/`, display
  `"Alpine (APK)"`. `from_str_opt` also accepts `alpine`.
- **Default upstream:** none — repositories are mapped in `[apk.proxies]`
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
    pub proxies: BTreeMap<String, RepoProxyEntry>, // repo name -> upstream root(s)
    pub proxy_timeout: u64,                  // 30
    pub metadata_ttl: i64,                   // 300
    pub upstream_429_retryable: bool,        // true
}
```

Env: `NORA_APK_{ENABLED,MAX_FILE_SIZE,PROXIES,PROXY_TIMEOUT,METADATA_TTL,UPSTREAM_429_RETRYABLE}`;
curation `[curation.apk]` / `NORA_CURATION_APK_*`.

`[apk.proxies]` maps a local repository name to one or more upstream roots
(`https://dl-cdn.alpinelinux.org/alpine`), as a string, an ordered array or
`{ url, auth, name }` tables; `NORA_APK_PROXIES` uses the `repo=url|auth,...`
form (one repo's upstreams separated by `;`). Like rpm and deb, APK is grouped
by repository: no `local` source, no `source_order`, no `package_sources`
rules; entries accept `name` and `ignore_version`, and `explicit` has no
effect without rules.

## Routes and caching

- `GET`/`HEAD /apk/{repo}/{path}` maps to `{upstream}/{path}` for the repo
  named `repo` in `[apk.proxies]`. Write methods are refused.
- `.apk` packages are immutable and cached forever; metadata such as
  `APKINDEX.tar.gz` is fresh within `apk.metadata_ttl` seconds and is
  revalidated afterwards (304 handling as in the deb/rpm proxies).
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

## Boundaries

- No hosted publishing (no upload, delete or reindex).
- No ADB (apk3 native) index format — only `APKINDEX.tar.gz` + `.apk`.
- No signature rewriting or key management.
- No `nora mirror apk` offline prefetch in this release.
