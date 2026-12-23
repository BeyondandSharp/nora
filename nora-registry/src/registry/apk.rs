// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Alpine APK registry — read-only pull-through proxy.
//!
//! Implements:
//!   GET  /apk/{repo}/{*path} — download a package or index from the configured upstream
//!   HEAD /apk/{repo}/{*path} — existence/size check of a cached object
//!
//! `[apk.proxies]` maps a local repository name to one or more upstream repository root URLs
//! (e.g. `https://dl-cdn.alpinelinux.org/alpine`). Branch, component and architecture are part
//! of the client path, not the repository name. There is no hosted publishing: writes are
//! refused, and every object is served from upstream, byte for byte.
//!
//! Caching: `.apk` packages are immutable and cached forever; metadata (such as
//! `APKINDEX.tar.gz`) is fresh for `apk.metadata_ttl` seconds and revalidated with the
//! validators the upstream sent (`If-None-Match` / `If-Modified-Since`, 304). Bytes are never
//! rewritten, recompressed or re-signed — the apk client verifies the `.SIGN.RSA.*` signature
//! inside `APKINDEX.tar.gz` itself. The shared pull-through proxy lives in
//! [`crate::registry::pull_through`]; this module only declares the APK-specific spec and
//! configuration mapping.

use crate::config::Config;
use crate::registry::pull_through::{
    self, PullThroughFormat, PullThroughSettings, PullThroughSpec,
};
use crate::registry_type::RegistryType;
use crate::AppState;
use axum::Router;

/// Dashboard index: group stored `.apk` files by repository name.
pub const INDEX_PATTERN: (&str, &str) = ("apk/", ".apk");

/// Alpine APK's identity in the shared pull-through proxy.
struct ApkFormat;

impl PullThroughFormat for ApkFormat {
    const SPEC: PullThroughSpec = PullThroughSpec {
        registry: "apk",
        rt: RegistryType::Apk,
        route: "/apk/{repo}/{*path}",
        package_suffix: ".apk",
        gzip_suffixes: &[".tar.gz", ".tgz"],
        index_files: &["APKINDEX.tar.gz"],
    };

    fn settings(config: &Config) -> PullThroughSettings<'_> {
        let apk = &config.apk;
        PullThroughSettings {
            enabled: apk.enabled,
            max_file_size: apk.max_file_size,
            proxy_timeout: apk.proxy_timeout,
            metadata_ttl: apk.metadata_ttl,
            upstream_429_retryable: apk.upstream_429_retryable,
            proxies: &apk.proxies,
        }
    }
}

pub fn routes() -> Router<AppState> {
    pull_through::routes::<ApkFormat>()
}

/// Whether a repository-relative path is a served APK index (`APKINDEX.tar.gz`).
pub(crate) fn is_repo_index_key(rest: &str) -> bool {
    pull_through::is_repo_index_key(&ApkFormat::SPEC, rest)
}

/// Whether a storage key names a served APK index file.
pub(crate) fn is_index_key(key: &str) -> bool {
    pull_through::is_index_key(&ApkFormat::SPEC, key)
}

#[cfg(test)]
fn join_upstream(upstream: &str, path: &str) -> String {
    pull_through::join_upstream(upstream, path)
}

#[cfg(test)]
fn content_type(path: &str) -> &'static str {
    pull_through::content_type(&ApkFormat::SPEC, path)
}

#[cfg(test)]
fn is_package(path: &str) -> bool {
    pull_through::is_package(&ApkFormat::SPEC, path)
}

#[cfg(test)]
fn validate_apk_path(repo: &str, path: &str) -> Result<(), &'static str> {
    pull_through::validate_path(&ApkFormat::SPEC, repo, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::registry::RepoProxyEntry;
    use crate::registry::repo_pin;
    use crate::registry_type::RegistryType;
    use crate::test_helpers::{
        create_test_context_with_config, put_written_days_ago, send, TestContext,
    };
    use axum::body::Bytes;
    use axum::http::{Method, StatusCode};
    use axum::response::Response;
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const INDEX_PATH: &str = "v3.22/main/x86_64/APKINDEX.tar.gz";
    const PACKAGE_PATH: &str = "v3.22/main/x86_64/busybox-1.36.1-r29.apk";
    const INDEX_URL: &str = "/apk/alpine/v3.22/main/x86_64/APKINDEX.tar.gz";
    const PACKAGE_URL: &str = "/apk/alpine/v3.22/main/x86_64/busybox-1.36.1-r29.apk";

    async fn body_bytes(response: Response) -> Bytes {
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
    }

    async fn asked(up: &MockServer, path: &str) -> usize {
        up.received_requests().await.map_or(0, |requests| {
            requests
                .into_iter()
                .filter(|request| request.url.path() == path)
                .count()
        })
    }

    fn context(uri: String, customize: impl FnOnce(&mut crate::config::Config)) -> TestContext {
        create_test_context_with_config(move |cfg| {
            cfg.apk.enabled = true;
            cfg.apk
                .proxies
                .insert("alpine".to_string(), RepoProxyEntry::Simple(uri));
            customize(cfg);
        })
    }

    #[test]
    fn validate_apk_path_accepts_alpine_paths_and_refuses_escapes() {
        for (repo, path) in [
            ("alpine", INDEX_PATH),
            ("alpine", PACKAGE_PATH),
            (
                "r",
                "edge/community/aarch64/libstdc++-12.2.1_git20220924-r4.apk",
            ),
            ("my_repo", "core/x86/foo_1.0+~rc1.apk"),
        ] {
            assert!(validate_apk_path(repo, path).is_ok(), "{repo}/{path}");
        }
        for (repo, path) in [
            ("", PACKAGE_PATH),
            ("a/b", PACKAGE_PATH),
            (".hidden", PACKAGE_PATH),
            ("alpine", ""),
            ("alpine", "/abs.apk"),
            ("alpine", "../x.apk"),
            ("alpine", "a/../b.apk"),
            ("alpine", "a//b.apk"),
            ("alpine", "a/"),
            ("alpine", "a\\b.apk"),
            ("alpine", "a%2e%2e/b.apk"),
            ("alpine", "a b.apk"),
            ("alpine", "a\nb.apk"),
            ("alpine", ".nora-meta/x.apk"),
            ("alpine", "a/./b.apk"),
            ("alpine", "v3.22/main/x86_64/busybox\u{7f}.apk"),
        ] {
            assert!(
                validate_apk_path(repo, path).is_err(),
                "{repo:?} {path:?} must be refused"
            );
        }
    }

    #[test]
    fn upstream_urls_and_content_types() {
        assert_eq!(
            join_upstream(
                "https://dl-cdn.alpinelinux.org/alpine/",
                "v3.22/main/x86_64/APKINDEX.tar.gz"
            ),
            "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/x86_64/APKINDEX.tar.gz"
        );
        assert_eq!(
            join_upstream("https://mirror.example/alpine", PACKAGE_PATH),
            format!("https://mirror.example/alpine/{PACKAGE_PATH}")
        );
        assert_eq!(
            content_type("v3.22/main/x86_64/APKINDEX.tar.gz"),
            "application/gzip"
        );
        assert_eq!(content_type(PACKAGE_PATH), "application/octet-stream");
        assert!(is_package(PACKAGE_PATH));
        assert!(!is_package("v3.22/main/x86_64/APKINDEX.tar.gz"));
    }

    #[test]
    fn apk_versions_compare_by_alpine_rules() {
        use crate::version_order::compare;
        use std::cmp::Ordering::{Equal, Greater, Less};
        let cases = [
            ("1.36.1-r0", "1.36.1-r29", Some(Less)),
            ("1.36.1-r29", "1.36.2-r0", Some(Less)),
            ("1.0_alpha1", "1.0_beta1", Some(Less)),
            ("1.0_beta1", "1.0_pre1", Some(Less)),
            ("1.0_pre1", "1.0_rc1", Some(Less)),
            ("1.0_rc1", "1.0", Some(Less)),
            ("1.0", "1.0_cvs1", Some(Less)),
            ("1.0_cvs1", "1.0_svn1", Some(Less)),
            ("1.0_svn1", "1.0_git1", Some(Less)),
            ("1.0_git1", "1.0_hg1", Some(Less)),
            ("1.0_hg1", "1.0_p1", Some(Less)),
            ("1.0_p1", "1.0_p2", Some(Less)),
            ("1.0", "1.0-r0", Some(Equal)),
            ("1:1.0", "2.0", Some(Greater)),
            ("abc", "1.0", None),
        ];
        for (a, b, expected) in cases {
            assert_eq!(compare(RegistryType::Apk, a, b), expected, "{a} vs {b}");
        }
    }

    #[tokio::test]
    async fn metadata_is_fresh_within_ttl_and_revalidates_after() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{INDEX_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"new-index-bytes".to_vec()))
            .mount(&up)
            .await;
        let ctx = context(up.uri(), |cfg| cfg.apk.metadata_ttl = 300);
        let key = format!("apk/alpine/{INDEX_PATH}");
        ctx.state.storage.put(&key, b"cached-index").await.unwrap();

        let resp = send(&ctx.app, Method::GET, INDEX_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/gzip"
        );
        assert_eq!(
            resp.headers().get("cache-control").unwrap(),
            "no-cache",
            "verbatim metadata is revalidated, not served immutable"
        );
        assert_eq!(&body_bytes(resp).await[..], b"cached-index");
        assert_eq!(
            asked(&up, &format!("/{INDEX_PATH}")).await,
            0,
            "fresh metadata must not ask the upstream"
        );

        put_written_days_ago(&ctx, &key, b"stale-index", 1).await;
        let resp = send(&ctx.app, Method::GET, INDEX_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"new-index-bytes");
        assert_eq!(asked(&up, &format!("/{INDEX_PATH}")).await, 1);
        assert_eq!(
            &ctx.state.storage.get(&key).await.unwrap()[..],
            b"new-index-bytes"
        );
        let head = send(&ctx.app, Method::HEAD, INDEX_URL, "").await;
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers().get("content-length").unwrap(), "15");
    }

    #[tokio::test]
    async fn metadata_304_serves_cached_copy_without_a_body() {
        use crate::registry::{write_validators, Validators};
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{INDEX_PATH}")))
            .and(header_exists("if-none-match"))
            .respond_with(ResponseTemplate::new(304))
            .mount(&up)
            .await;
        let ctx = context(up.uri(), |cfg| cfg.apk.metadata_ttl = 0);
        let key = format!("apk/alpine/{INDEX_PATH}");
        ctx.state.storage.put(&key, b"cached-index").await.unwrap();
        write_validators(
            &ctx.state.storage,
            &key,
            &Validators {
                etag: Some("\"v1\"".to_string()),
                last_modified: None,
                checked: None,
            },
        )
        .await;
        let before = crate::metrics::PROXY_UPSTREAM_304_TOTAL
            .with_label_values(&["apk"])
            .get();
        let resp = send(&ctx.app, Method::GET, INDEX_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"cached-index");
        let after = crate::metrics::PROXY_UPSTREAM_304_TOTAL
            .with_label_values(&["apk"])
            .get();
        assert!(after > before, "a 304 revalidation must be recorded");
        assert_eq!(asked(&up, &format!("/{INDEX_PATH}")).await, 1);
        let validators = crate::registry::read_validators(&ctx.state.storage, &key)
            .await
            .unwrap();
        assert!(validators.checked.is_some(), "304 must confirm the copy");
    }

    #[tokio::test]
    async fn apk_packages_cache_forever_without_rewriting_bytes() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{PACKAGE_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"\x1f\x8b-pkg".to_vec()))
            .mount(&up)
            .await;
        let ctx = context(up.uri(), |cfg| cfg.apk.metadata_ttl = 0);
        let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/octet-stream"
        );
        assert_eq!(&body_bytes(resp).await[..], b"\x1f\x8b-pkg");
        let key = format!("apk/alpine/{PACKAGE_PATH}");
        assert_eq!(
            &ctx.state.storage.get(&key).await.unwrap()[..],
            b"\x1f\x8b-pkg"
        );

        let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"\x1f\x8b-pkg");
        assert_eq!(
            asked(&up, &format!("/{PACKAGE_PATH}")).await,
            1,
            ".apk is immutable and cached forever regardless of metadata_ttl"
        );
        let head = send(&ctx.app, Method::HEAD, PACKAGE_URL, "").await;
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers().get("content-length").unwrap(), "6");
    }

    #[tokio::test]
    async fn a_package_above_max_file_size_is_413_and_not_stored() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{PACKAGE_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 16]))
            .mount(&up)
            .await;
        let ctx = context(up.uri(), |cfg| cfg.apk.max_file_size = 4);
        let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("apk.max_file_size"), "{body}");
        let key = format!("apk/alpine/{PACKAGE_PATH}");
        assert!(
            ctx.state.storage.get(&key).await.is_err(),
            "an oversized package must not be stored"
        );
    }

    #[tokio::test]
    async fn writes_are_refused_and_unknown_repos_or_disabled_are_404() {
        let ctx = context("http://upstream.invalid".to_string(), |_| {});
        for request_method in [Method::PUT, Method::DELETE, Method::POST] {
            let resp = send(&ctx.app, request_method, PACKAGE_URL, "x").await;
            assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        }
        let resp = send(
            &ctx.app,
            Method::GET,
            "/apk/unknown/v3.22/main/x86_64/x.apk",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let disabled = create_test_context_with_config(|cfg| {
            cfg.apk.proxies.insert(
                "alpine".to_string(),
                RepoProxyEntry::Simple("http://upstream.invalid".to_string()),
            );
        });
        let resp = send(&disabled.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn encoded_traversal_is_refused_on_the_route() {
        let ctx = context("http://upstream.invalid".to_string(), |_| {});
        for uri in [
            "/apk/alpine/v3.22/%2e%2e/secret.apk",
            "/apk/alpine/%2e%2e/alpine/v3.22/x.apk",
            "/apk/alpine/v3.22/main/x86_64/..%2fx.apk",
        ] {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
        }
    }

    #[tokio::test]
    async fn upstream_429_follows_the_retryable_switch() {
        for (retryable, expected) in [
            (true, StatusCode::TOO_MANY_REQUESTS),
            (false, StatusCode::NOT_FOUND),
        ] {
            let up = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "7"))
                .mount(&up)
                .await;
            let ctx = context(up.uri(), move |cfg| {
                cfg.apk.upstream_429_retryable = retryable;
            });
            let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
            assert_eq!(resp.status(), expected, "retryable={retryable}");
            if retryable {
                assert_eq!(resp.headers().get("retry-after").unwrap(), "7");
            }
        }
    }

    #[tokio::test]
    async fn quarantine_holds_a_new_package_under_curation_apk() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{INDEX_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"index".to_vec()))
            .mount(&up)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{PACKAGE_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"pkgbytes".to_vec()))
            .mount(&up)
            .await;
        let ctx = context(up.uri(), |cfg| {
            cfg.curation.apk.quarantine = Some(crate::digest_quarantine::QuarantineMode::Enforce);
        });
        let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "a new package must meet the apk quarantine, not deb's"
        );
        let head = send(&ctx.app, Method::HEAD, PACKAGE_URL, "").await;
        assert_eq!(head.status(), StatusCode::FORBIDDEN);

        // Metadata is never quarantined: the index must still flow.
        let resp = send(&ctx.app, Method::GET, INDEX_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"index");
    }

    #[tokio::test]
    async fn multi_upstream_falls_back_in_order_and_keeps_index_and_package_on_one_source() {
        let first = MockServer::start().await;
        let second = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{INDEX_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"index-from-second".to_vec()))
            .mount(&second)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{PACKAGE_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"pkg-from-second".to_vec()))
            .mount(&second)
            .await;
        let entry = RepoProxyEntry::Multiple(vec![
            RepoProxyEntry::Simple(first.uri()),
            RepoProxyEntry::Simple(second.uri()),
        ]);
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.apk.enabled = true;
            cfg.apk.metadata_ttl = 3600;
            cfg.apk.proxies.insert("alpine".to_string(), entry);
        });

        let resp = send(&ctx.app, Method::GET, INDEX_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"index-from-second");
        assert_eq!(asked(&first, &format!("/{INDEX_PATH}")).await, 1);
        assert_eq!(asked(&second, &format!("/{INDEX_PATH}")).await, 1);

        let index_key = format!("apk/alpine/{INDEX_PATH}");
        let origin = crate::registry::recorded_origin(&ctx.state.storage, &index_key)
            .await
            .expect("index origin recorded");
        assert_eq!(
            origin,
            crate::registry::origin_identity(RegistryType::Apk, &second.uri())
        );
        let latest = repo_pin::latest_served_index(&ctx.state.storage, RegistryType::Apk, "alpine")
            .await
            .expect("APKINDEX is a served repo index");
        assert_eq!(latest.key, index_key);
        assert_eq!(latest.origin, origin);

        let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"pkg-from-second");
        assert_eq!(
            asked(&first, &format!("/{PACKAGE_PATH}")).await,
            0,
            "the package follows the upstream that served the index"
        );
        assert_eq!(asked(&second, &format!("/{PACKAGE_PATH}")).await, 1);
    }
}
