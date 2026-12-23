// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! OpenWrt (opkg) registry — read-only pull-through proxy.
//!
//! Implements:
//!   GET  /openwrt/{repo}/{*path} — download a package or index from the configured upstream
//!   HEAD /openwrt/{repo}/{*path} — existence/size check of a cached object
//!
//! `[openwrt.proxies]` maps a local repository name to one or more upstream OpenWrt package
//! repository root URLs. There is no hosted publishing: writes are refused, and every object
//! is served from upstream, byte for byte.
//!
//! Caching: `.ipk` packages are immutable and cached forever; metadata (`Packages`,
//! `Packages.gz`, `Packages.sig`, `Packages.asc`, `Packages.manifest`, `Packages.bom.cdx.json`,
//! `index.json`, ...) is fresh for `openwrt.metadata_ttl` seconds and revalidated with the
//! validators the upstream sent (`If-None-Match` / `If-Modified-Since`, 304). Bytes are never
//! rewritten — opkg verifies the `Packages.sig` signature itself. The shared pull-through
//! proxy lives in [`crate::registry::pull_through`]; this module only declares the OpenWrt
//! spec and configuration mapping.
//!
//! OpenWrt 25.12+ switched to apk; those repositories use the `apk` format instead.

use crate::config::Config;
use crate::registry::pull_through::{
    self, PullThroughFormat, PullThroughSettings, PullThroughSpec,
};
use crate::registry_type::RegistryType;
use crate::AppState;
use axum::Router;

/// Dashboard index: group stored `.ipk` files by repository name.
pub const INDEX_PATTERN: (&str, &str) = ("openwrt/", ".ipk");

/// OpenWrt opkg's identity in the shared pull-through proxy.
struct OpenwrtFormat;

impl PullThroughFormat for OpenwrtFormat {
    const SPEC: PullThroughSpec = PullThroughSpec {
        registry: "openwrt",
        rt: RegistryType::Openwrt,
        route: "/openwrt/{repo}/{*path}",
        package_suffix: ".ipk",
        gzip_suffixes: &[".gz"],
        index_files: &[
            "Packages",
            "Packages.gz",
            "Packages.sig",
            "Packages.asc",
            "Packages.manifest",
            "Packages.bom.cdx.json",
            "index.json",
        ],
    };

    fn settings(config: &Config) -> PullThroughSettings<'_> {
        let openwrt = &config.openwrt;
        PullThroughSettings {
            enabled: openwrt.enabled,
            max_file_size: openwrt.max_file_size,
            proxy_timeout: openwrt.proxy_timeout,
            metadata_ttl: openwrt.metadata_ttl,
            upstream_429_retryable: openwrt.upstream_429_retryable,
            proxies: &openwrt.proxies,
        }
    }
}

pub fn routes() -> Router<AppState> {
    pull_through::routes::<OpenwrtFormat>()
}

/// Whether a repository-relative path is a served OpenWrt index (`Packages`, `Packages.gz`, ...).
pub(crate) fn is_repo_index_key(rest: &str) -> bool {
    pull_through::is_repo_index_key(&OpenwrtFormat::SPEC, rest)
}

/// Whether a storage key names a served OpenWrt index file.
pub(crate) fn is_index_key(key: &str) -> bool {
    pull_through::is_index_key(&OpenwrtFormat::SPEC, key)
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

    const INDEX_PATH: &str = "releases/24.10.6/targets/x86/64/packages/Packages.gz";
    const PACKAGE_PATH: &str =
        "releases/24.10.6/targets/x86/64/packages/tzdata_2024b-r1_x86_64.ipk";
    const INDEX_URL: &str = "/openwrt/openwrt/releases/24.10.6/targets/x86/64/packages/Packages.gz";
    const PACKAGE_URL: &str =
        "/openwrt/openwrt/releases/24.10.6/targets/x86/64/packages/tzdata_2024b-r1_x86_64.ipk";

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
            cfg.openwrt.enabled = true;
            cfg.openwrt
                .proxies
                .insert("openwrt".to_string(), RepoProxyEntry::Simple(uri));
            customize(cfg);
        })
    }

    #[test]
    fn validate_path_accepts_opkg_paths_and_refuses_escapes() {
        for (repo, requested) in [
            ("openwrt", INDEX_PATH),
            ("openwrt", PACKAGE_PATH),
            (
                "mirror_1",
                "releases/24.10.6/targets/x86/64/packages/Packages.sig",
            ),
            (
                "openwrt",
                "releases/24.10.6/targets/x86/64/packages/Packages.bom.cdx.json",
            ),
            ("openwrt", "releases/24.10.6/packages/index.json"),
            (
                "openwrt",
                "releases/24.10.6/targets/x86/64/packages/base-files_1+r2_x86_64.ipk",
            ),
        ] {
            assert!(
                pull_through::validate_path(&OpenwrtFormat::SPEC, repo, requested).is_ok(),
                "{repo}/{requested}"
            );
        }
        for (repo, requested) in [
            ("", PACKAGE_PATH),
            ("a/b", PACKAGE_PATH),
            (".hidden", PACKAGE_PATH),
            ("openwrt", ""),
            ("openwrt", "/abs.ipk"),
            ("openwrt", "../x.ipk"),
            ("openwrt", "a/../b.ipk"),
            ("openwrt", "a//b.ipk"),
            ("openwrt", "a/"),
            ("openwrt", "a\\b.ipk"),
            ("openwrt", "a%2e%2e/b.ipk"),
            ("openwrt", "a b.ipk"),
            ("openwrt", "a\nb.ipk"),
            ("openwrt", ".nora-meta/x.ipk"),
            ("openwrt", "a/./b.ipk"),
            ("openwrt", "package\u{7f}.ipk"),
        ] {
            assert!(
                pull_through::validate_path(&OpenwrtFormat::SPEC, repo, requested).is_err(),
                "{repo:?} {requested:?} must be refused"
            );
        }
        assert!(is_repo_index_key("Packages"));
        assert!(is_repo_index_key("releases/24.10/packages/Packages.gz"));
        assert!(!is_repo_index_key("releases/24.10/packages/foo.ipk"));
    }

    #[test]
    fn upstream_urls_and_content_types() {
        assert_eq!(
            pull_through::join_upstream(
                "https://downloads.openwrt.org/",
                "releases/24.10.6/targets/x86/64/packages/Packages.gz"
            ),
            "https://downloads.openwrt.org/releases/24.10.6/targets/x86/64/packages/Packages.gz"
        );
        assert_eq!(
            pull_through::join_upstream("https://mirror.example/openwrt", PACKAGE_PATH),
            format!("https://mirror.example/openwrt/{PACKAGE_PATH}")
        );
        let spec = &OpenwrtFormat::SPEC;
        assert_eq!(
            pull_through::content_type(spec, PACKAGE_PATH),
            "application/octet-stream"
        );
        assert_eq!(
            pull_through::content_type(spec, INDEX_PATH),
            "application/gzip"
        );
        assert_eq!(
            pull_through::content_type(spec, "releases/24.10/packages/Packages"),
            "application/octet-stream"
        );
        assert_eq!(
            pull_through::content_type(spec, "releases/24.10/packages/Packages.sig"),
            "application/octet-stream"
        );
        assert!(pull_through::is_package(spec, PACKAGE_PATH));
        assert!(!pull_through::is_package(spec, INDEX_PATH));
        assert!(pull_through::is_package(spec, "x.Y.IPK"));
    }

    #[test]
    fn openwrt_versions_compare() {
        use crate::version_order::compare;
        use std::cmp::Ordering::{Equal, Greater, Less};
        let cases = [
            ("20230206.0-r1", "20230206.0-r2", Some(Less)),
            ("1.12.2-r0", "1.12.2-r1", Some(Less)),
            ("3.8.2.5.40-r0", "3.8.2.5.40-r1", Some(Less)),
            ("1.9", "1.10", Some(Less)),
            ("1.0", "1.0-r0", Some(Equal)),
            ("1.0", "1.0.1", Some(Less)),
            ("2.0-r1", "1.9-r9", Some(Greater)),
            ("abc", "1.0", None),
        ];
        for (a, b, expected) in cases {
            assert_eq!(compare(RegistryType::Openwrt, a, b), expected, "{a} vs {b}");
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
        let ctx = context(up.uri(), |cfg| cfg.openwrt.metadata_ttl = 300);
        let key = format!("openwrt/openwrt/{INDEX_PATH}");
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
        let ctx = context(up.uri(), |cfg| cfg.openwrt.metadata_ttl = 0);
        let key = format!("openwrt/openwrt/{INDEX_PATH}");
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
            .with_label_values(&["openwrt"])
            .get();
        let resp = send(&ctx.app, Method::GET, INDEX_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"cached-index");
        let after = crate::metrics::PROXY_UPSTREAM_304_TOTAL
            .with_label_values(&["openwrt"])
            .get();
        assert!(after > before, "a 304 revalidation must be recorded");
        assert_eq!(asked(&up, &format!("/{INDEX_PATH}")).await, 1);
        let validators = crate::registry::read_validators(&ctx.state.storage, &key)
            .await
            .unwrap();
        assert!(validators.checked.is_some(), "304 must confirm the copy");
    }

    #[tokio::test]
    async fn stale_metadata_is_served_when_all_upstreams_fail() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{INDEX_PATH}")))
            .respond_with(ResponseTemplate::new(500))
            .mount(&up)
            .await;
        let ctx = context(up.uri(), |cfg| cfg.openwrt.metadata_ttl = 300);
        let key = format!("openwrt/openwrt/{INDEX_PATH}");
        put_written_days_ago(&ctx, &key, b"cached-stale-index", 1).await;
        let resp = send(&ctx.app, Method::GET, INDEX_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-nora-stale")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
        assert_eq!(&body_bytes(resp).await[..], b"cached-stale-index");
    }

    #[tokio::test]
    async fn ipk_packages_cache_forever_without_rewriting_bytes() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/{PACKAGE_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"\xde\xad-ipk".to_vec()))
            .mount(&up)
            .await;
        let ctx = context(up.uri(), |cfg| cfg.openwrt.metadata_ttl = 0);
        let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "application/octet-stream"
        );
        assert_eq!(&body_bytes(resp).await[..], b"\xde\xad-ipk");
        let key = format!("openwrt/openwrt/{PACKAGE_PATH}");
        assert_eq!(
            &ctx.state.storage.get(&key).await.unwrap()[..],
            b"\xde\xad-ipk"
        );

        let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"\xde\xad-ipk");
        assert_eq!(
            asked(&up, &format!("/{PACKAGE_PATH}")).await,
            1,
            ".ipk is immutable and cached forever regardless of metadata_ttl"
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
        let ctx = context(up.uri(), |cfg| cfg.openwrt.max_file_size = 4);
        let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains("openwrt.max_file_size"), "{body}");
        let key = format!("openwrt/openwrt/{PACKAGE_PATH}");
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
            "/openwrt/unknown/releases/24.10/packages/x.ipk",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let disabled = create_test_context_with_config(|cfg| {
            cfg.openwrt.proxies.insert(
                "openwrt".to_string(),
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
            "/openwrt/openwrt/releases/%2e%2e/secret.ipk",
            "/openwrt/openwrt/%2e%2e/openwrt/releases/x.ipk",
            "/openwrt/openwrt/releases/packages/..%2fx.ipk",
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
                cfg.openwrt.upstream_429_retryable = retryable;
            });
            let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
            assert_eq!(resp.status(), expected, "retryable={retryable}");
            if retryable {
                assert_eq!(resp.headers().get("retry-after").unwrap(), "7");
            }
        }
    }

    #[tokio::test]
    async fn quarantine_holds_a_new_package_under_curation_openwrt() {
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
            cfg.curation.openwrt.quarantine =
                Some(crate::digest_quarantine::QuarantineMode::Enforce);
        });
        let resp = send(&ctx.app, Method::GET, PACKAGE_URL, "").await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "a new .ipk must meet the openwrt quarantine"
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
            cfg.openwrt.enabled = true;
            cfg.openwrt.metadata_ttl = 3600;
            cfg.openwrt.proxies.insert("openwrt".to_string(), entry);
        });

        let resp = send(&ctx.app, Method::GET, INDEX_URL, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"index-from-second");
        assert_eq!(asked(&first, &format!("/{INDEX_PATH}")).await, 1);
        assert_eq!(asked(&second, &format!("/{INDEX_PATH}")).await, 1);

        let index_key = format!("openwrt/openwrt/{INDEX_PATH}");
        let origin = crate::registry::recorded_origin(&ctx.state.storage, &index_key)
            .await
            .expect("index origin recorded");
        assert_eq!(
            origin,
            crate::registry::origin_identity(RegistryType::Openwrt, &second.uri())
        );
        let latest =
            repo_pin::latest_served_index(&ctx.state.storage, RegistryType::Openwrt, "openwrt")
                .await
                .expect("Packages.gz is a served repo index");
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
