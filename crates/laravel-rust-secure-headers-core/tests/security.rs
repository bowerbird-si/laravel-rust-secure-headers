//! Input validation and request nonce behavior.

#![allow(clippy::unwrap_used)]
use std::{collections::HashSet, io, path::Path};

use laravel_rust_secure_headers_core::{
    ContentSecurityPolicyBuilder, FixedNonceGenerator, FnNonceGenerator, HstsConfig, MAX_CONFIG_FILE_BYTES,
    NonceStore,
    NonceTarget::{Script, Style},
    SecureHeaders, SecureHeadersConfig, SecureHeadersError,
};
use serde_json::{Value, json};

const CSP: &str = "Content-Security-Policy";

fn headers(input: Value) -> Result<laravel_rust_secure_headers_core::Headers, SecureHeadersError> {
    SecureHeaders::from_json_str(&input.to_string())?.headers()
}

fn rejects(input: Value, header: &str) {
    let result = headers(input.clone());
    assert!(
        matches!(result, Err(SecureHeadersError::InvalidHeaderValue { header: bad, .. }) if bad == header),
        "expected error for {header}, got {result:?} using {input}"
    );
}

#[test]
fn rejects_every_ascii_control_in_misc_headers() {
    let misc = [
        ("x-content-type-options", "X-Content-Type-Options"),
        ("x-dns-prefetch-control", "X-DNS-Prefetch-Control"),
        ("x-download-options", "X-Download-Options"),
        ("x-frame-options", "X-Frame-Options"),
        (
            "x-permitted-cross-domain-policies",
            "X-Permitted-Cross-Domain-Policies",
        ),
        ("x-powered-by", "X-Powered-By"),
        ("x-power-by", "X-Powered-By"),
        ("x-xss-protection", "X-XSS-Protection"),
        ("referrer-policy", "Referrer-Policy"),
        ("server", "Server"),
        ("cross-origin-embedder-policy", "Cross-Origin-Embedder-Policy"),
        ("cross-origin-opener-policy", "Cross-Origin-Opener-Policy"),
        ("cross-origin-resource-policy", "Cross-Origin-Resource-Policy"),
    ];

    for (field, header) in misc {
        for byte in (0..32_u8).chain([127]) {
            rejects(
                json!({ (field): format!("first{}second", char::from(byte)) }),
                header,
            );
        }
    }
}

#[test]
fn rejects_controls_in_reporting_permissions_expect_ct_clear_site_data_and_nel() {
    for control in ['\r', '\n', '\0', '\t', '\x1f', '\x7f'] {
        let value = format!("https://example.test/{control}");
        let name = format!("test{control}");
        rejects(
            json!({ "reporting": { (name.clone()): "https://example.test" } }),
            "Reporting-Endpoints",
        );
        rejects(json!({ "reporting": { "test": value } }), "Reporting-Endpoints");
        rejects(
            json!({ "permissions-policy": { (name.clone()): { "self": true } } }),
            "Permissions-Policy",
        );
        rejects(
            json!({ "permissions-policy": { "camera": { "none": true, "origins": [value] } } }),
            "Permissions-Policy",
        );
        rejects(json!({ "expect-ct": { "report-uri": value } }), "Expect-CT");
        rejects(
            json!({ "clear-site-data": { "all": true, (name): true } }),
            "Clear-Site-Data",
        );
        rejects(json!({ "nel": { "report-to": value } }), "NEL");
    }
}

#[test]
fn rejects_non_ascii_and_controls_throughout_csp_even_in_overridden_values() {
    for ch in ['\r', '\n', '\0', '\t', '\x1f', '\x7f', 'é', '\u{a0}', '🦀'] {
        let value = format!("safe{ch}token");
        for policy in [
            json!({ (value.clone()): { "self": true } }),
            json!({ "img-src": { (value.clone()): false } }),
            json!({ "img-src": { "schemes": [value] } }),
            json!({ "img-src": { "none": true, "allow": [value] } }),
            json!({ "script-src": { "hashes": { (value.clone()): [] } } }),
            json!({ "script-src": { "hashes": { "sha256": [value] } } }),
            json!({ "script-src": { "nonces": [value] } }),
            json!({ "sandbox": { "enable": false, (value.clone()): false } }),
            json!({ "trusted-types": { "none": true, "policies": [value] } }),
            json!({ "report-to": value }),
            json!({ "report-uri": [value] }),
        ] {
            rejects(json!({ "csp": policy }), CSP);
        }
        rejects(
            json!({ "csp": { "report-only": true, "report-to": value } }),
            "Content-Security-Policy-Report-Only",
        );
    }
}

#[test]
fn rejects_separator_and_whitespace_injection_in_csp_tokens() {
    for separator in [';', ',', ' '] {
        let token = format!("first{separator}second");
        for policy in [
            json!({ "img-src": { "schemes": [token] } }),
            json!({ "img-src": { "allow": [token] } }),
            json!({ "trusted-types": { "policies": [token] } }),
            json!({ "report-to": token }),
            json!({ "report-uri": [token] }),
        ] {
            rejects(json!({ "csp": policy }), CSP);
        }
    }
}

#[test]
fn quoted_headers_reject_bad_names_and_unsafe_quoted_values() {
    for name in [
        "",
        "8reports",
        "UPPER",
        "report name",
        "name;extra",
        "name,extra",
        "name\"",
    ] {
        rejects(
            json!({ "reporting": { (name): "https://example.test" } }),
            "Reporting-Endpoints",
        );
        rejects(
            json!({ "permissions-policy": { (name): [] } }),
            "Permissions-Policy",
        );
    }
    for value in ["https://example.test/\"new", "https://example.test/\\"] {
        rejects(
            json!({ "reporting": { "example": value } }),
            "Reporting-Endpoints",
        );
        rejects(
            json!({ "permissions-policy": { "camera": { "origins": [value] } } }),
            "Permissions-Policy",
        );
        rejects(json!({ "expect-ct": { "report-uri": value } }), "Expect-CT");
    }
    for value in ["https://example.test/é", "https://example.test/\u{a0}"] {
        rejects(
            json!({ "reporting": { "example": value } }),
            "Reporting-Endpoints",
        );
    }
    for value in ["https://example.test/a b", " https://example.test"] {
        rejects(
            json!({ "reporting": { "example": value } }),
            "Reporting-Endpoints",
        );
        rejects(json!({ "expect-ct": { "report-uri": value } }), "Expect-CT");
    }
}

#[test]
fn supports_ordered_php_maps_and_empty_arrays() {
    let headers = headers(json!({
        "reporting": [],
        "permissions-policy": {
            "enable": true,
            "custom-b": [],
            "custom-a": { "self": true, "origins": [" https://example.test ", "not a url", "http://^_^.example.com"] }
        },
        "csp": {
            "enable": true,
            "ignored": true,
            "style-src": { "report-sample": true, "self": true, "hashes": [] },
            "img-src": [],
            "default-src": { "self": true }
        }
    })).unwrap();
    assert_eq!(
        headers["Permissions-Policy"],
        "custom-b=(), custom-a=(self \"https://example.test\")"
    );
    assert_eq!(
        headers[CSP],
        "style-src 'report-sample' 'self'; default-src 'self'"
    );
    assert!(!headers.contains_key("Reporting-Endpoints"));
}

#[test]
fn csp_deduplicates_normalized_source_tokens() {
    let config = SecureHeadersConfig::from_json_str(
        r#"{
        "csp": {
            "enable": true,
            "script-src": {
                "self": true,
                "schemes": ["https:", " https ", "data"],
                "hashes": {
                    "sha256": ["dGVzdA==", "dGVzdA=="],
                    "sha512": ["dGVzdA=="]
                },
                "nonces": ["YQ", "YQ", "AAA=", "YWE", "YWE=", "YWFh"],
                "allow": ["https:", "data:", "https://example.test", "https://example.test"]
            }
        }
    }"#,
    )
    .unwrap();
    assert_eq!(
        ContentSecurityPolicyBuilder::new(&config.csp).get().unwrap(),
        "script-src 'self' https: data: 'sha256-dGVzdA==' 'sha512-dGVzdA==' 'nonce-YQ' 'nonce-AAA=' 'nonce-YWE' 'nonce-YWE=' 'nonce-YWFh' https://example.test",
    );
}

#[test]
fn csp_rejects_invalid_hashes_and_nonces_even_when_disabled_or_replaced() {
    let store = NonceStore::default();
    store.add(Script, "AAA=").unwrap();
    store.add(Script, "AA").unwrap();
    store.add(Script, "oYvCFuvmnmawgMYMpObFBw").unwrap();

    for value in [
        "",
        "invalid!",
        " dGVzdA== ",
        "A A",
        "AA=A",
        "AA=",
        "AAAA=",
        "A",
        "AA===",
        "AB==",
        "AB",
        "AAB=",
        "AAB",
    ] {
        for (settings, field) in [
            (json!({ "none": true, "hashes": { "sha256": [value] } }), "hashes"),
            (json!({ "none": true, "nonces": [value] }), "nonces"),
        ] {
            let config = json!({ "csp": { "enable": false, "script-src": settings } });
            let serializer = SecureHeaders::from_json_str(&config.to_string()).unwrap();
            assert!(
                matches!(
                    serializer.headers_with_nonces(&store),
                    Err(SecureHeadersError::InvalidHeaderValue { header: CSP, field: bad }) if bad == field
                ),
                "{config}"
            );
        }
    }

    for hashes in [json!({ "sha777": [] }), json!({ "SHA256": ["dGVzdA=="] })] {
        let config = json!({ "csp": { "script-src": { "none": true, "hashes": hashes } } });
        assert!(matches!(
            headers(config),
            Err(SecureHeadersError::InvalidHeaderValue {
                header: CSP,
                field: "hash algorithm"
            })
        ));
    }
}

#[test]
fn csp_allow_rejects_quoted_expressions() {
    for source in [
        "'self'",
        "'unsafe-inline'",
        "'unsafe-eval'",
        "'nonce-YQ=='",
        "'sha256-YQ=='",
        "'strict-dynamic'",
    ] {
        rejects(
            json!({ "csp": { "script-src": { "none": true, "allow": [source] } } }),
            CSP,
        );
    }
}

#[test]
fn csp_trusted_types_enforces_policy_names() {
    for policy in [
        "'none'",
        "'allow-duplicates'",
        "",
        "  ",
        "a*b",
        "test:policy",
        "test\"policy",
    ] {
        rejects(
            json!({ "csp": { "trusted-types": { "none": true, "policies": [policy] } } }),
            CSP,
        );
    }

    let headers = headers(json!({ "csp": {
        "enable": true,
        "trusted-types": { "enable": true, "policies": ["*", "  Az09#=_/@.%-  "] }
    } }))
    .unwrap();
    assert_eq!(headers[CSP], "trusted-types * Az09#=_/@.%-");
}

#[test]
fn nonce_store_rejects_bad_base64_and_controls_without_mutating() {
    let store = NonceStore::new(FixedNonceGenerator::new("bad nonce"));
    for nonce in [
        "", " ", " AA==", "AA== ", "AA BB", "A", "AAAA=", "AA=", "A===", "A_B-", "AB=C", "AB==", "AB",
        "AAB=", "AAB",
    ] {
        assert!(
            matches!(store.add(Script, nonce), Err(SecureHeadersError::InvalidNonce)),
            "{nonce:?}"
        );
    }
    for control in ['\r', '\n', '\0', '\t', '\x7f'] {
        assert!(matches!(
            store.add(Script, format!("AA{control}")),
            Err(SecureHeadersError::InvalidHeaderValue { .. })
        ));
    }
    assert!(matches!(
        store.generate(Script),
        Err(SecureHeadersError::InvalidNonce)
    ));
    assert!(store.nonces(Script).is_empty());
}

#[test]
fn hsts_audit_checks_age_subdomains_and_flag_independently() {
    for seconds in [-1, 0, 31_535_999, 31_536_000, 63_072_000] {
        for include_sub_domains in [false, true] {
            for preload in [false, true] {
                let mut config = HstsConfig::default().with_max_age(seconds);
                config.include_sub_domains = include_sub_domains;
                config.preload = preload;
                let eligible = seconds >= 31_536_000 && include_sub_domains && preload;
                assert_eq!(config.is_preload_eligible(), eligible);
                if eligible {
                    config.validate_preload().unwrap();
                } else {
                    assert!(matches!(
                        config.validate_preload(),
                        Err(SecureHeadersError::HstsPreloadIneligible)
                    ));
                }
            }
        }
    }
}

#[test]
fn validates_each_nel_fraction_including_nonfinite_programmatic_values() {
    for fraction in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 1.01] {
        for field in ["success-fraction", "failure-fraction"] {
            let mut config = SecureHeadersConfig::empty();
            config.nel.enable = true;
            config.nel.report_to = "nel".into();
            match field {
                "success-fraction" => config.nel.success_fraction = fraction,
                _ => config.nel.failure_fraction = fraction,
            }
            assert!(matches!(
                SecureHeaders::new(config).headers(),
                Err(SecureHeadersError::InvalidHeaderValue { header: "NEL", field: bad }) if bad == field
            ));
        }
    }
}

#[test]
fn nonce_generation_is_thread_safe_and_base64_encoded() {
    fn is_send_sync<T: Send + Sync>() {}
    is_send_sync::<NonceStore>();
    is_send_sync::<SecureHeaders>();

    let store = NonceStore::default();
    let nonces: HashSet<_> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    (0..32)
                        .map(|_| store.generate(Script).unwrap())
                        .collect::<Vec<_>>()
                })
            })
            .collect();

        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect()
    });
    assert_eq!(nonces.len(), 128);
    assert_eq!(store.nonces(Script).len(), 128);
    for nonce in nonces {
        let body = nonce.strip_suffix("==").unwrap();
        assert_eq!(body.len(), 22);
        assert!(
            body.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
        );
        assert!(body.ends_with(['A', 'Q', 'g', 'w']));
    }
}

#[test]
fn deterministic_generators_can_be_injected() {
    let fixed = NonceStore::new(FixedNonceGenerator::new("dGVzdA=="));
    let generated = fixed.generate(Script).unwrap();
    assert_eq!(generated, "dGVzdA==");
    assert_eq!(fixed.generate(Script).unwrap(), generated);
    assert_eq!(fixed.nonces(Script), [generated]);

    let calls = std::sync::atomic::AtomicUsize::new(0);
    let nonce = NonceStore::new(FnNonceGenerator::new(move || {
        let previous = calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(if previous == 0 { "YQ==" } else { "Yg==" }.into())
    }));
    assert_eq!(nonce.generate(Script).unwrap(), "YQ==");
    assert_eq!(nonce.generate(Style).unwrap(), "Yg==");
}

#[test]
fn nonce_stores_remove_clear_and_keep_requests_isolated() {
    let serializer =
        SecureHeaders::from_json_str(r#"{"csp":{"enable":true,"script-src":{"self":true}}}"#).unwrap();
    let first = NonceStore::default();
    let second = NonceStore::default();

    for nonce in ["YQ==", "Yg==", "Yw==", "Yg=="] {
        first.add(Script, nonce).unwrap();
    }
    first.add(Style, "YQ==").unwrap();
    first.remove(Some(Script), Some("YQ=="));
    assert_eq!(first.nonces(Script), ["Yg==", "Yw=="]);
    assert_eq!(first.nonces(Style), ["YQ=="]);
    first.add(Script, "YQ==").unwrap();
    assert_eq!(
        serializer.headers_with_nonces(&first).unwrap()[CSP],
        "script-src 'self' 'nonce-Yg==' 'nonce-Yw==' 'nonce-YQ=='; style-src 'nonce-YQ=='"
    );
    first.remove(Some(Style), None);
    assert!(first.nonces(Style).is_empty());
    assert_eq!(
        serializer.headers_with_nonces(&second).unwrap()[CSP],
        "script-src 'self'"
    );
    assert_eq!(serializer.headers().unwrap()[CSP], "script-src 'self'");
    assert!(serializer.nonces().nonces(Script).is_empty());

    second.add(Style, "ZA==").unwrap();
    first.clear();
    assert!(first.nonces(Script).is_empty());
    assert!(first.nonces(Style).is_empty());
    assert_eq!(second.nonces(Style), ["ZA=="]);
    second.remove(None, Some("ignored"));
    assert!(second.nonces(Style).is_empty());
}

#[test]
fn empty_request_nonce_store_fails_closed_for_configured_nonce_policies() {
    let empty_store = NonceStore::default();

    // Nonce-only directive must fail closed instead of dropping the CSP header.
    let nonce_only =
        SecureHeaders::from_json_str(r#"{"csp":{"enable":true,"script-src":{"nonces":["ZA=="]}}}"#).unwrap();
    assert!(matches!(
        nonce_only.headers_with_nonces(&empty_store),
        Err(SecureHeadersError::InvalidHeaderValue {
            header: "Content-Security-Policy",
            field: "nonces"
        })
    ));
    assert!(matches!(
        nonce_only.headers(),
        Err(SecureHeadersError::InvalidHeaderValue {
            header: "Content-Security-Policy",
            field: "nonces"
        })
    ));

    // Nonce paired with 'unsafe-inline' must fail closed instead of activating 'unsafe-inline'.
    let with_unsafe_inline = SecureHeaders::from_json_str(
        r#"{"csp":{"enable":true,"script-src":{"unsafe-inline":true,"nonces":["ZA=="]}}}"#,
    )
    .unwrap();
    assert!(matches!(
        with_unsafe_inline.headers_with_nonces(&empty_store),
        Err(SecureHeadersError::InvalidHeaderValue {
            header: "Content-Security-Policy",
            field: "nonces"
        })
    ));

    // Nonce-only style-src also fails closed when request store has no style nonces.
    let style_only =
        SecureHeaders::from_json_str(r#"{"csp":{"enable":true,"style-src":{"nonces":["ZA=="]}}}"#).unwrap();
    assert!(matches!(
        style_only.headers_with_nonces(&empty_store),
        Err(SecureHeadersError::InvalidHeaderValue {
            header: "Content-Security-Policy",
            field: "nonces"
        })
    ));

    // Once the request store supplies a fresh nonce, replacement succeeds without leaking the static literal.
    let populated = NonceStore::default();
    populated.add(Script, "YQ==").unwrap();
    assert_eq!(
        with_unsafe_inline.headers_with_nonces(&populated).unwrap()[CSP],
        "script-src 'unsafe-inline' 'nonce-YQ=='"
    );
}

#[test]
fn config_loaders_report_typed_failures() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(matches!(
        SecureHeaders::from_json_str("not valid JSON"),
        Err(SecureHeadersError::ConfigParse { .. })
    ));
    assert!(matches!(
        SecureHeaders::from_file(path.join("Cargo.toml")),
        Err(SecureHeadersError::ConfigParse { .. })
    ));
    assert!(matches!(
        SecureHeaders::from_file(path.join("does-not-exist")),
        Err(SecureHeadersError::ConfigFileNotFound { .. })
    ));
    assert!(matches!(
        SecureHeaders::from_file(path),
        Err(SecureHeadersError::ConfigIo { .. })
    ));
}

#[test]
fn config_files_are_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let mut json = b"{}".to_vec();
    json.resize(MAX_CONFIG_FILE_BYTES as usize, b' ');
    std::fs::write(&path, &json).unwrap();
    SecureHeadersConfig::from_file(&path).unwrap();

    json.push(b' ');
    std::fs::write(&path, &json).unwrap();
    assert!(matches!(
        SecureHeaders::from_file(&path),
        Err(SecureHeadersError::ConfigIo { source, .. })
            if source.kind() == io::ErrorKind::InvalidData
                && source.to_string() == "configuration file exceeds maximum size"
    ));
}

#[cfg(unix)]
#[test]
fn config_loader_rejects_fifo_without_blocking() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );

    let (send, receive) = std::sync::mpsc::channel();
    let loader = std::thread::spawn(move || {
        send.send(SecureHeadersConfig::from_file(&path)).unwrap();
    });
    let result = receive.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    loader.join().unwrap();
    assert!(matches!(
        result,
        Err(SecureHeadersError::ConfigIo { source, .. })
            if source.kind() == io::ErrorKind::InvalidInput
                && source.to_string() == "configuration path must be a regular file"
    ));
}

#[test]
fn misc_headers_preserve_zero_and_other_control_free_values() {
    let headers = headers(json!({
        "server": "0", "x-xss-protection": "0", "referrer-policy": "", "x-download-options": null
    }))
    .unwrap();
    assert_eq!(headers["Server"], "0");
    assert_eq!(headers["X-XSS-Protection"], "0");
    assert!(!headers.contains_key("Referrer-Policy"));
    assert!(!headers.contains_key("X-Download-Options"));
}

#[test]
fn powered_by_falls_back_only_for_a_missing_or_null_modern_key() {
    for mut config in [
        json!({"x-power-by":"Legacy"}),
        json!({"x-powered-by":null,"x-power-by":"Legacy"}),
    ] {
        assert_eq!(headers(config.clone()).unwrap()["X-Powered-By"], "Legacy");
        config["x-powered-by"] = json!("");
        assert!(!headers(config).unwrap().contains_key("X-Powered-By"));
    }
}

#[test]
fn nel_preserves_sparse_key_order_and_php_json_escaping() {
    let output = SecureHeaders::from_json_str(
        r#"{"nel":{
        "failure-fraction": 1.0, "success-fraction": 0.00001, "extra-key": [0, "a/bæ"],
        "enable": true, "report-to": "endpoint"
    }}"#,
    )
    .unwrap()
    .headers()
    .unwrap();

    assert_eq!(
        output["NEL"],
        r#"{"failure_fraction":1.0,"success_fraction":1.0e-5,"extra_key":[0,"a\/b\u00e6"],"report_to":"endpoint"}"#,
    );
    rejects(json!({ "nel": { "extra-key": ["\r"] } }), "NEL");
}

#[test]
fn nel_rejects_colliding_normalized_keys() {
    for config in [
        json!({ "report_to": "shadow" }),
        json!({ "max_age": 0, "max-age": 30 }),
        json!({ "failure-fraction": 1.0, "failure_fraction": 0.0 }),
        json!({ "include_subdomains": true }),
        json!({ "success_fraction": 1.0 }),
        json!({ "foo-bar": 1, "foo_bar": 2 }),
        json!({ "foo_bar": 1, "foo-bar": 2 }),
    ] {
        assert!(
            matches!(
                headers(json!({ "nel": config })),
                Err(SecureHeadersError::InvalidHeaderValue {
                    header: "NEL",
                    field: "key"
                })
            ),
            "{config}"
        );
    }
}

#[test]
fn http_url_validation_matches_php_authority_edge_cases() {
    let headers = headers(json!({ "permissions-policy": {
        "enable": true,
        "custom": {
            "origins": [
                "https://a@b@www.example.com",
                "https://a||@www.example.com",
                "https://a%ZZ@www.example.com",
                "https://example.test:65536",
                "https://example.test:0000080",
                "http://999.999.999.999",
                "http://[::1]:99",
                "https://example.test:+80",
                "https://user,name@www.example.com",
            ]
        }
    }}))
    .unwrap();
    assert_eq!(
        headers["Permissions-Policy"],
        "custom=(\"http://999.999.999.999\" \"http://[::1]:99\" \"https://example.test:+80\" \"https://user,name@www.example.com\")",
    );
}
