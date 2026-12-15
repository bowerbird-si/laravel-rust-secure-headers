//! Differential tests against the PHP 8.5 conformance corpus.

#![allow(clippy::unwrap_used)]
use std::{fs, path::Path};

use laravel_rust_secure_headers_core::{
    ClearSiteDataBuilder, ContentSecurityPolicyBuilder, ExpectCertificateTransparencyBuilder, Headers,
    NonceStore,
    NonceTarget::{Script, Style},
    PermissionsPolicyBuilder, SecureHeaders, SecureHeadersConfig, SecureHeadersError,
    StrictTransportSecurityBuilder,
};
use serde::Deserialize;
use serde_json::{Value, json};

const CSP: &str = "Content-Security-Policy";
const XSS_ZERO: &str = "headers-x-xss-protection-zero-php-filter";

const CSP_INVALID_HASHES: &str = "csp-hashes-valid-and-invalid";
const CSP_INVALID_NONCES: &str = "csp-nonces-valid-and-invalid";

#[derive(Deserialize)]
struct Corpus<T> {
    group: String,
    cases: Vec<T>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    #[serde(rename = "fn")]
    function: String,
    #[serde(default)]
    base: String,
    #[serde(default)]
    config: Value,
    #[serde(default)]
    unset: Vec<String>,
    #[serde(default)]
    scenario: String,
}

#[derive(Deserialize)]
struct Fixture {
    id: String,
    out: Value,
}

fn corpus<T: serde::de::DeserializeOwned>(folder: &str, group: &str) -> Corpus<T> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance")
        .join(folder)
        .join(format!("{group}.json"));
    let data = fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_slice(&data).unwrap()
}

fn merge(base: &mut Value, patch: Value) {
    match (base, patch) {
        (Value::Object(base), Value::Object(patch)) => {
            for (key, value) in patch {
                if let Some(target) = base.get_mut(&key) {
                    merge(target, value);
                } else {
                    base.insert(key, value);
                }
            }
        }
        (base, patch) => *base = patch,
    }
}

fn configured(case: &Case) -> Value {
    let mut config = if case.base == "defaults" {
        serde_json::to_value(SecureHeadersConfig::default()).unwrap()
    } else {
        json!({})
    };
    if !case.config.is_null() {
        merge(&mut config, case.config.clone());
    }
    for path in &case.unset {
        let mut segments: Vec<_> = path.split('.').collect();
        let name = segments.pop().unwrap();
        let mut node = &mut config;
        for segment in segments {
            node = node.get_mut(segment).unwrap();
        }
        node.as_object_mut().unwrap().shift_remove(name);
    }
    config
}

fn formatted(headers: Headers) -> Value {
    let entries: Vec<_> = headers.iter().collect();
    json!({ "entries": entries, "headers": headers })
}

fn dispatch(case: &Case) -> Value {
    let config = configured(case);
    let config_str = config.to_string();
    match case.function.as_str() {
        "headers" => formatted(
            SecureHeaders::from_json_str(&config_str)
                .unwrap()
                .headers()
                .unwrap(),
        ),
        "from_file_defaults" => {
            let config_path = std::env::temp_dir().join(format!(
                "laravel-rust-secure-headers-defaults-{}-{}.json",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
            ));
            let defaults = serde_json::to_vec(&SecureHeadersConfig::default()).unwrap();
            fs::write(&config_path, defaults).unwrap();
            let headers = SecureHeaders::from_file(&config_path);
            fs::remove_file(config_path).unwrap();
            formatted(headers.unwrap().headers().unwrap())
        }
        "from_file_missing" => {
            let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/does-not-exist.json");
            match SecureHeaders::from_file(path) {
                Err(error @ SecureHeadersError::ConfigFileNotFound { .. }) => json!({
                    "throws": true,
                    "exception": "InvalidArgumentException",
                    "contains_does_not_exist": error.to_string().contains("does not exist."),
                }),
                _ => panic!("expected ConfigFileNotFound"),
            }
        }
        "nonce_lifecycle" => nonce_lifecycle(&case.scenario),
        builder => {
            let config = serde_json::from_value(match builder {
                "csp" => json!({ "csp": config }),
                "hsts" => json!({ "hsts": config }),
                "permissions_policy" => json!({ "permissions-policy": config }),
                "clear_site_data" => json!({ "clear-site-data": config }),
                "expect_ct" => json!({ "expect-ct": config }),
                _ => panic!("unknown builder {builder}"),
            })
            .unwrap();
            let config: SecureHeadersConfig = config;
            let value = match builder {
                "csp" => ContentSecurityPolicyBuilder::new(&config.csp).get().unwrap(),
                "hsts" => StrictTransportSecurityBuilder::new(&config.hsts).get(),
                "permissions_policy" => PermissionsPolicyBuilder::new(&config.permissions_policy)
                    .get()
                    .unwrap(),
                "clear_site_data" => ClearSiteDataBuilder::new(&config.clear_site_data).get().unwrap(),
                "expect_ct" => ExpectCertificateTransparencyBuilder::new(&config.expect_ct)
                    .get()
                    .unwrap(),
                _ => unreachable!(),
            };
            json!(value)
        }
    }
}

fn nonce_lifecycle(scenario: &str) -> Value {
    let serializer = SecureHeaders::default();
    let store = NonceStore::default();
    let headers = || serializer.headers_with_nonces(&store).unwrap();

    match scenario {
        "script-single" | "style-helper" => {
            let (target, directive) = if scenario == "script-single" {
                (Script, "script-src")
            } else {
                (Style, "style-src")
            };
            let nonce = store.generate(target).unwrap();
            let headers = headers();
            let valid_base64 = nonce.strip_suffix("==").is_some_and(|body| {
                body.len() == 22
                    && body
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
            });
            json!({
                "nonce_len": nonce.len(),
                "nonce_valid_base64": valid_base64,
                "has_csp": headers.contains_key(CSP),
                "matches_expected_format": headers[CSP] == format!("{directive} 'nonce-{nonce}'"),
            })
        }
        "both-script-and-style" => {
            let script = store.generate(Script).unwrap();
            let style = store.generate(Style).unwrap();
            json!({
                "distinct": script != style,
                "matches_expected_format": headers()[CSP] == format!("script-src 'nonce-{script}'; style-src 'nonce-{style}'"),
            })
        }
        "remove-all" => {
            store.generate(Script).unwrap();
            store.generate(Style).unwrap();
            store.remove(None, None);
            json!({ "has_csp": headers().contains_key(CSP) })
        }
        "remove-target" => {
            let script = store.generate(Script).unwrap();
            store.generate(Style).unwrap();
            store.remove(Some(Style), None);
            json!({ "matches_expected_format": headers()[CSP] == format!("script-src 'nonce-{script}'") })
        }
        "remove-specific" => {
            let first = store.generate(Script).unwrap();
            let second = store.generate(Script).unwrap();
            store.remove(Some(Script), Some(&first));
            json!({ "matches_expected_format": headers()[CSP] == format!("script-src 'nonce-{second}'") })
        }
        "cleared-on-destruct" => {
            let first_matches = {
                let request = SecureHeaders::default();
                let nonce = request.nonces().generate(Script).unwrap();
                request.headers().unwrap()[CSP] == format!("script-src 'nonce-{nonce}'")
            };
            json!({
                "first_matches": first_matches,
                "second_omits_csp": !serializer.headers().unwrap().contains_key(CSP),
            })
        }
        _ => panic!("unknown nonce scenario {scenario}"),
    }
}

fn verify(group: &str) {
    let cases: Corpus<Case> = corpus("cases", group);
    let fixtures: Corpus<Fixture> = corpus("fixtures", group);
    assert_eq!(cases.group, group);
    assert_eq!(fixtures.group, group);
    assert!(!cases.cases.is_empty());
    assert_eq!(cases.cases.len(), fixtures.cases.len());

    for (case, fixture) in cases.cases.iter().zip(fixtures.cases) {
        assert_eq!(case.id, fixture.id);
        if matches!(case.id.as_str(), CSP_INVALID_HASHES | CSP_INVALID_NONCES) {
            // These cases have dedicated tests asserting both the error and the PHP output.
            continue;
        }
        let mut actual = dispatch(case);
        if case.id == XSS_ZERO {
            actual["entries"]
                .as_array_mut()
                .unwrap()
                .retain(|entry| entry[0] != "X-XSS-Protection");
            actual["headers"]
                .as_object_mut()
                .unwrap()
                .shift_remove("X-XSS-Protection");
        }
        assert_eq!(actual, fixture.out, "{}", case.id);
    }
}

#[test]
fn headers() {
    verify("headers");
}

#[test]
fn csp() {
    verify("csp");
}

#[test]
fn hsts() {
    verify("hsts");
}

#[test]
fn expect_ct() {
    verify("expect-ct");
}

#[test]
fn clear_site_data() {
    verify("clear-site-data");
}

#[test]
fn permissions_policy() {
    verify("permissions-policy");
}

#[test]
fn nonces() {
    verify("nonce-lifecycle");
}

#[test]
fn xss_zero_is_explicitly_emitted_in_rust() {
    let cases: Corpus<Case> = corpus("cases", "headers");
    let fixtures: Corpus<Fixture> = corpus("fixtures", "headers");
    let case = cases.cases.iter().find(|case| case.id == XSS_ZERO).unwrap();
    let fixture = fixtures
        .cases
        .iter()
        .find(|fixture| fixture.id == XSS_ZERO)
        .unwrap();
    assert!(fixture.out["headers"].get("X-XSS-Protection").is_none());
    assert_eq!(dispatch(case)["headers"]["X-XSS-Protection"], "0");
}

fn csp_divergence(id: &str, field: &'static str) -> (Value, Value) {
    let cases: Corpus<Case> = corpus("cases", "csp");
    let fixtures: Corpus<Fixture> = corpus("fixtures", "csp");
    let case = cases.cases.iter().find(|case| case.id == id).unwrap();
    let fixture = fixtures
        .cases
        .into_iter()
        .find(|fixture| fixture.id == id)
        .unwrap();
    let config = json!({ "csp": case.config });
    let parsed = SecureHeadersConfig::from_json_str(&config.to_string()).unwrap();
    assert!(matches!(
        ContentSecurityPolicyBuilder::new(&parsed.csp).get(),
        Err(SecureHeadersError::InvalidHeaderValue { header: CSP, field: bad }) if bad == field
    ));
    (config, fixture.out)
}

fn assert_csp_matches_php(config: Value, expected: Value) {
    let config = SecureHeadersConfig::from_json_str(&config.to_string()).unwrap();
    let csp = ContentSecurityPolicyBuilder::new(&config.csp).get().unwrap();
    assert_eq!(Value::String(csp), expected);
}

#[test]
fn csp_hashes_fail_closed_and_valid_hashes_match_php() {
    let (mut config, expected) = csp_divergence(CSP_INVALID_HASHES, "hashes");
    let hashes = config["csp"]["script-src"]["hashes"].as_object_mut().unwrap();

    // PHP skips invalid base64 and unknown algorithms, and trims surrounding spaces.
    hashes["sha256"].as_array_mut().unwrap().pop().unwrap();
    hashes.shift_remove("sha777").unwrap();
    hashes["sha384"][0] = json!(hashes["sha384"][0].as_str().unwrap().trim());
    assert_csp_matches_php(config, expected);
}

#[test]
fn csp_nonces_fail_closed_and_valid_nonces_match_php() {
    let (mut config, expected) = csp_divergence(CSP_INVALID_NONCES, "nonces");
    let nonces = config["csp"]["script-src"]["nonces"].as_array_mut().unwrap();

    // PHP skips invalid base64 and trims surrounding spaces.
    nonces.remove(0);
    nonces[1] = json!(nonces[1].as_str().unwrap().trim());
    assert_csp_matches_php(config, expected);
}

#[test]
fn corpus_includes_every_group() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance");
    let mut all_cases = 0;
    for folder in ["cases", "fixtures"] {
        let mut groups = Vec::new();
        for entry in fs::read_dir(root.join(folder)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|ext| ext == "json") {
                let group = path.file_stem().unwrap().to_str().unwrap();
                groups.push(group.to_owned());
                if folder == "cases" {
                    all_cases += corpus::<Case>(folder, group).cases.len();
                }
            }
        }
        groups.sort();
        assert_eq!(
            groups,
            [
                "clear-site-data",
                "csp",
                "expect-ct",
                "headers",
                "hsts",
                "nonce-lifecycle",
                "permissions-policy"
            ]
        );
    }
    assert_eq!(all_cases, 78);
}
