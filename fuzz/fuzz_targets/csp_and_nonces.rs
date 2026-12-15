#![no_main]

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use laravel_rust_secure_headers_core::{
    ContentSecurityPolicyBuilder, NonceStore, NonceTarget, SecureHeaders, SecureHeadersConfig,
    SecureHeadersError,
};
use libfuzzer_sys::fuzz_target;

fn canonical(value: &str) -> bool {
    !value.is_empty() && (STANDARD.decode(value).is_ok() || STANDARD_NO_PAD.decode(value).is_ok())
}

fn check_csp(value: &str) {
    assert!(value.is_ascii());
    assert!(!value.bytes().any(|byte| byte.is_ascii_control()));
    for section in value.split("; ") {
        let mut tokens = section.split_ascii_whitespace();
        if matches!(tokens.next(), Some("report-to" | "report-uri")) {
            continue;
        }
        for nonce in tokens.filter_map(|token| token.strip_prefix("'nonce-")?.strip_suffix('\'')) {
            assert!(canonical(nonce));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let (nonce, json) = input.split_once('\0').unwrap_or((input, input));

    let store = NonceStore::default();
    assert_eq!(store.add(NonceTarget::Script, nonce).is_ok(), canonical(nonce));

    if let Ok(config) = SecureHeadersConfig::from_json_str(json) {
        let invalid_credentials = config.csp.directives.values().any(|directive| {
            directive.nonces.iter().any(|nonce| !canonical(nonce))
                || directive.hashes.iter().any(|(algorithm, hashes)| {
                    !matches!(algorithm.as_str(), "sha256" | "sha384" | "sha512")
                        || hashes.iter().any(|hash| !canonical(hash))
                })
        });
        let result = ContentSecurityPolicyBuilder::new(&config.csp)
            .with_nonces(&store)
            .get();
        let header = if config.csp.report_only {
            "Content-Security-Policy-Report-Only"
        } else {
            "Content-Security-Policy"
        };
        let enabled = config.csp.enable;
        let headers = SecureHeaders::new(config).headers_with_nonces(&store);
        if invalid_credentials {
            assert!(matches!(
                result,
                Err(SecureHeadersError::InvalidHeaderValue { .. })
            ));
        }
        if result.is_err() {
            assert!(matches!(
                headers,
                Err(SecureHeadersError::InvalidHeaderValue { .. })
            ));
        }
        if let Ok(csp) = result {
            check_csp(&csp);
            if let Ok(headers) = headers {
                assert_eq!(
                    headers.get(header).map(String::as_str),
                    (enabled && !csp.is_empty()).then_some(csp.as_str()),
                );
            }
        }
    }
});
