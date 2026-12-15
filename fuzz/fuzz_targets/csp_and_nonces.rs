#![no_main]

use laravel_rust_secure_headers_core::{
    ContentSecurityPolicyBuilder, NonceStore, NonceTarget, SecureHeaders, SecureHeadersConfig,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };

    let store = NonceStore::default();
    if store.add(NonceTarget::Script, input).is_ok() {
        for nonce in store.nonces(NonceTarget::Script) {
            assert!(!nonce.is_empty());
            assert!(!nonce.bytes().any(|b| b <= 0x20 || b == 0x7f));
        }
    }

    if let Ok(config) = SecureHeadersConfig::from_json_str(input) {
        if let Ok(csp) = ContentSecurityPolicyBuilder::new(&config.csp)
            .with_nonces(&store)
            .get()
        {
            assert!(
                !csp.bytes().any(|b| b < 0x20 || b == 0x7f),
                "control byte in CSP header"
            );
        }
        let _ = SecureHeaders::new(config).headers_with_nonces(&store);
    }
});
