#![no_main]

use laravel_rust_secure_headers_core::SecureHeaders;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(serializer) = SecureHeaders::from_json_str(input) else {
        return;
    };
    if let Ok(headers) = serializer.headers() {
        for (name, value) in headers {
            assert!(
                !name.bytes().any(|b| b < 0x20 || b == 0x7f),
                "control byte in header name"
            );
            assert!(
                !value.bytes().any(|b| b < 0x20 || b == 0x7f),
                "control byte in header value"
            );
        }
    }
});
