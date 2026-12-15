#![no_main]

use std::{collections::HashSet, fmt};

use laravel_rust_secure_headers_core::SecureHeaders;
use libfuzzer_sys::fuzz_target;
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, SeqAccess, Visitor},
};

// Check the serialized object directly because a serde_json::Value discards duplicate keys.
struct UniqueKeys;

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueKeys)
    }
}

impl<'de> Visitor<'de> for UniqueKeys {
    type Value = Self;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON without duplicate keys")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self, M::Error> {
        let mut keys = HashSet::new();
        while let Some((key, _)) = map.next_entry::<String, Self>()? {
            assert!(keys.insert(key), "duplicate NEL JSON key");
        }
        Ok(self)
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self, S::Error> {
        while seq.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(serializer) = SecureHeaders::from_json_str(input) else {
        return;
    };
    if let Ok(headers) = serializer.headers() {
        for (name, value) in headers {
            assert!(!name.bytes().any(|byte| byte.is_ascii_control()));
            assert!(!value.bytes().any(|byte| byte.is_ascii_control()));
            match name.as_str() {
                "Content-Security-Policy" | "Content-Security-Policy-Report-Only" | "Reporting-Endpoints" => {
                    assert!(value.is_ascii(), "non-ASCII bytes in {name}");
                }
                "NEL" => {
                    serde_json::from_str::<UniqueKeys>(&value).expect("NEL must be valid JSON");
                }
                _ => {}
            }
        }
    }
});
