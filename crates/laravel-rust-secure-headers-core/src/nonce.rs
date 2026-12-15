use std::fmt;
use std::sync::{Mutex, MutexGuard};

use indexmap::IndexSet;

use crate::SecureHeadersError;
use crate::validation::{base64, header_text};

/// A target accepted by PHP `SecureHeaders::nonce` and `SecureHeaders::removeNonce`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum NonceTarget {
    /// PHP `script` target, the default. Applies to `script-src`.
    #[default]
    Script,
    /// PHP `style` target. Applies to `style-src`.
    Style,
}

/// Supplies base64 nonce values to the Rust equivalent of PHP `SecureHeaders::nonce`.
pub trait NonceGenerator: Send + Sync {
    /// Generate a nonce. The store validates it before adding it to CSP.
    fn generate(&self) -> Result<String, SecureHeadersError>;
}

/// The OS-backed equivalent of PHP `SecureHeaders::nonce`, using 128 bits of entropy.
#[derive(Debug, Clone, Copy, Default)]
pub struct CsprngNonceGenerator;

impl NonceGenerator for CsprngNonceGenerator {
    fn generate(&self) -> Result<String, SecureHeadersError> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(SecureHeadersError::Random)?;
        Ok(encode_nonce(bytes))
    }
}

/// A closure-backed nonce generator for exercising the equivalent of PHP `SecureHeaders::nonce` in tests.
pub struct FnNonceGenerator<F>(F);

impl<F> FnNonceGenerator<F>
where
    F: Fn() -> Result<String, SecureHeadersError> + Send + Sync,
{
    /// Wrap a closure, for example `FnNonceGenerator::new(|| Ok("dGVzdA==".into()))`.
    pub fn new(generate: F) -> Self {
        Self(generate)
    }
}

impl<F> NonceGenerator for FnNonceGenerator<F>
where
    F: Fn() -> Result<String, SecureHeadersError> + Send + Sync,
{
    fn generate(&self) -> Result<String, SecureHeadersError> {
        (self.0)()
    }
}

/// A deterministic test generator for the equivalent of PHP `SecureHeaders::nonce`.
#[derive(Debug, Clone)]
pub struct FixedNonceGenerator(String);

impl FixedNonceGenerator {
    /// Return the same value every time, for example `FixedNonceGenerator::new("dGVzdA==")`.
    pub fn new(nonce: impl Into<String>) -> Self {
        Self(nonce.into())
    }
}

impl NonceGenerator for FixedNonceGenerator {
    fn generate(&self) -> Result<String, SecureHeadersError> {
        Ok(self.0.clone())
    }
}

/// Request-scoped equivalent of the nonce storage in PHP `SecureHeaders`.
///
/// Give each request its own store. Dropping it releases all of its nonces.
///
/// ```
/// use laravel_rust_secure_headers_core::{NonceStore, NonceTarget};
///
/// let request = NonceStore::default();
/// let nonce = request.generate(NonceTarget::Script)?;
/// assert_eq!(request.nonces(NonceTarget::Script), [nonce]);
/// # Ok::<(), laravel_rust_secure_headers_core::SecureHeadersError>(())
/// ```
pub struct NonceStore {
    generator: Box<dyn NonceGenerator>,
    values: Mutex<[IndexSet<String>; 2]>,
}

impl fmt::Debug for NonceStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("NonceStore").finish_non_exhaustive()
    }
}

impl Default for NonceStore {
    fn default() -> Self {
        Self::new(CsprngNonceGenerator)
    }
}

impl NonceStore {
    /// Create a request store with a generator for the PHP `SecureHeaders::nonce` equivalent.
    pub fn new(generator: impl NonceGenerator + 'static) -> Self {
        Self {
            generator: Box::new(generator),
            values: Mutex::default(),
        }
    }

    /// Generate and store a nonce, like PHP `SecureHeaders::nonce`.
    pub fn generate(&self, target: NonceTarget) -> Result<String, SecureHeadersError> {
        let nonce = self.generator.generate()?;
        self.add(target, &nonce)?;
        Ok(nonce)
    }

    /// Register a caller-supplied value for PHP's nonce storage, preserving first insertion order.
    pub fn add(&self, target: NonceTarget, nonce: impl AsRef<str>) -> Result<(), SecureHeadersError> {
        let nonce = nonce.as_ref();
        header_text("Content-Security-Policy", "nonces", nonce)?;
        if !base64(nonce) {
            return Err(SecureHeadersError::InvalidNonce);
        }
        self.lock()[index(target)].insert(nonce.into());
        Ok(())
    }

    /// Remove one value, a target's values, or all values, like PHP `SecureHeaders::removeNonce`.
    ///
    /// A missing target clears both targets regardless of the nonce argument.
    pub fn remove(&self, target: Option<NonceTarget>, nonce: Option<&str>) {
        let mut values = self.lock();
        match (target, nonce) {
            (Some(target), Some(nonce)) => {
                values[index(target)].shift_remove(nonce);
            }
            (Some(target), None) => values[index(target)].clear(),
            (None, _) => values.iter_mut().for_each(IndexSet::clear),
        }
    }

    /// Return the nonce values associated with a PHP `script` or `style` target.
    pub fn nonces(&self, target: NonceTarget) -> Vec<String> {
        self.lock()[index(target)].iter().cloned().collect()
    }

    /// Clear both targets, equivalent to PHP `SecureHeaders::removeNonce()`.
    pub fn clear(&self) {
        self.remove(None, None);
    }

    pub(crate) fn snapshot(&self) -> [Vec<String>; 2] {
        let values = self.lock();
        [
            values[0].iter().cloned().collect(),
            values[1].iter().cloned().collect(),
        ]
    }

    fn lock(&self) -> MutexGuard<'_, [IndexSet<String>; 2]> {
        self.values
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn index(target: NonceTarget) -> usize {
    match target {
        NonceTarget::Script => 0,
        NonceTarget::Style => 1,
    }
}

fn encode_nonce(bytes: [u8; 16]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut encoded = String::with_capacity(24);
    let (groups, _) = bytes.as_chunks::<3>();
    for &[first, second, third] in groups {
        encoded.push(char::from(ALPHABET[usize::from(first >> 2)]));
        encoded.push(char::from(
            ALPHABET[usize::from(((first & 3) << 4) | (second >> 4))],
        ));
        encoded.push(char::from(
            ALPHABET[usize::from(((second & 15) << 2) | (third >> 6))],
        ));
        encoded.push(char::from(ALPHABET[usize::from(third & 63)]));
    }
    // Sixteen bytes always leave one byte after the complete groups.
    let last = bytes[15];
    encoded.push(char::from(ALPHABET[usize::from(last >> 2)]));
    encoded.push(char::from(ALPHABET[usize::from((last & 3) << 4)]));
    encoded.push_str("==");
    encoded
}

#[cfg(test)]
mod tests {
    use super::encode_nonce;

    #[test]
    fn encodes_all_sixteen_bytes_as_standard_base64() {
        assert_eq!(encode_nonce(*b"0123456789ABCDEF"), "MDEyMzQ1Njc4OUFCQ0RFRg==");
        assert_eq!(encode_nonce([255; 16]), "/////////////////////w==");
    }
}
