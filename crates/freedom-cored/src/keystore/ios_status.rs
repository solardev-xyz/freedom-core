//! What the iOS Keychain's status codes mean (design 0019, "The backend"),
//! apart from the calls, so that it is tested on every OS.

use fc_keystore::KeyStoreError;

use super::{DUPLICATE, backend, unavailable};

// Security/SecBase.h.
const ERR_SEC_USER_CANCELED: i32 = -128;
const ERR_SEC_NOT_AVAILABLE: i32 = -25291;
const ERR_SEC_AUTH_FAILED: i32 = -25293;
const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;

/// The error for an `OSStatus`. Only `NotFound` says that the key is gone;
/// every other one may be over in a minute, and nothing is replaced or
/// removed because of it.
pub fn error(status: i32) -> KeyStoreError {
    match status {
        ERR_SEC_ITEM_NOT_FOUND => KeyStoreError::NotFound,
        ERR_SEC_USER_CANCELED => KeyStoreError::Cancelled,
        ERR_SEC_AUTH_FAILED => KeyStoreError::Denied,
        // The phone is locked, or nothing can be shown.
        ERR_SEC_INTERACTION_NOT_ALLOWED => unavailable("locked"),
        ERR_SEC_NOT_AVAILABLE => unavailable("no_keychain"),
        ERR_SEC_DUPLICATE_ITEM => backend(DUPLICATE),
        _ => backend("status"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_missing_item_is_a_key_that_is_gone() {
        assert_eq!(error(-25300), KeyStoreError::NotFound);
        for (status, expected) in [
            (-128, KeyStoreError::Cancelled),
            (-25293, KeyStoreError::Denied),
            (-25308, unavailable("locked")),
            (-25291, unavailable("no_keychain")),
            (-25299, backend(DUPLICATE)),
            // errSecMissingEntitlement: a program without an app.
            (-34018, backend("status")),
            // errSecParam, errSecDecode.
            (-50, backend("status")),
            (-26275, backend("status")),
        ] {
            let error = error(status);
            assert_eq!(error, expected, "{status}");
            assert!(!matches!(
                error,
                KeyStoreError::NotFound | KeyStoreError::Invalidated
            ));
            // None is remembered for the rest of a start.
            assert_eq!(super::super::definitive(&error), None, "{status}");
        }
    }
}
