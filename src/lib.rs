#![forbid(unsafe_code)]

//! Core library for the Remote Disk Encryption Adversarial Security Testing
//! and Defense Validation Framework.

pub mod crypto_validation;
pub mod fixtures;
pub mod model;
pub mod report;

#[cfg(test)]
mod tests {
    use crate::crypto_validation::{
        aes256_xts_decrypt_sector, aes256_xts_encrypt_sector, derive_domain_separated_key,
        ProtectedSecret,
    };

    #[test]
    fn miri_safe_xts_roundtrip() {
        let mut key = [0u8; 64];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(1);
        }
        let plaintext = b"RDE-SECTOR-DATA-BLOCK-0123456789";
        let ct = aes256_xts_encrypt_sector(&key, 42, plaintext).expect("encryption should succeed");
        assert_ne!(ct.as_slice(), plaintext);
        let pt = aes256_xts_decrypt_sector(&key, 42, &ct).expect("decryption should succeed");
        assert_eq!(pt.as_slice(), plaintext);
    }

    #[test]
    fn miri_safe_zeroize_and_hkdf() {
        let k1 = derive_domain_separated_key(b"ikm-material", b"salt-1", "rde/session", 32)
            .expect("hkdf should succeed");
        let k2 = derive_domain_separated_key(b"ikm-material", b"salt-1", "rde/recovery", 32)
            .expect("hkdf should succeed");
        assert_ne!(k1.as_slice(), k2.as_slice());

        let mut secret = ProtectedSecret::new(vec![0xAA; 32]);
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        secret.explicit_wipe();
        assert!(secret.as_slice().iter().all(|&b| b == 0));
    }
}
