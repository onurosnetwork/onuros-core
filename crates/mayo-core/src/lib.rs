#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
extern crate std;

pub mod field;
pub mod keys;
pub mod params;

pub use field::GF16;
pub use keys::{MayoAddress, MayoKeyPair, MayoPublicKey, MayoSecretKey, MayoSignature};
pub use params::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mayo3_constants() {
        assert_eq!(MAYO3_N, 118);
        assert_eq!(MAYO3_M, 108);
        assert_eq!(MAYO3_PUBLIC_KEY_BYTES, 2986);
        assert_eq!(MAYO3_SECRET_KEY_BYTES, 32);
        assert_eq!(MAYO3_SIGNATURE_BYTES, 681);
    }

    #[test]
    fn test_mayo3_keygen_sign_verify() {
        let mut rng = rand::rng();
        let keypair = MayoKeyPair::generate(&mut rng).expect("Keygen should succeed");

        let address = keypair.public_key.address();
        assert_eq!(address.as_bytes().len(), 32);

        let message = b"Wormhole Transaction Transfer 50 ONRS to Alice";
        let signature = keypair
            .secret_key
            .sign_with_rng(&mut rng, message)
            .expect("Signing should succeed");

        assert_eq!(signature.as_bytes().len(), MAYO3_SIGNATURE_BYTES);

        // Verification must succeed for valid message
        assert!(
            keypair.public_key.verify(message, &signature),
            "Signature verification must succeed"
        );

        // Verification must fail for tampered message
        let tampered_message = b"Wormhole Transaction Transfer 5000 ONRS to Eve";
        assert!(
            !keypair.public_key.verify(tampered_message, &signature),
            "Tampered message must be rejected"
        );
    }

    #[test]
    fn test_mayo3_serialization_roundtrip() {
        let mut rng = rand::rng();
        let keypair = MayoKeyPair::generate(&mut rng).expect("Keygen should succeed");

        let pk_bytes = keypair.public_key.as_bytes();
        let decoded_pk = MayoPublicKey::from_bytes(pk_bytes).expect("PK decode should succeed");
        assert_eq!(keypair.public_key.as_bytes(), decoded_pk.as_bytes());

        let message = b"Serialization verification test";
        let signature = keypair
            .secret_key
            .sign_with_rng(&mut rng, message)
            .expect("Signing should succeed");

        let sig_bytes = signature.as_bytes();
        let decoded_sig = MayoSignature::from_bytes(sig_bytes).expect("Sig decode should succeed");
        assert_eq!(signature.as_bytes(), decoded_sig.as_bytes());

        assert!(decoded_pk.verify(message, &decoded_sig));
    }
}
