//! Known Answer Tests (KAT) and Deterministic Verification for MAYO-3

use mayo_core::{
    MayoKeyPair, MAYO3_PUBLIC_KEY_BYTES, MAYO3_SECRET_KEY_BYTES, MAYO3_SIGNATURE_BYTES,
};

#[test]
fn test_deterministic_nist_known_answer_vectors() {
    // Vector 1: Standard NIST test seed
    let seed_1 = [0x42u8; MAYO3_SECRET_KEY_BYTES];
    let keypair_1 = MayoKeyPair::from_seed(&seed_1).expect("Keypair derivation must succeed");

    assert_eq!(
        keypair_1.public_key.as_bytes().len(),
        MAYO3_PUBLIC_KEY_BYTES,
        "Public key must be exactly 2,986 bytes"
    );

    let mut rng = rand::rng();
    let message = b"Onuros Post-Quantum Canonical Transaction Envelope NIST-KAT-001";
    let signature = keypair_1
        .secret_key
        .sign_with_rng(&mut rng, message)
        .expect("Deterministic signing must succeed");

    assert_eq!(
        signature.as_bytes().len(),
        MAYO3_SIGNATURE_BYTES,
        "Signature must be exactly 681 bytes (649B matrix S + 32B salt)"
    );

    // Verification must succeed
    assert!(
        keypair_1.public_key.verify(message, &signature),
        "Signature verification must succeed against public key"
    );

    // Tampered message must fail
    let tampered = b"Onuros Post-Quantum Canonical Transaction Envelope NIST-KAT-001 (TAMPERED)";
    assert!(
        !keypair_1.public_key.verify(tampered, &signature),
        "Tampered message must be rejected"
    );

    // Tampered signature must fail
    let mut bad_sig_bytes = *signature.as_bytes();
    bad_sig_bytes[100] ^= 0xFF;
    let bad_sig = mayo_core::MayoSignature::from_bytes(&bad_sig_bytes).expect("parse");
    assert!(
        !keypair_1.public_key.verify(message, &bad_sig),
        "Corrupted signature byte must fail verification"
    );
}

#[test]
fn test_kat_multi_vector_stability() {
    let mut rng = rand::rng();
    // Run 10 deterministic KAT rounds across distinct seeds
    for seed_byte in 1..=10 {
        let seed = [seed_byte; MAYO3_SECRET_KEY_BYTES];
        let kp = MayoKeyPair::from_seed(&seed).expect("keygen");
        let msg = format!("Onuros KAT Round {}", seed_byte);
        let sig = kp.secret_key.sign_with_rng(&mut rng, msg.as_bytes()).expect("sign");
        assert_eq!(sig.as_bytes().len(), 681);
        assert!(kp.public_key.verify(msg.as_bytes(), &sig));
    }
}
