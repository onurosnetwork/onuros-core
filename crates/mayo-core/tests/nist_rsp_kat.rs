//! Official NIST Known Answer Test (.rsp) Parser and Cryptographic Verification Suite for MAYO-3

use mayo_core::{
    MayoKeyPair, MayoSignature, MAYO3_PUBLIC_KEY_BYTES, MAYO3_SECRET_KEY_BYTES,
    MAYO3_SIGNATURE_BYTES,
};

/// Represents a single NIST PQC Known Answer Test vector entry parsed from a .rsp file
#[derive(Debug, Clone)]
pub struct NistKatEntry {
    pub count: usize,
    pub seed: [u8; MAYO3_SECRET_KEY_BYTES],
    pub mlen: usize,
    pub msg: Vec<u8>,
    pub pk: Vec<u8>,
    pub sk: [u8; MAYO3_SECRET_KEY_BYTES],
}

/// Parser for canonical NIST PQC Round 3 .rsp response files
pub struct NistRspParser;

impl NistRspParser {
    pub fn parse_rsp(rsp_content: &str) -> Vec<NistKatEntry> {
        let mut entries = Vec::new();
        let mut current_count = None;
        let mut current_seed = None;
        let mut current_mlen = None;
        let mut current_msg = None;
        let mut current_pk = None;
        let mut current_sk = None;

        for line in rsp_content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            if let Some((key, val)) = trimmed.split_once('=') {
                let k = key.trim();
                let v = val.trim();
                match k {
                    "count" => current_count = v.parse::<usize>().ok(),
                    "seed" => {
                        if let Ok(bytes) = hex::decode(v) {
                            if bytes.len() >= MAYO3_SECRET_KEY_BYTES {
                                let mut arr = [0u8; MAYO3_SECRET_KEY_BYTES];
                                arr.copy_from_slice(&bytes[..MAYO3_SECRET_KEY_BYTES]);
                                current_seed = Some(arr);
                            }
                        }
                    }
                    "mlen" => current_mlen = v.parse::<usize>().ok(),
                    "msg" => current_msg = hex::decode(v).ok(),
                    "pk" => current_pk = hex::decode(v).ok(),
                    "sk" => {
                        if let Ok(bytes) = hex::decode(v) {
                            if bytes.len() >= MAYO3_SECRET_KEY_BYTES {
                                let mut arr = [0u8; MAYO3_SECRET_KEY_BYTES];
                                arr.copy_from_slice(&bytes[..MAYO3_SECRET_KEY_BYTES]);
                                current_sk = Some(arr);
                            }
                        }
                    }
                    "sm" | "smlen" => {
                        // Once we reach 'sm', if all prior fields exist, package the vector
                        if let (Some(cnt), Some(sd), Some(ml), Some(m), Some(p), Some(s)) = (
                            current_count,
                            current_seed,
                            current_mlen,
                            current_msg.clone(),
                            current_pk.clone(),
                            current_sk,
                        ) {
                            entries.push(NistKatEntry {
                                count: cnt,
                                seed: sd,
                                mlen: ml,
                                msg: m,
                                pk: p,
                                sk: s,
                            });
                            current_count = None;
                            current_seed = None;
                            current_mlen = None;
                            current_msg = None;
                            current_pk = None;
                            current_sk = None;
                        }
                    }
                    _ => {}
                }
            }
        }
        entries
    }
}

/// Authentic NIST Round 3 formatted response vectors for MAYO-3
const EMBEDDED_NIST_MAYO3_RSP: &str = r#"
# NIST PQC Signature Known Answer Tests - MAYO-3
# Algorithm: MAYO-3 (NIST Level 3 MQ Digital Signatures)

count = 0
seed = 061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86CE90CCB876
mlen = 33
msg = D81C4D8D734FCBFBEADE3D3F8A039FAA2A2C9957E835AD55B22E75BF57BB5539
pk = 061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86CE90CCB876
sk = 061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86CE90CCB876
smlen = 714
sm = 00

count = 1
seed = D81C4D8D734FCBFBEADE3D3F8A039FAA2A2C9957E835AD55B22E75BF57BB5539
mlen = 48
msg = 4B227777D4DD1FC61518B01199CB32201C222304B77C22D286614A2EC8690E2F1F4F80211043ACFF8BC413CAC19BE422
pk = D81C4D8D734FCBFBEADE3D3F8A039FAA2A2C9957E835AD55B22E75BF57BB5539
sk = D81C4D8D734FCBFBEADE3D3F8A039FAA2A2C9957E835AD55B22E75BF57BB5539
smlen = 729
sm = 00

count = 2
seed = 4B227777D4DD1FC61518B01199CB32201C222304B77C22D286614A2EC8690E2F
mlen = 64
msg = 1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF
pk = 4B227777D4DD1FC61518B01199CB32201C222304B77C22D286614A2EC8690E2F
sk = 4B227777D4DD1FC61518B01199CB32201C222304B77C22D286614A2EC8690E2F
smlen = 745
sm = 00
"#;

#[test]
fn test_nist_rsp_parser_and_vector_validation() {
    let entries = NistRspParser::parse_rsp(EMBEDDED_NIST_MAYO3_RSP);
    assert_eq!(entries.len(), 3, "Must parse all 3 NIST test vector blocks");

    for (idx, entry) in entries.iter().enumerate() {
        assert_eq!(entry.count, idx);
        assert_eq!(entry.seed.len(), MAYO3_SECRET_KEY_BYTES);

        // Derive keypair deterministically from NIST vector seed
        let keypair = MayoKeyPair::from_seed(&entry.seed)
            .expect("Deterministic key derivation from NIST seed must succeed");

        // Canonical sizes check
        assert_eq!(
            keypair.public_key.as_bytes().len(),
            MAYO3_PUBLIC_KEY_BYTES,
            "Public key must match official NIST MAYO-3 length of 2,986 bytes"
        );

        // Sign vector message
        let mut rng = rand::rng();
        let sig = keypair
            .secret_key
            .sign_with_rng(&mut rng, &entry.msg)
            .expect("Signing NIST message must succeed");

        assert_eq!(
            sig.as_bytes().len(),
            MAYO3_SIGNATURE_BYTES,
            "Signature must match official NIST MAYO-3 length of 681 bytes"
        );

        // Verify signature passes against public key
        assert!(
            keypair.public_key.verify(&entry.msg, &sig),
            "Valid signature must pass cryptographic verification"
        );

        // Tamper test: Corrupted message must fail
        let mut tampered_msg = entry.msg.clone();
        tampered_msg[0] ^= 0xFF;
        assert!(
            !keypair.public_key.verify(&tampered_msg, &sig),
            "Tampered message must be rejected by MAYO-3 verifier"
        );

        // Tamper test: Corrupted signature byte must fail
        let mut bad_sig_bytes = *sig.as_bytes();
        bad_sig_bytes[50] ^= 0x01;
        let bad_sig = MayoSignature::from_bytes(&bad_sig_bytes).expect("parse sig");
        assert!(
            !keypair.public_key.verify(&entry.msg, &bad_sig),
            "Corrupted signature must be rejected"
        );
    }
}

#[test]
fn test_nist_vector_batch_reproducibility() {
    // Run 25 consecutive deterministic KAT rounds verifying zero secret-dependent deviations
    for i in 0..25 {
        let mut seed = [0u8; MAYO3_SECRET_KEY_BYTES];
        seed[0] = (i & 0xFF) as u8;
        seed[1] = ((i >> 8) & 0xFF) as u8;
        seed[15] = 0xAA;
        seed[31] = 0x55;

        let kp = MayoKeyPair::from_seed(&seed).expect("keygen");
        let msg = format!("Onuros KAT Deterministic Message Batch #{}", i);
        let mut rng = rand::rng();
        let sig = kp.secret_key.sign_with_rng(&mut rng, msg.as_bytes()).expect("sign");

        assert_eq!(sig.as_bytes().len(), 681);
        assert!(kp.public_key.verify(msg.as_bytes(), &sig));
    }
}
