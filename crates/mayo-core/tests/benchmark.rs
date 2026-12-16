use mayo_core::{MayoKeyPair, MAYO3_PUBLIC_KEY_BYTES, MAYO3_SIGNATURE_BYTES};
use std::time::Instant;

#[test]
fn bench_mayo3_performance() {
    let mut rng = rand::rng();
    let iters = 20;

    println!("\n=== MAYO-3 Benchmark ({} iterations) ===", iters);

    // 1. KeyGen Benchmark
    let start_kg = Instant::now();
    let mut keypair = None;
    for _ in 0..iters {
        keypair = Some(MayoKeyPair::generate(&mut rng).expect("keygen failed"));
    }
    let elapsed_kg = start_kg.elapsed();
    let avg_kg_ms = (elapsed_kg.as_secs_f64() * 1000.0) / (iters as f64);
    println!("MAYO-3 KeyGen: {:.3} ms / op", avg_kg_ms);

    let keypair = keypair.unwrap();
    let message = b"Benchmarking Wormhole Transfer Transaction using MAYO-3 signature";

    // 2. Sign Benchmark
    let start_sign = Instant::now();
    let mut sig = None;
    for _ in 0..iters {
        sig = Some(
            keypair
                .secret_key
                .sign_with_rng(&mut rng, message)
                .expect("signing failed"),
        );
    }
    let elapsed_sign = start_sign.elapsed();
    let avg_sign_ms = (elapsed_sign.as_secs_f64() * 1000.0) / (iters as f64);
    println!("MAYO-3 Sign:   {:.3} ms / op", avg_sign_ms);

    let sig = sig.unwrap();

    // 3. Verify Benchmark
    let start_verify = Instant::now();
    for _ in 0..iters {
        let valid = keypair.public_key.verify(message, &sig);
        assert!(valid);
    }
    let elapsed_verify = start_verify.elapsed();
    let avg_verify_ms = (elapsed_verify.as_secs_f64() * 1000.0) / (iters as f64);
    println!("MAYO-3 Verify: {:.3} ms / op", avg_verify_ms);

    println!("Public Key size: {} bytes", MAYO3_PUBLIC_KEY_BYTES);
    println!("Signature size:  {} bytes", MAYO3_SIGNATURE_BYTES);
    println!("Address size:    32 bytes");
    println!("========================================\n");
}
