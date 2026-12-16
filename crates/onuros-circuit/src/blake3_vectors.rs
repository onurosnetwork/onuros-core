//! Independent regression vectors for the native BLAKE3 implementation.
//!
//! These tests validate the host hash primitive and its chunk/tree boundary
//! behavior. They do NOT prove that BLAKE3 is constrained inside a STARK AIR.

#[cfg(test)]
mod tests {
    const KEY: &[u8; 32] = b"whats the Elvish word for friend";
    const DERIVE_CONTEXT: &str = "BLAKE3 2019-12-27 16:29:52 test vectors context";

    fn input(len: usize) -> std::vec::Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
        assert_eq!(hex.len(), N * 2);
        let mut out = [0u8; N];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn official_blake3_hash_vectors_cover_chunk_and_tree_boundaries() {
        // Official BLAKE3 test vectors: input bytes repeat 0..=250.
        // Includes empty, exact-block, chunk-edge, and multi-chunk inputs.
        let cases: &[(usize, &str)] = &[
            (
                0,
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            ),
            (
                64,
                "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
            ),
            (
                1024,
                "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
            ),
            (
                1025,
                "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
            ),
            (
                2049,
                "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
            ),
            (
                4096,
                "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969",
            ),
        ];

        for (len, expected) in cases {
            let digest = blake3::hash(&input(*len));
            assert_eq!(
                digest.as_bytes(),
                &decode_hex::<32>(expected),
                "input length {len}"
            );
        }
    }

    #[test]
    fn official_keyed_and_derive_key_vectors_are_distinct_and_stable() {
        let empty = input(0);

        let keyed = blake3::keyed_hash(KEY, &empty);
        assert_eq!(
            keyed.as_bytes(),
            &decode_hex::<32>("92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26")
        );

        let mut derive = blake3::Hasher::new_derive_key(DERIVE_CONTEXT);
        derive.update(&empty);
        assert_eq!(
            derive.finalize().as_bytes(),
            &decode_hex::<32>("2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d")
        );

        assert_ne!(keyed.as_bytes(), blake3::hash(&empty).as_bytes());
    }
}
