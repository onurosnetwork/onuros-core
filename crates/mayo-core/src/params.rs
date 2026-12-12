//! MAYO-3 NIST Level 3 Parameter Definitions

/// Number of variables (n = v + o)
pub const MAYO3_N: usize = 118;

/// Number of quadratic equations (m)
pub const MAYO3_M: usize = 108;

/// Dimension of the oil subspace (o)
pub const MAYO3_O: usize = 10;

/// Dimension of the vinegar subspace (v = n - o)
pub const MAYO3_V: usize = 108;

/// Whipping parameter (k)
pub const MAYO3_K: usize = 11;

/// Finite field cardinality (q = 16, GF(2^4))
pub const MAYO3_Q: usize = 16;

/// Compact Public Key size in bytes (16B seed + 2970B P3)
pub const MAYO3_PUBLIC_KEY_BYTES: usize = 2_986;

/// Compact Secret Key size in bytes (seed)
pub const MAYO3_SECRET_KEY_BYTES: usize = 32;

/// Signature size in bytes (649B matrix S + 32B salt)
pub const MAYO3_SIGNATURE_BYTES: usize = 681;

/// Salt size in bytes
pub const MAYO3_SALT_BYTES: usize = 32;

/// Address size in bytes (BLAKE3 hash of public key)
pub const MAYO3_ADDRESS_BYTES: usize = 32;

/// Number of nibbles in signature matrix S (n * k = 118 * 11)
pub const MAYO3_SIGNATURE_NIBBLES: usize = MAYO3_N * MAYO3_K;

/// Tail coefficients of the whipping reduction polynomial f(X)
pub const MAYO3_F_TAIL: [u8; 4] = [8, 0, 1, 7];
