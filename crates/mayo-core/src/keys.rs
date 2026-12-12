//! High-level typed MAYO-3 KeyPair, SigningKey, VerifyingKey, and Address wrappers.

use crate::params::{
    MAYO3_ADDRESS_BYTES, MAYO3_PUBLIC_KEY_BYTES, MAYO3_SECRET_KEY_BYTES, MAYO3_SIGNATURE_BYTES,
};
use core::convert::TryFrom;
use pq_mayo::{
    KeyPair as RawKeyPair, Mayo3, Signature as RawSignature, SigningKey as RawSigningKey,
    VerifyingKey as RawVerifyingKey,
};
use rand::{CryptoRng, Rng, RngExt};
use signature::Verifier;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A 32-byte Onuros account address derived from a MAYO-3 public key.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Zeroize)]
pub struct MayoAddress(pub [u8; MAYO3_ADDRESS_BYTES]);

impl core::fmt::Debug for MayoAddress {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MayoAddress({})", hex::encode(self.0))
    }
}

impl core::fmt::Display for MayoAddress {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "onrs_m3_{}", hex::encode(&self.0[..8]))
    }
}

impl MayoAddress {
    /// Derives the 32-byte account address as BLAKE3(public_key_bytes)
    pub fn from_public_key_bytes(pk_bytes: &[u8; MAYO3_PUBLIC_KEY_BYTES]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ONRS_MAYO3_ADDR_V1");
        hasher.update(pk_bytes);
        let hash = hasher.finalize();
        Self(*hash.as_bytes())
    }

    pub fn as_bytes(&self) -> &[u8; MAYO3_ADDRESS_BYTES] {
        &self.0
    }
}

/// MAYO-3 Verifying Key (Public Key)
#[derive(Clone, PartialEq, Eq)]
pub struct MayoPublicKey {
    inner: RawVerifyingKey<Mayo3>,
    bytes: [u8; MAYO3_PUBLIC_KEY_BYTES],
}

impl MayoPublicKey {
    pub fn from_bytes(bytes: &[u8; MAYO3_PUBLIC_KEY_BYTES]) -> Result<Self, &'static str> {
        let inner = RawVerifyingKey::<Mayo3>::try_from(bytes.as_slice())
            .map_err(|_| "Failed to decode MAYO-3 verifying key")?;
        Ok(Self {
            inner,
            bytes: *bytes,
        })
    }

    pub fn as_bytes(&self) -> &[u8; MAYO3_PUBLIC_KEY_BYTES] {
        &self.bytes
    }

    pub fn address(&self) -> MayoAddress {
        MayoAddress::from_public_key_bytes(&self.bytes)
    }

    /// Verifies a MAYO-3 signature over a message.
    pub fn verify(&self, message: &[u8], signature: &MayoSignature) -> bool {
        self.inner.verify(message, &signature.inner).is_ok()
    }
}

/// MAYO-3 Signing Key (Secret Key)
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MayoSecretKey {
    #[zeroize(skip)]
    inner: RawSigningKey<Mayo3>,
    seed: [u8; MAYO3_SECRET_KEY_BYTES],
}

impl MayoSecretKey {
    pub fn from_seed(seed: &[u8; MAYO3_SECRET_KEY_BYTES]) -> Result<Self, &'static str> {
        let raw_pair = RawKeyPair::<Mayo3>::from_seed(seed)
            .map_err(|_| "Failed to derive signing key from seed")?;
        Ok(Self {
            inner: raw_pair.signing_key().clone(),
            seed: *seed,
        })
    }

    pub fn seed(&self) -> &[u8; MAYO3_SECRET_KEY_BYTES] {
        &self.seed
    }

    /// Signs a message using MAYO-3 with a crypto RNG for salt generation.
    pub fn sign_with_rng<R: CryptoRng>(
        &self,
        rng: &mut R,
        message: &[u8],
    ) -> Result<MayoSignature, &'static str> {
        let raw_sig = self
            .inner
            .sign_with_rng(rng, message)
            .map_err(|_| "MAYO-3 signing failed")?;
        let mut sig_bytes = [0u8; MAYO3_SIGNATURE_BYTES];
        let slice: &[u8] = raw_sig.as_ref();
        if slice.len() != MAYO3_SIGNATURE_BYTES {
            return Err("Unexpected signature byte length from MAYO-3 core");
        }
        sig_bytes.copy_from_slice(slice);
        Ok(MayoSignature {
            inner: raw_sig,
            bytes: sig_bytes,
        })
    }
}

/// MAYO-3 Signature (681 bytes)
#[derive(Clone, PartialEq, Eq)]
pub struct MayoSignature {
    inner: RawSignature<Mayo3>,
    bytes: [u8; MAYO3_SIGNATURE_BYTES],
}

impl MayoSignature {
    pub fn from_bytes(bytes: &[u8; MAYO3_SIGNATURE_BYTES]) -> Result<Self, &'static str> {
        let inner = RawSignature::<Mayo3>::try_from(bytes.as_slice())
            .map_err(|_| "Failed to decode MAYO-3 signature")?;
        Ok(Self {
            inner,
            bytes: *bytes,
        })
    }

    pub fn as_bytes(&self) -> &[u8; MAYO3_SIGNATURE_BYTES] {
        &self.bytes
    }
}

/// Complete MAYO-3 KeyPair
pub struct MayoKeyPair {
    pub public_key: MayoPublicKey,
    pub secret_key: MayoSecretKey,
}

impl MayoKeyPair {
    /// Generates a new keypair from an explicit 32-byte seed
    pub fn from_seed(seed: &[u8; MAYO3_SECRET_KEY_BYTES]) -> Result<Self, &'static str> {
        let raw_pair = RawKeyPair::<Mayo3>::from_seed(seed)
            .map_err(|_| "Failed to generate MAYO-3 keypair from seed")?;
        let mut pk_bytes = [0u8; MAYO3_PUBLIC_KEY_BYTES];
        let slice: &[u8] = raw_pair.verifying_key().as_ref();
        if slice.len() != MAYO3_PUBLIC_KEY_BYTES {
            return Err("Unexpected public key byte length from MAYO-3 core");
        }
        pk_bytes.copy_from_slice(slice);

        let public_key = MayoPublicKey {
            inner: raw_pair.verifying_key().clone(),
            bytes: pk_bytes,
        };
        let secret_key = MayoSecretKey {
            inner: raw_pair.signing_key().clone(),
            seed: *seed,
        };
        Ok(Self {
            public_key,
            secret_key,
        })
    }

    /// Generates a fresh random keypair using the provided RNG
    pub fn generate<R: CryptoRng + Rng>(rng: &mut R) -> Result<Self, &'static str> {
        let mut seed = [0u8; MAYO3_SECRET_KEY_BYTES];
        rng.fill(&mut seed);
        Self::from_seed(&seed)
    }
}
