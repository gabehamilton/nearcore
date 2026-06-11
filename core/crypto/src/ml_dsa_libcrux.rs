//! Second ML-DSA-65 backend, implemented with the formally verified libcrux
//! crate (Cryspen).
//!
//! The production backend for [`KeyType::MLDSA65`](crate::KeyType::MLDSA65) is
//! aws-lc-rs (see the `signature` module). This module provides a *parallel*
//! implementation from libcrux, whose ML-DSA primitive carries a hax->F*
//! verification of the algorithm itself. We inherit that proof; we do not
//! re-verify the algorithm here, and we deliberately do not reuse any other
//! project's proof artifacts (e.g. Apple corecrypto) - those prove a different
//! codebase and do not compose with libcrux's Rust.
//!
//! Why have two backends at all:
//!
//! * **Differential testing.** Two independent FIPS 204 implementations must
//!   agree. The tests below cross-check libcrux against aws-lc-rs on key
//!   generation (byte-for-byte, since FIPS 204 keygen from a seed is fully
//!   determined) and on sign/verify interoperability. Any divergence in the
//!   *acceptance rule* between two implementations is exactly the
//!   verification-consistency hazard that lets nodes disagree on signature
//!   validity, so surfacing it here is the point.
//! * **Optionality.** Keeping a verified backend compiled and tested lets a
//!   future protocol change switch the active backend with evidence in hand.
//!
//! This module changes no runtime behavior: it is gated behind the
//! `ml-dsa-libcrux` feature and nothing on a default build path calls it.
//!
//! All keys/signatures use the raw FIPS 204 byte encodings, identical in
//! length to the aws-lc-rs path (see the `ML_DSA_65_*_LENGTH` constants), so
//! the two backends are wire-compatible by construction.

use crate::signature::{
    ML_DSA_65_PUBLIC_KEY_LENGTH, ML_DSA_65_SECRET_KEY_LENGTH, ML_DSA_65_SIGNATURE_LENGTH,
};
use libcrux_ml_dsa::ml_dsa_65;

/// Length, in bytes, of the FIPS 204 key-generation seed (xi).
pub const SEED_LENGTH: usize = 32;
/// Length, in bytes, of the per-signature hedging randomness (rnd). All-zero
/// is the FIPS 204 deterministic variant and is what the tests use.
pub const SIGNING_RANDOMNESS_LENGTH: usize = 32;

/// Empty signing context, matching the aws-lc-rs path which signs/verifies
/// "pure" ML-DSA with no context string. The two backends only interoperate if
/// they agree on this; the differential tests below are what hold us to it.
const EMPTY_CONTEXT: &[u8] = b"";

/// An ML-DSA-65 keypair in raw FIPS 204 byte form. Boxed to keep these
/// multi-kilobyte buffers off the stack, mirroring the `signature` module.
pub struct KeyPair {
    pub verification_key: Box<[u8; ML_DSA_65_PUBLIC_KEY_LENGTH]>,
    pub signing_key: Box<[u8; ML_DSA_65_SECRET_KEY_LENGTH]>,
}

/// Deterministically derive an ML-DSA-65 keypair from a 32-byte FIPS 204 seed.
///
/// FIPS 204 `ML-DSA.KeyGen_internal` is a pure function of the seed, so any
/// conformant implementation must return these exact bytes - which is what
/// makes the cross-backend agreement test meaningful.
pub fn generate_key_pair(seed: &[u8; SEED_LENGTH]) -> KeyPair {
    let keypair = ml_dsa_65::generate_key_pair(*seed);
    let mut verification_key = Box::new([0u8; ML_DSA_65_PUBLIC_KEY_LENGTH]);
    let mut signing_key = Box::new([0u8; ML_DSA_65_SECRET_KEY_LENGTH]);
    verification_key.copy_from_slice(keypair.verification_key.as_slice());
    signing_key.copy_from_slice(keypair.signing_key.as_slice());
    KeyPair { verification_key, signing_key }
}

/// Sign `message` (empty context, pure ML-DSA) with the given raw signing key.
///
/// `randomness` is the FIPS 204 hedging value; pass all-zero for the
/// deterministic variant. Panics only on rejection-sampling exhaustion, whose
/// probability is below 2^-128.
pub fn sign(
    signing_key: &[u8; ML_DSA_65_SECRET_KEY_LENGTH],
    message: &[u8],
    randomness: &[u8; SIGNING_RANDOMNESS_LENGTH],
) -> Box<[u8; ML_DSA_65_SIGNATURE_LENGTH]> {
    let key = ml_dsa_65::MLDSA65SigningKey::new(*signing_key);
    let signature = ml_dsa_65::sign(&key, message, EMPTY_CONTEXT, *randomness)
        .expect("ML-DSA-65 rejection-sampling failure probability is < 2^-128");
    let mut out = Box::new([0u8; ML_DSA_65_SIGNATURE_LENGTH]);
    out.copy_from_slice(signature.as_slice());
    out
}

/// Verify `signature` over `message` (empty context) under `verification_key`.
/// Returns `true` iff libcrux accepts.
pub fn verify(
    verification_key: &[u8; ML_DSA_65_PUBLIC_KEY_LENGTH],
    message: &[u8],
    signature: &[u8; ML_DSA_65_SIGNATURE_LENGTH],
) -> bool {
    let key = ml_dsa_65::MLDSA65VerificationKey::new(*verification_key);
    let sig = ml_dsa_65::MLDSA65Signature::new(*signature);
    ml_dsa_65::verify(&key, message, EMPTY_CONTEXT, &sig).is_ok()
}

#[cfg(all(test, feature = "rand"))]
mod tests {
    use super::{SEED_LENGTH, generate_key_pair, sign, verify};
    use crate::signature::{
        MlDsa65PublicKey, MlDsa65Signature, PublicKey, SecretKey, Signature, ml_dsa_65_from_seed,
    };

    // A handful of fixed FIPS 204 seeds. Deterministic on purpose so a failure
    // reproduces exactly.
    fn test_seeds() -> Vec<[u8; SEED_LENGTH]> {
        let mut incrementing = [0u8; SEED_LENGTH];
        for (i, b) in incrementing.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut sparse = [0u8; SEED_LENGTH];
        sparse[0] = 1;
        sparse[SEED_LENGTH - 1] = 0x80;
        vec![[0u8; SEED_LENGTH], [255u8; SEED_LENGTH], incrementing, sparse]
    }

    /// Pull the raw aws-lc-rs keypair bytes for `seed` out of `near-crypto`.
    fn aws_key_pair(seed: &[u8; SEED_LENGTH]) -> (Box<[u8; 1952]>, Box<[u8; 4032]>) {
        let secret = ml_dsa_65_from_seed(seed).expect("aws-lc-rs keygen from seed");
        let SecretKey::MLDSA65(sk) = &secret else {
            panic!("expected an ML-DSA-65 secret key");
        };
        let PublicKey::MLDSA65(pk) = secret.public_key() else {
            panic!("expected an ML-DSA-65 public key");
        };
        (pk.0, sk.0.clone())
    }

    /// FIPS 204 keygen is a pure function of the seed, so the two independent
    /// implementations must produce byte-identical keys. This is the strongest
    /// non-divergence check we can make at the primitive level: if either
    /// backend deviates from the standard, the bytes differ here.
    #[test]
    fn keygen_agrees_byte_for_byte_with_aws_lc_rs() {
        for seed in test_seeds() {
            let libcrux = generate_key_pair(&seed);
            let (aws_pk, aws_sk) = aws_key_pair(&seed);
            assert_eq!(
                libcrux.verification_key, aws_pk,
                "ML-DSA-65 public keys diverge between libcrux and aws-lc-rs for seed {seed:?}",
            );
            assert_eq!(
                libcrux.signing_key, aws_sk,
                "ML-DSA-65 signing keys diverge between libcrux and aws-lc-rs for seed {seed:?}",
            );
        }
    }

    /// A signature produced by aws-lc-rs must verify under libcrux. Confirms
    /// the two backends share an acceptance rule (same context handling,
    /// same domain separation).
    #[test]
    fn aws_signature_verifies_under_libcrux() {
        let seed = test_seeds()[2];
        let secret = ml_dsa_65_from_seed(&seed).unwrap();
        let PublicKey::MLDSA65(pk) = secret.public_key() else { unreachable!() };
        let message = b"cross-backend acceptance: aws -> libcrux";
        let Signature::MLDSA65(sig) = secret.sign(message) else { unreachable!() };
        assert!(
            verify(&pk.0, message, &sig.0),
            "libcrux rejected an aws-lc-rs signature the producing backend accepts",
        );
    }

    /// The reverse direction: a libcrux signature must verify through
    /// `near-crypto`'s real `Signature::verify` (which is the aws-lc-rs path).
    /// This also exercises the wire round-trip into the production types.
    #[test]
    fn libcrux_signature_verifies_through_near_crypto() {
        let seed = test_seeds()[3];
        let keys = generate_key_pair(&seed);
        let message = b"cross-backend acceptance: libcrux -> aws";
        let sig_bytes = sign(&keys.signing_key, message, &[0u8; 32]);

        let public_key = PublicKey::MLDSA65(MlDsa65PublicKey(keys.verification_key));
        let signature = Signature::MLDSA65(MlDsa65Signature(sig_bytes));
        assert!(
            signature.verify(message, &public_key),
            "aws-lc-rs rejected a libcrux signature libcrux accepts",
        );
    }

    /// Both backends must reject a tampered message under an otherwise valid
    /// signature - they agree on rejection, not just acceptance.
    #[test]
    fn tampered_message_rejected_by_both_backends() {
        let seed = test_seeds()[0];
        let keys = generate_key_pair(&seed);
        let (aws_pk, _) = aws_key_pair(&seed);
        let message = b"original message contents";
        let mut tampered = *message;
        tampered[0] ^= 0x01;
        let sig_bytes = sign(&keys.signing_key, message, &[7u8; 32]);

        // libcrux rejects the tampered message...
        assert!(!verify(&keys.verification_key, &tampered, &sig_bytes));
        // ...and so does aws-lc-rs, on the byte-identical key.
        let public_key = PublicKey::MLDSA65(MlDsa65PublicKey(aws_pk));
        let signature = Signature::MLDSA65(MlDsa65Signature(sig_bytes));
        assert!(!signature.verify(&tampered, &public_key));
        // The original message still verifies under both backends.
        assert!(verify(&keys.verification_key, message, &signature_bytes_of(&signature)));
        assert!(signature.verify(message, &public_key));
    }

    fn signature_bytes_of(signature: &Signature) -> Box<[u8; 3309]> {
        let Signature::MLDSA65(sig) = signature else { unreachable!() };
        sig.0.clone()
    }
}
