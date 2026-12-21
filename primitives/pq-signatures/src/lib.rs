#![cfg_attr(not(feature = "std"), no_std)]

//! # pq-signatures
//!
//! The post-quantum signature schemes of PQ accounts and the formats their keys sign, with no
//! FRAME dependency, so wallets and SDKs can use them too:
//!
//! - [`PqScheme`]: ML-DSA-65 and SLH-DSA-SHA2-192s, their key and signature sizes and their
//!   verification (RustCrypto). A new scheme is a new variant here.
//! - The domain tags of every signed message, and [`pq_address`], the address of an account that
//!   starts with a PQ key.
//! - [`eth`]: the `0x50` envelope of a PQ transaction sent through `eth_sendRawTransaction`, and
//!   its block record.

extern crate alloc;

mod crypto;
pub mod eth;
pub mod testing;

use alloc::vec::Vec;
use parity_scale_codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use sp_core::{bounded::BoundedVec, ConstU32, H160};

/// Longest public key of any supported scheme (ML-DSA-65).
pub const MAX_PQ_PUBLIC_KEY_LEN: u32 = 1_952;
/// Longest signature of any supported scheme (SLH-DSA-SHA2-192s).
pub const MAX_PQ_SIGNATURE_LEN: u32 = 16_224;

/// Domain tag of the proof-of-possession message.
pub const POP_DOMAIN: &[u8] = b"pq-account/pop/v1";
/// Domain tag of the key-change authorization message.
pub const AUTH_DOMAIN: &[u8] = b"pq-account/auth/v1";
/// Domain tag of the transaction message a Routine key signs.
pub const TX_DOMAIN: &[u8] = b"pq-account/tx/v1";
/// Domain tag of a PQ account's address ([`pq_address`]).
pub const ADDRESS_DOMAIN: &[u8] = b"pq-account/address/v1";

pub type PqPublicKey = BoundedVec<u8, ConstU32<MAX_PQ_PUBLIC_KEY_LEN>>;
pub type PqSignature = BoundedVec<u8, ConstU32<MAX_PQ_SIGNATURE_LEN>>;

/// A post-quantum signature scheme. Codec indexes are fixed and never reused, and are also the
/// precompiles' and the envelope's `uint8 scheme`; index 0 is ECDSA secp256k1, which is not a PQ
/// scheme and so does not decode here.
#[derive(
	Encode,
	Decode,
	DecodeWithMemTracking,
	MaxEncodedLen,
	TypeInfo,
	Clone,
	Copy,
	PartialEq,
	Eq,
	PartialOrd,
	Ord,
	Debug,
)]
pub enum PqScheme {
	/// ML-DSA-65 (FIPS 204, NIST category 3). Default for Routine keys.
	#[codec(index = 1)]
	MlDsa65,
	/// SLH-DSA-SHA2-192s (FIPS 205, NIST category 3). Default for Recovery keys.
	#[codec(index = 2)]
	SlhDsaSha2_192s,
}

/// Address of an account that starts with a PQ key: the last 20 bytes of
/// `keccak256(ADDRESS_DOMAIN ‖ scheme id ‖ public_key)`. The domain keeps it apart from
/// Ethereum's `keccak256(public_key)` and contract addresses. Frozen: wallets derive it offline.
pub fn pq_address(scheme: PqScheme, public: &[u8]) -> H160 {
	let mut preimage: Vec<u8> = ADDRESS_DOMAIN.to_vec();
	preimage.push(scheme.using_encoded(|id| id[0]));
	preimage.extend_from_slice(public);
	H160::from_slice(&sp_crypto_hashing::keccak_256(&preimage)[12..])
}

/// How many of `schemes` are SLH-DSA. Weight functions take this count: one SLH-DSA verify
/// costs several ML-DSA verifies, so a fixed worst case would overcharge ML-DSA users.
pub fn slh_count(schemes: impl IntoIterator<Item = PqScheme>) -> u32 {
	schemes.into_iter().filter(|s| *s == PqScheme::SlhDsaSha2_192s).count() as u32
}
