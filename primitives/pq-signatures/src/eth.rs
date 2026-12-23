//! PQ transactions sent through `eth_sendRawTransaction`.
//!
//! A wallet sends the envelope `PQ_TX_TYPE ‖ RLP([chainId, nonce, maxPriorityFeePerGas,
//! maxFeePerGas, gasLimit, to, value, data, accessList, from, scheme, pqSignature])`, where `to` is
//! empty for a contract creation and `scheme` is the [`PqScheme`] id. The Routine key of `scheme`
//! signs [`signing_message`]. A new PQ account's first transactions append a 13th item, its public
//! key of `scheme` ([`crate::pq_address`] of which is `from`). The signature covers it too, so no
//! one else can add it and make the sender pay for its bytes; it does not change the record or its
//! hash.
//!
//! A transaction that carries EIP-7702 authorizations signed by PQ keys ([`PqAuthorization`])
//! has 14 items: the 13th is the public key or empty, the 14th the authorizations, each
//! `[chainId, address, nonce, authority, scheme, signature]`. At least one and at most
//! [`MAX_PQ_AUTHORIZATIONS`]; the transaction must be a call. The signature covers them, and they
//! do not change the record or its hash either.
//!
//! The node turns the envelope into `pallet_pq_transaction`'s `transact`. Its block record is the
//! EIP-1559 transaction with the same fields and the signature [`record_signature`]: `v = 0`,
//! `r = PQ_RECORD_TAG ‖ scheme ‖ from`, `s = 1`. The record's EIP-1559 hash is the transaction
//! hash everywhere (pool, block, receipt). The PQ signature itself stays in the extrinsic.
//!
//! The envelope and record layouts are frozen for type `0x50`: an envelope that decodes keeps its
//! meaning. New items may only be appended, as the authorizations were; any other change needs a
//! new type.

use crate::{PqPublicKey, PqScheme, PqSignature};
use alloc::vec::Vec;
use ethereum::{eip1559::TransactionSignature, EIP1559Transaction, TransactionV3};
use parity_scale_codec::{Decode, DecodeWithMemTracking, Encode};
use rlp::{Rlp, RlpStream};
use scale_info::TypeInfo;
use sp_core::{H160, H256};

/// Type byte of the envelope.
pub const PQ_TX_TYPE: u8 = 0x50;
/// Domain tag of the message a Routine key signs for an envelope.
pub const ETH_TX_DOMAIN: &[u8] = b"pq-account/eth-tx/v1";
/// Domain tag of the message a Routine key signs for a [`PqAuthorization`].
pub const ETH_AUTH_DOMAIN: &[u8] = b"pq-account/eth-auth/v1";
/// Most [`PqAuthorization`]s a transaction carries. Each costs a verify.
pub const MAX_PQ_AUTHORIZATIONS: u32 = 8;
/// Domain tag of a message verified by `PqVerifier.verify`.
pub const MSG_DOMAIN: &[u8] = b"pq-account/msg/v1";
/// First 11 bytes of a block record's `r`. No ECDSA transaction may carry it (the runtime refuses
/// one), so a record with it is always a PQ transaction.
pub const PQ_RECORD_TAG: [u8; 11] = *b"pq-account1";

/// An EIP-7702 authorization signed by a PQ key: `authority` delegates its code to `address`
/// (the zero address clears it), as EIP-7702's `(chain_id, address, nonce)`, with the authority
/// named, as a PQ signature does not recover it. Its Routine key of `scheme` signs
/// [`authorization_message`]. As in EIP-7702, `chain_id` 0 is any chain, `nonce` is the
/// authority's account nonce, and one that does not apply is skipped.
#[derive(Encode, Decode, DecodeWithMemTracking, TypeInfo, Clone, PartialEq, Eq, Debug)]
pub struct PqAuthorization {
	pub chain_id: u64,
	pub address: H160,
	pub nonce: u64,
	pub authority: H160,
	pub scheme: PqScheme,
	pub signature: PqSignature,
}

/// The message the Routine key of `scheme` signs for a [`PqAuthorization`]:
/// `ETH_AUTH_DOMAIN ‖ keccak256(RLP([chainId, address, nonce, authority, scheme]))`.
pub fn authorization_message(
	chain_id: u64,
	address: H160,
	nonce: u64,
	authority: H160,
	scheme: PqScheme,
) -> Vec<u8> {
	let mut s = RlpStream::new_list(5);
	s.append(&chain_id);
	s.append(&address);
	s.append(&nonce);
	s.append(&authority);
	s.append(&scheme_id(scheme));
	let mut msg = ETH_AUTH_DOMAIN.to_vec();
	msg.extend_from_slice(&sp_crypto_hashing::keccak_256(&s.out()));
	msg
}

/// Decodes an envelope into its block record, PQ signature, attached public key and
/// authorizations. `None` if it is malformed; the signatures and key are checked later, when the
/// extrinsic is validated (the transaction's) or applied (the authorizations').
pub fn decode_envelope(
	bytes: &[u8],
) -> Option<(EIP1559Transaction, PqSignature, Option<PqPublicKey>, Vec<PqAuthorization>)> {
	let (&PQ_TX_TYPE, payload) = bytes.split_first()? else { return None };
	let rlp = Rlp::new(payload);
	let items = rlp.item_count().ok()?;
	if !matches!(items, 12..=14) || rlp.payload_info().ok()?.total() != payload.len() {
		return None;
	}
	let public = match rlp.val_at::<Vec<u8>>(12) {
		// With authorizations, an empty 13th item is no key.
		Ok(public) if items == 14 && public.is_empty() => None,
		Ok(public) => Some(public.try_into().ok()?),
		Err(_) if items == 12 => None,
		Err(_) => return None,
	};
	let authorizations = match items {
		14 => decode_authorizations(&rlp.at(13).ok()?)?,
		_ => Vec::new(),
	};
	let from: H160 = rlp.val_at(9).ok()?;
	let scheme = PqScheme::decode(&mut &[rlp.val_at::<u8>(10).ok()?][..]).ok()?;
	let signature: Vec<u8> = rlp.val_at(11).ok()?;
	let transaction = EIP1559Transaction {
		chain_id: rlp.val_at(0).ok()?,
		nonce: rlp.val_at(1).ok()?,
		max_priority_fee_per_gas: rlp.val_at(2).ok()?,
		max_fee_per_gas: rlp.val_at(3).ok()?,
		gas_limit: rlp.val_at(4).ok()?,
		action: rlp.val_at(5).ok()?,
		value: rlp.val_at(6).ok()?,
		input: rlp.val_at(7).ok()?,
		access_list: rlp.list_at(8).ok()?,
		signature: record_signature(scheme, from),
	};
	Some((transaction, signature.try_into().ok()?, public, authorizations))
}

fn decode_authorizations(list: &Rlp) -> Option<Vec<PqAuthorization>> {
	let count = list.item_count().ok()?;
	if count == 0 || count > MAX_PQ_AUTHORIZATIONS as usize {
		return None;
	}
	list.iter()
		.map(|item| {
			if item.item_count().ok()? != 6 {
				return None;
			}
			Some(PqAuthorization {
				chain_id: item.val_at(0).ok()?,
				address: item.val_at(1).ok()?,
				nonce: item.val_at(2).ok()?,
				authority: item.val_at(3).ok()?,
				scheme: PqScheme::decode(&mut &[item.val_at::<u8>(4).ok()?][..]).ok()?,
				signature: item.val_at::<Vec<u8>>(5).ok()?.try_into().ok()?,
			})
		})
		.collect()
}

fn append_authorizations(s: &mut RlpStream, authorizations: &[PqAuthorization]) {
	s.begin_list(authorizations.len());
	for authorization in authorizations {
		s.begin_list(6);
		s.append(&authorization.chain_id);
		s.append(&authorization.address);
		s.append(&authorization.nonce);
		s.append(&authorization.authority);
		s.append(&scheme_id(authorization.scheme));
		s.append(&&authorization.signature[..]);
	}
}

fn scheme_id(scheme: PqScheme) -> u8 {
	scheme.using_encoded(|id| id[0])
}

/// The block record's signature: `v = 0`, `r = PQ_RECORD_TAG ‖ scheme ‖ from`, `s = 1`.
pub fn record_signature(scheme: PqScheme, from: H160) -> TransactionSignature {
	let mut r = [0u8; 32];
	r[..11].copy_from_slice(&PQ_RECORD_TAG);
	r[11] = scheme.using_encoded(|id| id[0]);
	r[12..].copy_from_slice(from.as_bytes());
	// `r` starts with the tag's 'p' (0x70), so 1 <= r, s < the secp256k1 order.
	TransactionSignature::new(false, H256(r), H256::from_low_u64_be(1))
		.expect("r and s are in range; qed")
}

/// The sender and scheme a block record names, or `None` if it is not a PQ transaction's record.
/// Unverified: the PQ signature is checked against them when the extrinsic is validated.
pub fn record_sender(transaction: &EIP1559Transaction) -> Option<(H160, PqScheme)> {
	let signature = &transaction.signature;
	let r = signature.r().as_bytes();
	if signature.odd_y_parity() ||
		*signature.s() != H256::from_low_u64_be(1) ||
		r[..11] != PQ_RECORD_TAG
	{
		return None;
	}
	let scheme = PqScheme::decode(&mut &r[11..12]).ok()?;
	Some((H160::from_slice(&r[12..]), scheme))
}

/// [`record_sender`] of any Ethereum transaction.
pub fn pq_sender(transaction: &TransactionV3) -> Option<(H160, PqScheme)> {
	match transaction {
		TransactionV3::EIP1559(transaction) => record_sender(transaction),
		_ => None,
	}
}

/// The message the Routine key of `scheme` signs for an envelope:
/// `ETH_TX_DOMAIN ‖ keccak256(PQ_TX_TYPE ‖ RLP(envelope items without pqSignature))`: the
/// attached public key and the authorizations, if any, are the last items, as in the envelope.
pub fn signing_message(
	transaction: &EIP1559Transaction,
	from: H160,
	scheme: PqScheme,
	public: Option<&[u8]>,
	authorizations: &[PqAuthorization],
) -> Vec<u8> {
	let mut s = RlpStream::new();
	s.begin_unbounded_list();
	s.append(&transaction.chain_id);
	s.append(&transaction.nonce);
	s.append(&transaction.max_priority_fee_per_gas);
	s.append(&transaction.max_fee_per_gas);
	s.append(&transaction.gas_limit);
	s.append(&transaction.action);
	s.append(&transaction.value);
	s.append(&transaction.input);
	s.append_list(&transaction.access_list);
	s.append(&from);
	s.append(&scheme_id(scheme));
	append_trailing(&mut s, public, authorizations);
	s.finalize_unbounded_list();
	let mut payload = alloc::vec![PQ_TX_TYPE];
	payload.extend_from_slice(&s.out());
	let mut msg = ETH_TX_DOMAIN.to_vec();
	msg.extend_from_slice(&sp_crypto_hashing::keccak_256(&payload));
	msg
}

/// Encodes an envelope, as a wallet sends it.
pub fn encode_envelope(
	transaction: &EIP1559Transaction,
	from: H160,
	scheme: PqScheme,
	signature: &[u8],
	public: Option<&[u8]>,
	authorizations: &[PqAuthorization],
) -> Vec<u8> {
	let mut s = RlpStream::new();
	s.begin_unbounded_list();
	s.append(&transaction.chain_id);
	s.append(&transaction.nonce);
	s.append(&transaction.max_priority_fee_per_gas);
	s.append(&transaction.max_fee_per_gas);
	s.append(&transaction.gas_limit);
	s.append(&transaction.action);
	s.append(&transaction.value);
	s.append(&transaction.input);
	s.append_list(&transaction.access_list);
	s.append(&from);
	s.append(&scheme_id(scheme));
	s.append(&signature);
	append_trailing(&mut s, public, authorizations);
	s.finalize_unbounded_list();
	let mut out = alloc::vec![PQ_TX_TYPE];
	out.extend_from_slice(&s.out());
	out
}

/// The items after `pqSignature`: the public key, then the authorizations, which need the key's
/// item even when empty.
fn append_trailing(s: &mut RlpStream, public: Option<&[u8]>, authorizations: &[PqAuthorization]) {
	if public.is_some() || !authorizations.is_empty() {
		s.append(&public.unwrap_or_default());
	}
	if !authorizations.is_empty() {
		append_authorizations(s, authorizations);
	}
}
