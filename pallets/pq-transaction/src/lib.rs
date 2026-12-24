#![cfg_attr(not(feature = "std"), no_std)]

//! # pallet-pq-transaction
//!
//! Transactions signed by an account's Routine key (`pallet-pq-account`), on two paths:
//!
//! - [`VerifyPqSignature`] is the first extension of a separate transaction extension pipeline
//!   (version 1, extrinsic v5 general transactions). It verifies the PQ signature and makes the
//!   account the signed origin, so any call can be sent; existing ECDSA (v4 signed) transactions
//!   are unchanged.
//! - [`Pallet::transact`] carries a PQ-signed Ethereum transaction sent through
//!   `eth_sendRawTransaction` (see [`pq_signatures::eth`]). It is self-contained like
//!   `pallet_ethereum`'s `transact`: it runs through the same pool and block checks and lands in
//!   the EVM block with its receipt and logs. Its extra intrinsic gas ([`Pallet::tx_extra_gas`])
//!   pays for the signature verify and size. It may carry EIP-7702 authorizations signed by PQ keys
//!   ([`eth::PqAuthorization`]), which the EVM applies as EIP-7702 ones.
//!
//! An account can also start with a PQ key and no ECDSA key: its address is
//! [`pq_signatures::pq_address`] of the key, and its first transaction, on either path, carries the
//! key and initializes the account with it as the Routine key (see [`Pallet::signer_key`]). The
//! account pays the key's storage as `pallet-pq-account`'s calls do: a storage charge on the
//! Substrate path, storage gas on the Ethereum one.
//!
//! This pallet has no storage and no weights of its own: it reads and writes
//! `pallet-pq-account`'s, and weighs a signature check with its `verify_pq_signature`.
//!
//! It also enforces `pallet-pq-account`'s ECDSA switch-off (`disable_ecdsa`, the freeze) on the
//! transaction paths: [`CheckEcdsaSigner`] for ECDSA-signed Substrate transactions, and
//! [`Pallet::check_ethereum_self_contained`] for Ethereum ones.
//!
//! A runtime must also route `pallet_ethereum`'s transactions through
//! [`Pallet::check_ethereum_self_contained`], put [`CheckEcdsaSigner`] in its version-0
//! extensions, and implement [`PqTransactionApi`] for the node. See the repository's README.

extern crate alloc;

mod extension;
#[cfg(test)]
mod mock;
#[cfg(test)]
mod tests;

pub use extension::{CheckEcdsaSigner, VerifyPqSignature};
pub use pallet::*;

use alloc::vec::Vec;
use ethereum::{AuthorizationListItem, EIP1559Transaction, TransactionAction, TransactionV3};
use frame_support::{
	dispatch::{DispatchInfo, PostDispatchInfo},
	pallet_prelude::*,
	traits::{fungible::Inspect, Contains},
};
use frame_system::{pallet_prelude::*, CheckWeight};
use pallet_evm::{FeeCalculator, GasWeightMapping, TransactionValidationError};
use pallet_pq_account::{
	init_storage_bytes, DisabledSchemes, KeyRole, Pallet as PqAccount, PqAccountOf, PqPublicKeyOf,
	WeightInfo,
};
use pq_signatures::{
	eth::{self, PqAuthorization, MAX_PQ_AUTHORIZATIONS},
	pq_address, slh_count, PqPublicKey, PqScheme, PqSignature, TX_DOMAIN,
};
use sp_core::{H160, H256, U256};
use sp_runtime::{
	traits::{DispatchInfoOf, Dispatchable, UniqueSaturatedInto, Zero},
	transaction_validity::TransactionValidity,
};

/// Gas per byte of PQ signature or attached public key in [`Pallet::tx_extra_gas`]: calldata's
/// non-zero-byte price.
pub const SIGNATURE_GAS_PER_BYTE: u64 = 16;

/// The authorizations a [`Call::transact`] carries.
pub type Authorizations = BoundedVec<PqAuthorization, ConstU32<MAX_PQ_AUTHORIZATIONS>>;

/// A PQ transaction pays even for a call the runtime's `FeelessCallFilter` rules feeless: its
/// signature check and a new account's key storage are never free.
const MUST_PAY: bool = true;

#[frame_support::pallet]
pub mod pallet {
	use super::*;

	const STORAGE_VERSION: StorageVersion = StorageVersion::new(0);

	#[pallet::pallet]
	#[pallet::storage_version(STORAGE_VERSION)]
	pub struct Pallet<T>(_);

	/// `pallet_ethereum` checks and applies [`Pallet::transact`]'s block record, whose sender
	/// (an H160) is the account.
	#[pallet::config]
	pub trait Config:
		frame_system::Config<AccountId: From<H160>>
		+ pallet_pq_account::Config
		+ pallet_ethereum::Config
	{
		/// The origin a self-contained [`Pallet::transact`] is dispatched with. Wire to
		/// `pallet_ethereum::EnsureEthereumTransaction`.
		type EthereumOrigin: EnsureOrigin<Self::RuntimeOrigin, Success = H160>;
	}

	#[pallet::call]
	impl<T: Config> Pallet<T> {
		/// A PQ-signed Ethereum transaction (see [`pq_signatures::eth`]): `transaction` is its
		/// block record, `signature` the PQ signature over [`eth::signing_message`], `public`
		/// the key a new PQ account's first transactions carry and `authorizations` its EIP-7702
		/// authorizations. Only self-contained: the signature is verified before dispatch, and
		/// `pallet_ethereum` applies the record with [`Pallet::transaction_extra_gas`] added to the
		/// intrinsic gas. Fees and the nonce are taken in the EVM, as for any Ethereum
		/// transaction.
		///
		/// The authorizations' signatures are verified here, and each one the authority's Routine
		/// key signed goes to the EVM, which applies it as EIP-7702 does: before the call, kept
		/// if the call reverts, skipped if its chain id or nonce does not match or the authority
		/// has other code. One with a bad signature is skipped too, as EIP-7702 skips one whose
		/// signer it cannot recover. The transaction pays for all of them either way.
		#[pallet::call_index(0)]
		#[pallet::weight(<T as pallet_evm::Config>::GasWeightMapping::gas_to_weight(
			transaction.gas_limit.unique_saturated_into(),
			true,
		))]
		pub fn transact(
			origin: OriginFor<T>,
			transaction: EIP1559Transaction,
			// Verified in `check_self_contained`; kept here as the transaction's signature.
			_signature: PqSignature,
			public: Option<PqPublicKey>,
			authorizations: Authorizations,
		) -> DispatchResultWithPostInfo {
			let source = T::EthereumOrigin::ensure_origin(origin)?;
			let scheme = match eth::record_sender(&transaction) {
				Some((from, scheme)) if from == source => scheme,
				_ => return Err(DispatchError::BadOrigin.into()),
			};
			let who = T::AccountId::from(source);
			let attached = public.is_some();
			let init = attached && !PqAccountOf::<T>::contains_key(&who);
			if let (true, Some(public)) = (init, public) {
				// The signature was verified with it; its address is checked again because it is
				// about to be stored.
				Self::signer_key(&who, scheme, Some(&public))
					.map_err(|_| DispatchError::BadOrigin)?;
				// Before the EVM runs, so the key stays even if the transaction reverts.
				PqAccount::<T>::init_account(&who, scheme, public);
			}
			// After the initialization, so a new account's key can authorize its own delegation.
			let authorities = authorizations
				.iter()
				.map(|authorization| {
					(
						U256::from(authorization.chain_id),
						authorization.address,
						U256::from(authorization.nonce),
						Self::authorizes(authorization).then_some(authorization.authority),
					)
				})
				.collect();
			pallet_ethereum::Pallet::<T>::apply_transaction_with_config(
				source,
				TransactionV3::EIP1559(transaction),
				Self::evm_config(Self::transaction_extra_gas(
					scheme,
					attached,
					init,
					&authorizations,
				)),
				authorities,
				MUST_PAY,
			)
		}
	}

	impl<T: Config> Pallet<T> {
		/// Message a Routine key signs to authorize a transaction:
		/// `TX_DOMAIN ‖ account ‖ implication_hash ‖ attached`. `implication_hash` is blake2-256
		/// of what the extensions after [`VerifyPqSignature`] sign over: the extension version,
		/// the call and those extensions' data (genesis hash, spec version, era, nonce, tip, …).
		/// `attached` is the public key the transaction carries, if any, so no one else can add
		/// one and make the sender pay for its bytes.
		pub fn tx_message(
			who: &T::AccountId,
			implication_hash: &[u8; 32],
			attached: Option<&[u8]>,
		) -> Vec<u8> {
			let mut msg = TX_DOMAIN.to_vec();
			msg.extend(who.encode());
			msg.extend(implication_hash);
			msg.extend(attached.unwrap_or_default());
			msg
		}

		/// Checks a PQ transaction signature by `who`'s key of `scheme`, or by `attached` (see
		/// [`Self::signer_key`]). A Recovery key may only sign key management (`manages_keys`).
		/// The checks before the verify are cheap and cover an unknown or unfunded sender, so it
		/// cannot make the node verify. Returns whether the transaction initializes the account;
		/// such an account must also hold more than the storage charge, which
		/// [`VerifyPqSignature`] takes after the fee and the call.
		pub fn authorize_tx(
			who: &T::AccountId,
			scheme: PqScheme,
			sig: &[u8],
			attached: Option<&PqPublicKey>,
			implication_hash: &[u8; 32],
			manages_keys: bool,
		) -> Result<bool, TransactionValidityError> {
			let key = Self::signer_key(who, scheme, attached)?;
			if key.role == KeyRole::Recovery && !manages_keys {
				return Err(InvalidTransaction::BadSigner.into());
			}
			if sig.len() != scheme.signature_len() {
				return Err(InvalidTransaction::BadProof.into());
			}
			let storage = if key.init {
				PqAccount::<T>::storage_charge(init_storage_bytes(scheme))
			} else {
				Zero::zero()
			};
			if <T as pallet_pq_account::Config>::Currency::balance(who) <= storage {
				return Err(InvalidTransaction::Payment.into());
			}
			let msg = Self::tx_message(who, implication_hash, attached.map(|key| &key[..]));
			if !scheme.verify(&key.public, &msg, sig) {
				return Err(InvalidTransaction::BadProof.into());
			}
			Ok(key.init)
		}

		/// The key that signs a PQ transaction by `who` with `scheme`. `attached` is a public
		/// key the transaction carries:
		/// - An account without keys needs it, and its address must be [`pq_address`] of it. The
		///   key then becomes the account's Routine key (`init`).
		/// - An account with keys accepts it only if it is the account's Routine key of `scheme`,
		///   so a wallet may attach it until it sees the account initialized; then it initializes
		///   nothing. Any other key is refused, a replaced one included, which is why an account's
		///   header is never removed.
		///
		/// Reads storage and hashes the key, but verifies no signature. Errors are `BadSigner`.
		pub fn signer_key(
			who: &T::AccountId,
			scheme: PqScheme,
			attached: Option<&PqPublicKey>,
		) -> Result<SignerKey, TransactionValidityError> {
			let bad_signer = InvalidTransaction::BadSigner;
			if DisabledSchemes::<T>::get().contains(&scheme) {
				return Err(bad_signer.into());
			}
			let Some(header) = PqAccountOf::<T>::get(who) else {
				let public = attached.ok_or(bad_signer)?;
				let address = pq_address(scheme, public);
				// EIP-3607: no code may live at a sender's address.
				if public.len() != scheme.public_key_len() ||
					T::AccountId::from(address) != *who ||
					pallet_evm::AccountCodes::<T>::contains_key(address)
				{
					return Err(bad_signer.into());
				}
				return Ok(SignerKey { public: public.clone(), role: KeyRole::Routine, init: true });
			};
			let role = header.role_of(scheme).ok_or(bad_signer)?;
			let public = PqPublicKeyOf::<T>::get(who, scheme).ok_or(bad_signer)?;
			if attached.is_some_and(|key| role != KeyRole::Routine || *key != public) {
				return Err(bad_signer.into());
			}
			Ok(SignerKey { public, role, init: false })
		}

		/// Whether `authorization` is signed by its authority's Routine key of its scheme. Its
		/// chain id and nonce, and the authority's code, are the EVM's to check, as for EIP-7702.
		/// An account whose ECDSA is disabled may delegate too: its PQ key chooses the code.
		pub fn authorizes(authorization: &PqAuthorization) -> bool {
			let PqAuthorization { chain_id, address, nonce, authority, scheme, signature } =
				authorization;
			let Ok(key) = Self::signer_key(&T::AccountId::from(*authority), *scheme, None) else {
				return false;
			};
			let msg = eth::authorization_message(*chain_id, *address, *nonce, *authority, *scheme);
			key.role == KeyRole::Routine && scheme.verify(&key.public, &msg, signature)
		}

		/// Gas a PQ transaction of `scheme` pays on top of an Ethereum transaction's intrinsic
		/// gas: the signature verify's weight in gas, plus [`SIGNATURE_GAS_PER_BYTE`] per
		/// signature byte. Reads no storage. It is not refunded and shows in the receipt's
		/// `gasUsed`.
		pub fn tx_extra_gas(scheme: PqScheme) -> u64 {
			let verify =
				<T as pallet_pq_account::Config>::WeightInfo::verify_pq_signature(slh_count([
					scheme,
				]));
			<T as pallet_evm::Config>::GasWeightMapping::weight_to_gas(verify)
				.saturating_add(SIGNATURE_GAS_PER_BYTE * scheme.signature_len() as u64)
		}

		/// Gas a new PQ account's first transaction pays on top of [`Self::tx_extra_gas`]:
		/// [`SIGNATURE_GAS_PER_BYTE`] per public key byte, plus the storage gas of what the
		/// account stores ([`init_storage_bytes`] × `GasLimitStorageGrowthRatio`), the gas the
		/// precompile's key registration pays for its storage. Reads no storage.
		pub fn init_extra_gas(scheme: PqScheme) -> u64 {
			Self::key_gas(scheme).saturating_add(
				init_storage_bytes(scheme)
					.saturating_mul(<T as pallet_evm::Config>::GasLimitStorageGrowthRatio::get()),
			)
		}

		/// The extra intrinsic gas of a PQ Ethereum transaction: [`Self::tx_extra_gas`]; with
		/// an attached public key, also its bytes; if that key initializes the account,
		/// [`Self::init_extra_gas`] in full; and for each authorization, [`Self::tx_extra_gas`] of
		/// its scheme. The EVM charges EIP-7702's gas per authorization on top.
		pub fn transaction_extra_gas(
			scheme: PqScheme,
			attached: bool,
			init: bool,
			authorizations: &[PqAuthorization],
		) -> u64 {
			let key = match (attached, init) {
				(_, true) => Self::init_extra_gas(scheme),
				(true, false) => Self::key_gas(scheme),
				(false, false) => 0,
			};
			authorizations
				.iter()
				.map(|authorization| Self::tx_extra_gas(authorization.scheme))
				.fold(Self::tx_extra_gas(scheme).saturating_add(key), u64::saturating_add)
		}

		/// [`Self::transaction_extra_gas`] plus EIP-7702's gas per authorization: the intrinsic gas
		/// `pallet_ethereum`'s checks must add, as the record carries no authorizations.
		pub(crate) fn checked_extra_gas(
			scheme: PqScheme,
			attached: bool,
			init: bool,
			authorizations: &[PqAuthorization],
		) -> u64 {
			let per_authorization = <T as pallet_evm::Config>::config().gas_per_empty_account_cost;
			Self::transaction_extra_gas(scheme, attached, init, authorizations)
				.saturating_add(per_authorization.saturating_mul(authorizations.len() as u64))
		}

		fn key_gas(scheme: PqScheme) -> u64 {
			SIGNATURE_GAS_PER_BYTE * scheme.public_key_len() as u64
		}

		/// The EVM config of a PQ transaction: `extra` ([`Self::transaction_extra_gas`]) is
		/// added to the intrinsic gas, so the gas limit checks and the receipt include it.
		pub fn evm_config(extra: u64) -> pallet_evm::EvmConfig {
			let mut config = <T as pallet_evm::Config>::config().clone();
			config.gas_transaction_call = config.gas_transaction_call.saturating_add(extra);
			config.gas_transaction_create = config.gas_transaction_create.saturating_add(extra);
			config
		}

		/// Checks a PQ transaction's block record and signature and returns its sender. The
		/// checks before the verify are cheap and cover a sender without an enabled Routine key
		/// (or, for a new PQ account, an attached key that is not its address's), a stale nonce,
		/// too little balance or too little gas, so such a transaction cannot make the node
		/// verify. Errors match `pallet_ethereum`'s: a bad signature is its `InvalidSignature`
		/// ("invalid sender"); a sender without such a key is `BadSigner`, as a blocked one is.
		///
		/// Authorizations are checked only for their shape here; their signatures are verified
		/// when the transaction is applied, which pays for them (see [`Call::transact`]).
		pub fn check_transaction(
			transaction: &EIP1559Transaction,
			signature: &[u8],
			attached: Option<&PqPublicKey>,
			authorizations: &[PqAuthorization],
		) -> Result<H160, TransactionValidityError> {
			let invalid_signature =
				InvalidTransaction::Custom(TransactionValidationError::InvalidSignature as u8);
			let (from, scheme) = eth::record_sender(transaction).ok_or(invalid_signature)?;
			if transaction.chain_id != <T as pallet_evm::Config>::ChainId::get() {
				return Err(InvalidTransaction::Custom(
					TransactionValidationError::InvalidChainId as u8,
				)
				.into());
			}
			let who = T::AccountId::from(from);
			let key = Self::signer_key(&who, scheme, attached)?;
			if key.role != KeyRole::Routine {
				return Err(InvalidTransaction::BadSigner.into());
			}
			if signature.len() != scheme.signature_len() {
				return Err(invalid_signature.into());
			}
			let (account, _) = pallet_evm::Pallet::<T>::account_basic(&from);
			if transaction.nonce < account.nonce {
				return Err(InvalidTransaction::Stale.into());
			}
			let cost = transaction
				.gas_limit
				.saturating_mul(transaction.max_fee_per_gas)
				.saturating_add(transaction.value);
			if account.balance < cost {
				return Err(InvalidTransaction::Payment.into());
			}
			// `pallet_ethereum` checks it too, but only after the signature.
			if transaction.max_fee_per_gas <
				<T as pallet_evm::Config>::FeeCalculator::min_gas_price().0
			{
				return Err(InvalidTransaction::Custom(
					TransactionValidationError::GasPriceTooLow as u8,
				)
				.into());
			}
			if !authorizations.is_empty() {
				// As in EIP-7702, where a transaction with authorizations has a destination.
				if transaction.action == TransactionAction::Create {
					return Err(InvalidTransaction::Call.into());
				}
				// The gas pays for the scheme's signature length.
				if authorizations.iter().any(|a| a.signature.len() != a.scheme.signature_len()) {
					return Err(invalid_signature.into());
				}
			}
			// A lower bound only: validation then checks the exact intrinsic gas (data, access
			// list) with `evm_config`.
			let config = <T as pallet_evm::Config>::config();
			let base = match transaction.action {
				TransactionAction::Call(_) => config.gas_transaction_call,
				TransactionAction::Create => config.gas_transaction_create,
			};
			let extra =
				Self::checked_extra_gas(scheme, attached.is_some(), key.init, authorizations);
			if transaction.gas_limit < U256::from(base.saturating_add(extra)) {
				return Err(InvalidTransaction::Custom(
					TransactionValidationError::GasLimitTooLow as u8,
				)
				.into());
			}
			let msg = eth::signing_message(
				transaction,
				from,
				scheme,
				attached.map(|key| &key[..]),
				authorizations,
			);
			if !scheme.verify(&key.public, &msg, signature) {
				return Err(invalid_signature.into());
			}
			Ok(from)
		}

		/// Whether `transaction` carries a PQ transaction's record signature. The runtime refuses
		/// such an Ethereum transaction, so a record with it is always a PQ transaction.
		pub fn is_pq_record(transaction: &TransactionV3) -> bool {
			eth::pq_sender(transaction).is_some()
		}
	}
}

/// The self-contained hooks of [`Call::transact`], as `pallet_ethereum` has for its `transact`.
/// The runtime's `SelfContainedCall` calls them; it adds its own checks (blocklist, call filter).
impl<T: Config + Send + Sync> Call<T>
where
	T::RuntimeCall: Dispatchable<Info = DispatchInfo, PostInfo = PostDispatchInfo>,
{
	pub fn is_self_contained(&self) -> bool {
		matches!(self, Call::transact { .. })
	}

	/// Prechecks and verifies the PQ signature; the sender on success.
	pub fn check_self_contained(&self) -> Option<Result<H160, TransactionValidityError>> {
		match self {
			Call::transact { transaction, signature, public, authorizations } =>
				Some(Pallet::<T>::check_transaction(
					transaction,
					signature,
					public.as_ref(),
					authorizations,
				)),
			_ => None,
		}
	}

	/// `pallet_ethereum`'s pool validation (tags, priority) with the PQ EVM config.
	pub fn validate_self_contained(
		&self,
		origin: &H160,
		dispatch_info: &DispatchInfoOf<T::RuntimeCall>,
		len: usize,
	) -> Option<TransactionValidity> {
		let (transaction, config) = self.record()?;
		Some(CheckWeight::<T>::do_validate(dispatch_info, len).and_then(|_| {
			pallet_ethereum::Pallet::<T>::validate_transaction_in_pool_with_config(
				*origin,
				&transaction,
				&config,
				MUST_PAY,
			)
		}))
	}

	/// `pallet_ethereum`'s block validation with the PQ EVM config.
	pub fn pre_dispatch_self_contained(
		&self,
		origin: &H160,
		dispatch_info: &DispatchInfoOf<T::RuntimeCall>,
		len: usize,
	) -> Option<Result<(), TransactionValidityError>> {
		let (transaction, config) = self.record()?;
		Some(
			CheckWeight::<T>::do_validate(dispatch_info, len)
				.and_then(|(_, next_len)| {
					CheckWeight::<T>::do_prepare(dispatch_info, len, next_len)
				})
				.and_then(|()| {
					pallet_ethereum::Pallet::<T>::validate_transaction_in_block_with_config(
						*origin,
						&transaction,
						&config,
						MUST_PAY,
					)
				}),
		)
	}

	/// The block record as an Ethereum transaction, for the RPC's pool and tracing views.
	pub fn ethereum_transaction(&self) -> Option<TransactionV3> {
		match self {
			Call::transact { transaction, .. } => Some(TransactionV3::EIP1559(transaction.clone())),
			_ => None,
		}
	}

	/// The call for an envelope ([`eth`]) and its transaction hash, or `None` if the envelope is
	/// malformed: for [`PqTransactionApi::convert_pq_transaction`].
	pub fn from_envelope(envelope: &[u8]) -> Option<(Self, H256)> {
		let (transaction, signature, public, authorizations) = eth::decode_envelope(envelope)?;
		let hash = transaction.hash();
		let authorizations = authorizations.try_into().ok()?;
		Some((Call::transact { transaction, signature, public, authorizations }, hash))
	}

	fn record(&self) -> Option<(TransactionV3, pallet_evm::EvmConfig)> {
		let Call::transact { transaction, public, authorizations, .. } = self else { return None };
		// `check_self_contained` already refused a record without a PQ sender.
		let (from, scheme) =
			eth::record_sender(transaction).unwrap_or((H160::zero(), PqScheme::SlhDsaSha2_192s));
		let init = public.is_some() && !PqAccountOf::<T>::contains_key(T::AccountId::from(from));
		let extra = Pallet::<T>::checked_extra_gas(scheme, public.is_some(), init, authorizations);
		Some((TransactionV3::EIP1559(transaction.clone()), Pallet::<T>::evm_config(extra)))
	}
}

impl<T: Config + Send + Sync> Pallet<T>
where
	OriginFor<T>: Into<Result<pallet_ethereum::RawOrigin, OriginFor<T>>>,
	T::RuntimeCall: Dispatchable<Info = DispatchInfo, PostInfo = PostDispatchInfo>,
{
	/// `pallet_ethereum`'s `check_self_contained`, refusing an ECDSA transaction that:
	/// - carries a PQ transaction's record signature, so a record always names its PQ signer;
	/// - comes from an account whose ECDSA is blocked (`pallet_pq_account::Pallet::ecdsa_blocked`),
	///   or carries an EIP-7702 authorization by one: `InvalidSignature`, which the RPC reports as
	///   "invalid sender". The whole transaction is refused: EIP-7702 would skip only that
	///   authorization, which needs a change to the EVM.
	///
	/// A runtime's `SelfContainedCall::check_self_contained` must call this one for
	/// `RuntimeCall::Ethereum`.
	pub fn check_ethereum_self_contained(
		call: &pallet_ethereum::Call<T>,
	) -> Option<Result<H160, TransactionValidityError>> {
		let pallet_ethereum::Call::transact { transaction } = call else {
			return call.check_self_contained();
		};
		if Self::is_pq_record(transaction) {
			return Some(Err(InvalidTransaction::BadSigner.into()));
		}
		Some(call.check_self_contained()?.and_then(|from| {
			Self::check_ecdsa_sender(from, transaction)?;
			Ok(from)
		}))
	}

	/// The ECDSA checks of [`Self::check_ethereum_self_contained`]. Recovering an authorization's
	/// signer is a host call each, and `pallet_ethereum` validates the transaction only after
	/// this, so first come the checks that bound the work: at most Frontier's 255 authorizations,
	/// a fee of at least the base fee, and a sender who pays for a gas limit that covers the
	/// authorizations' intrinsic gas.
	fn check_ecdsa_sender(
		from: H160,
		transaction: &TransactionV3,
	) -> Result<(), TransactionValidityError> {
		let blocked = |address: H160| PqAccount::<T>::ecdsa_blocked(&T::AccountId::from(address));
		let invalid_sender =
			InvalidTransaction::Custom(TransactionValidationError::InvalidSignature as u8);
		if blocked(from) {
			return Err(invalid_sender.into());
		}
		let TransactionV3::EIP7702(transaction) = transaction else { return Ok(()) };
		let authorizations = &transaction.authorization_list;
		if authorizations.is_empty() {
			return Ok(());
		}
		if authorizations.len() > MAX_AUTHORIZATIONS {
			return Err(InvalidTransaction::Custom(
				TransactionValidationError::AuthorizationListTooLarge as u8,
			)
			.into());
		}
		// Else a zero fee would make the balance check below free.
		if transaction.max_fee_per_gas < <T as pallet_evm::Config>::FeeCalculator::min_gas_price().0
		{
			return Err(InvalidTransaction::Custom(
				TransactionValidationError::GasPriceTooLow as u8,
			)
			.into());
		}
		let (account, _) = pallet_evm::Pallet::<T>::account_basic(&from);
		let cost = transaction
			.gas_limit
			.saturating_mul(transaction.max_fee_per_gas)
			.saturating_add(transaction.value);
		if account.balance < cost {
			return Err(InvalidTransaction::Payment.into());
		}
		let per_authorization = <T as pallet_evm::Config>::config().gas_per_empty_account_cost;
		if transaction.gas_limit <
			U256::from(per_authorization).saturating_mul(authorizations.len().into())
		{
			return Err(InvalidTransaction::Custom(
				TransactionValidationError::GasLimitTooLow as u8,
			)
			.into());
		}
		if authorizations.iter().filter_map(authority).any(blocked) {
			return Err(invalid_sender.into());
		}
		Ok(())
	}
}

/// Frontier's limit on an EIP-7702 authorization list (`with_eip7702_authorization_list`).
const MAX_AUTHORIZATIONS: usize = 255;

/// The signer of an EIP-7702 authorization, or `None` if its signature is invalid (EIP-7702 then
/// skips the authorization).
fn authority(authorization: &AuthorizationListItem) -> Option<H160> {
	let signature = authorization.signature()?;
	let mut rsv = [0u8; 65];
	rsv[..32].copy_from_slice(signature.r().as_bytes());
	rsv[32..64].copy_from_slice(signature.s().as_bytes());
	rsv[64] = signature.odd_y_parity() as u8;
	let public =
		sp_io::crypto::secp256k1_ecdsa_recover(&rsv, &authorization.authorization_message_hash().0)
			.ok()?;
	Some(H160::from(H256(sp_io::hashing::keccak_256(&public))))
}

/// `pallet_pq_account::Config::HasCode` for an EVM chain: the accounts with EVM code.
pub struct HasEvmCode<T>(PhantomData<T>);

impl<T: pallet_evm::Config> Contains<T::AccountId> for HasEvmCode<T>
where
	T::AccountId: Clone + Into<H160>,
{
	fn contains(who: &T::AccountId) -> bool {
		pallet_evm::AccountCodes::<T>::contains_key(who.clone().into())
	}
}

sp_api::decl_runtime_apis! {
	/// PQ transactions sent through `eth_sendRawTransaction`.
	pub trait PqTransactionApi {
		/// The extrinsic to submit for an envelope ([`eth`]) and its transaction hash, or
		/// `None` if the envelope is malformed.
		fn convert_pq_transaction(envelope: Vec<u8>) -> Option<(<Block as sp_runtime::traits::Block>::Extrinsic, H256)>;
	}
}

/// The key that signs a PQ transaction: see [`Pallet::signer_key`].
pub struct SignerKey {
	pub public: PqPublicKey,
	pub role: KeyRole,
	/// The transaction initializes the account with `public`.
	pub init: bool,
}
