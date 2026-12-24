#![cfg_attr(not(feature = "std"), no_std)]

//! EVM precompile for `pallet-pq-account`: register and manage an account's PQ keys, turn its
//! ECDSA off, and read them. The runtime picks its address (the template uses 0x0A00).
//!
//! [`GatedECRecover`] replaces `ecrecover` (address 1) so that a blocked account's ECDSA
//! signatures recover nothing.
//!
//! Same rules as the pallet's extrinsics; see that crate. Differences:
//! - Key changes are EOA only (`msg.sender == tx.origin`, and not through DELEGATECALL): a contract
//!   cannot hold PQ keys. The views are open to contracts.
//! - Storage is paid as EVM storage gas (Frontier charges max(normal, PoV, storage) gas), so this
//!   calls the pallet's `do_*` functions, which skip the native storage charge.
//! - `scheme` / `role` are `uint8`: 1 = ML-DSA-65, 2 = SLH-DSA-SHA2-192s; 0 = Routine, 1 =
//!   Recovery.

extern crate alloc;

#[cfg(test)]
mod tests;

// The ABI `uint8 scheme` / `uint8 role` are the enums' one-byte SCALE encodings.
use frame_support::{
	dispatch::{GetDispatchInfo, PostDispatchInfo},
	pallet_prelude::{Decode, Encode},
	traits::Contains,
};
use pallet_evm::{AddressMapping, GasWeightMapping, Precompile, PrecompileResult};
use pallet_evm_precompile_simple::ECRecover;
use pallet_pq_account::{
	KeyRole, NewPqKey, Pallet as PqAccount, PqAccountInfo, PqAccountOf, PqPublicKeyOf, WeightInfo,
	MAX_PQ_KEYS,
};
use pq_signatures::{slh_count, PqScheme, MAX_PQ_PUBLIC_KEY_LEN, MAX_PQ_SIGNATURE_LEN};
use precompile_utils::prelude::*;
use sp_core::{ConstU32, MaxEncodedLen, H160};
use sp_runtime::{traits::Dispatchable, DispatchError, ModuleError};
use sp_std::{marker::PhantomData, vec::Vec};

type PublicKeyBytes = BoundedBytes<ConstU32<MAX_PQ_PUBLIC_KEY_LEN>>;
type SignatureBytes = BoundedBytes<ConstU32<MAX_PQ_SIGNATURE_LEN>>;
/// `(uint8 scheme, uint8 role, bytes publicKey, bytes popSig)`
type KeyInput = (u8, u8, PublicKeyBytes, SignatureBytes);

pub struct PqAccountPrecompile<Runtime>(PhantomData<Runtime>);

#[precompile_utils::precompile]
impl<Runtime> PqAccountPrecompile<Runtime>
where
	Runtime: pallet_pq_account::Config + pallet_evm::Config,
	Runtime::RuntimeCall: Dispatchable<PostInfo = PostDispatchInfo> + GetDispatchInfo,
	<Runtime as pallet_evm::Config>::AddressMapping: AddressMapping<Runtime::AccountId>,
{
	/// First registration (Legacy account → Hybrid), authorized by the transaction's ECDSA
	/// signature. Refused for an account with code: its EIP-7702 delegate is then the caller too,
	/// and could register a key of its own, which outlives the delegation. The other key changes
	/// need a signature by one of the account's keys.
	#[precompile::public("registerKeys((uint8,uint8,bytes,bytes)[])")]
	fn register_keys(
		handle: &mut impl PrecompileHandle,
		keys: BoundedVec<KeyInput, ConstU32<MAX_PQ_KEYS>>,
	) -> EvmResult {
		let who = Self::eoa_caller(handle)?;
		handle.record_cost(RuntimeHelper::<Runtime>::db_read_gas_cost())?;
		if <Runtime as pallet_pq_account::Config>::HasCode::contains(&who) {
			return Err(revert("PqAccount: HasCode"));
		}
		let keys = Vec::from(keys)
			.into_iter()
			.map(|(scheme, role, public, pop_sig)| Self::new_key(scheme, role, public, pop_sig))
			.collect::<EvmResult<Vec<_>>>()?;
		let weight = PqAccount::<Runtime>::register_weight(&keys);
		Self::execute(handle, weight, || PqAccount::<Runtime>::do_register_pq_keys(&who, keys))
	}

	/// Adds a key or replaces the key of the same scheme. `authSig` is by the account's
	/// `authScheme` key over `auth_message` (see the pallet).
	#[precompile::public("setKey(uint8,uint8,bytes,bytes,uint8,bytes)")]
	fn set_key(
		handle: &mut impl PrecompileHandle,
		scheme: u8,
		role: u8,
		public_key: PublicKeyBytes,
		pop_sig: SignatureBytes,
		auth_scheme: u8,
		auth_sig: SignatureBytes,
	) -> EvmResult {
		let who = Self::eoa_caller(handle)?;
		let new = Self::new_key(scheme, role, public_key, pop_sig)?;
		let auth_scheme = Self::scheme(auth_scheme)?;
		let weight = <Runtime as pallet_pq_account::Config>::WeightInfo::set_pq_key(slh_count([
			new.scheme,
			auth_scheme,
		]));
		Self::execute(handle, weight, || {
			PqAccount::<Runtime>::do_set_pq_key(&who, new, auth_scheme, auth_sig.as_bytes())
		})
	}

	#[precompile::public("removeKey(uint8,uint8,bytes)")]
	fn remove_key(
		handle: &mut impl PrecompileHandle,
		scheme: u8,
		auth_scheme: u8,
		auth_sig: SignatureBytes,
	) -> EvmResult {
		let who = Self::eoa_caller(handle)?;
		let scheme = Self::scheme(scheme)?;
		let auth_scheme = Self::scheme(auth_scheme)?;
		let weight =
			<Runtime as pallet_pq_account::Config>::WeightInfo::remove_pq_key(slh_count([
				auth_scheme,
			]));
		Self::execute(handle, weight, || {
			PqAccount::<Runtime>::do_remove_pq_key(&who, scheme, auth_scheme, auth_sig.as_bytes())
				.map(|()| 0)
		})
	}

	/// Turns the caller's ECDSA off for good. `authSig` is by any of its keys over `auth_message`
	/// with the `DisableEcdsa` action (see the pallet).
	#[precompile::public("disableEcdsa(uint8,bytes)")]
	fn disable_ecdsa(
		handle: &mut impl PrecompileHandle,
		auth_scheme: u8,
		auth_sig: SignatureBytes,
	) -> EvmResult {
		let who = Self::eoa_caller(handle)?;
		let auth_scheme = Self::scheme(auth_scheme)?;
		let weight =
			<Runtime as pallet_pq_account::Config>::WeightInfo::disable_ecdsa(slh_count([
				auth_scheme,
			]));
		Self::execute(handle, weight, || {
			PqAccount::<Runtime>::do_disable_ecdsa(&who, auth_scheme, auth_sig.as_bytes())
				.map(|()| 0)
		})
	}

	/// The account's keys as parallel `schemes` / `roles` arrays (empty for a Legacy account),
	/// whether ECDSA is disabled, and the key-change nonce `auth_sig` must sign.
	#[precompile::public("getAccount(address)")]
	#[precompile::view]
	fn get_account(
		handle: &mut impl PrecompileHandle,
		account: Address,
	) -> EvmResult<(Vec<u8>, Vec<u8>, bool, u32)> {
		// Blake2_128Concat key: 16-byte hash + 20-byte account.
		handle.record_db_read::<Runtime>(36 + PqAccountInfo::max_encoded_len())?;
		let who = <Runtime::AddressMapping as AddressMapping<Runtime::AccountId>>::into_account_id(
			account.into(),
		);
		let header = PqAccountOf::<Runtime>::get(&who).unwrap_or_default();
		let (schemes, roles) =
			header.keys.iter().map(|(s, r)| (s.encode()[0], r.encode()[0])).unzip();
		Ok((schemes, roles, header.ecdsa_disabled, header.nonce))
	}

	/// The account's public key of `scheme`, or empty bytes if it has none.
	#[precompile::public("getKey(address,uint8)")]
	#[precompile::view]
	fn get_key(
		handle: &mut impl PrecompileHandle,
		account: Address,
		scheme: u8,
	) -> EvmResult<UnboundedBytes> {
		// Blake2_128Concat + Twox64Concat keys: 36 + 9 bytes, then the compact length.
		handle.record_db_read::<Runtime>(45 + 3 + MAX_PQ_PUBLIC_KEY_LEN as usize)?;
		let scheme = Self::scheme(scheme)?;
		let who = <Runtime::AddressMapping as AddressMapping<Runtime::AccountId>>::into_account_id(
			account.into(),
		);
		Ok(PqPublicKeyOf::<Runtime>::get(&who, scheme)
			.unwrap_or_default()
			.into_inner()
			.into())
	}
}

impl<Runtime> PqAccountPrecompile<Runtime>
where
	Runtime: pallet_pq_account::Config + pallet_evm::Config,
	Runtime::RuntimeCall: Dispatchable<PostInfo = PostDispatchInfo> + GetDispatchInfo,
	<Runtime as pallet_evm::Config>::AddressMapping: AddressMapping<Runtime::AccountId>,
{
	fn eoa_caller(handle: &mut impl PrecompileHandle) -> EvmResult<Runtime::AccountId> {
		// A DELEGATECALL keeps `msg.sender`: without this, a contract an EOA calls could change
		// that EOA's keys, whatever checks the runtime's precompile set applies.
		if handle.context().address != handle.code_address() {
			return Err(revert("PqAccount: no delegatecall"));
		}
		let caller = handle.context().caller;
		if caller != handle.origin() {
			return Err(revert("PqAccount: callable by EOA only"));
		}
		Ok(<Runtime::AddressMapping as AddressMapping<Runtime::AccountId>>::into_account_id(caller))
	}

	/// Records the gas for `weight`, runs `op`, then records its storage growth. A failure reverts
	/// the EVM call, which rolls back `op`'s storage writes.
	fn execute(
		handle: &mut impl PrecompileHandle,
		weight: frame_support::weights::Weight,
		op: impl FnOnce() -> Result<u64, DispatchError>,
	) -> EvmResult {
		RuntimeHelper::<Runtime>::record_external_cost(handle, weight, 0)?;
		handle.record_cost(Runtime::GasWeightMapping::weight_to_gas(weight))?;
		let growth = op().map_err(|e| match e {
			// Name the pallet error, e.g. "PqAccount: InvalidAuthSignature".
			DispatchError::Module(ModuleError { message: Some(name), .. }) =>
				revert(alloc::format!("PqAccount: {name}")),
			e => revert(alloc::format!("PqAccount: {e:?}")),
		})?;
		handle.record_external_cost(None, None, Some(growth))?;
		Ok(())
	}

	fn scheme(value: u8) -> EvmResult<PqScheme> {
		PqScheme::decode(&mut &[value][..]).map_err(|_| revert("PqAccount: unknown scheme"))
	}

	fn new_key(
		scheme: u8,
		role: u8,
		public: PublicKeyBytes,
		pop_sig: SignatureBytes,
	) -> EvmResult<NewPqKey> {
		let public: Vec<u8> = public.into();
		let pop_sig: Vec<u8> = pop_sig.into();
		Ok(NewPqKey {
			scheme: Self::scheme(scheme)?,
			role: KeyRole::decode(&mut &[role][..])
				.map_err(|_| revert("PqAccount: unknown role"))?,
			// Lengths are already bounded by the ABI types.
			public: public.try_into().map_err(|_| revert("PqAccount: public key too long"))?,
			pop_sig: pop_sig.try_into().map_err(|_| revert("PqAccount: signature too long"))?,
		})
	}
}

/// `ecrecover` (address 1) that recovers nothing, as for an invalid signature, when the signer's
/// ECDSA is blocked (`pallet_pq_account::Pallet::ecdsa_blocked`): it turned ECDSA off, or the
/// freeze is in effect. A contract then refuses the signature like any invalid one, so a forged
/// `permit` moves nothing. Costs `ecrecover`'s gas plus one storage read when it recovers a signer.
pub struct GatedECRecover<Runtime>(PhantomData<Runtime>);

impl<Runtime> Precompile for GatedECRecover<Runtime>
where
	Runtime: pallet_pq_account::Config + pallet_evm::Config,
	<Runtime as pallet_evm::Config>::AddressMapping: AddressMapping<Runtime::AccountId>,
{
	fn execute(handle: &mut impl PrecompileHandle) -> PrecompileResult {
		let mut result = ECRecover::execute(handle)?;
		if result.output.len() != 32 {
			return Ok(result);
		}
		// The signer's header (Blake2_128Concat key: 16-byte hash + 20-byte account). The freeze
		// block is one value every ECDSA transaction's checks read, so only its proof is charged:
		// a 32-byte key and a block number of at most 8 bytes.
		handle.record_db_read::<Runtime>(36 + PqAccountInfo::max_encoded_len())?;
		handle.record_external_cost(None, Some(32 + 8), None)?;
		let signer = H160::from_slice(&result.output[12..]);
		let who = <Runtime::AddressMapping as AddressMapping<Runtime::AccountId>>::into_account_id(
			signer,
		);
		if PqAccount::<Runtime>::ecdsa_blocked(&who) {
			result.output.clear();
		}
		Ok(result)
	}
}
