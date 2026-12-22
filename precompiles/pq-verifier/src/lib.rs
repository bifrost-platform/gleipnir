#![cfg_attr(not(feature = "std"), no_std)]

//! EVM precompile that checks PQ signatures for contracts: the PQ counterpart of `ecrecover`.
//! `verify` checks a signature by an account's registered key (`pallet-pq-account`),
//! `verifyWithKey` one by a key the caller passes. The runtime picks its address (the template
//! uses 0x0A01).

use frame_support::dispatch::{GetDispatchInfo, PostDispatchInfo};
use pallet_evm::{AddressMapping, GasWeightMapping};
use pallet_pq_account::{Pallet as PqAccount, WeightInfo};
use parity_scale_codec::Decode;
use pq_signatures::{slh_count, PqScheme, MAX_PQ_PUBLIC_KEY_LEN, MAX_PQ_SIGNATURE_LEN};
use precompile_utils::prelude::*;
use sp_core::{ConstU32, H256};
use sp_runtime::traits::Dispatchable;
use sp_std::marker::PhantomData;

type PublicKeyBytes = BoundedBytes<ConstU32<MAX_PQ_PUBLIC_KEY_LEN>>;
type SignatureBytes = BoundedBytes<ConstU32<MAX_PQ_SIGNATURE_LEN>>;

pub struct PqVerifierPrecompile<Runtime>(PhantomData<Runtime>);

#[precompile_utils::precompile]
impl<Runtime> PqVerifierPrecompile<Runtime>
where
	Runtime: pallet_pq_account::Config + pallet_evm::Config,
	Runtime::RuntimeCall: Dispatchable<PostInfo = PostDispatchInfo> + GetDispatchInfo,
	<Runtime as pallet_evm::Config>::AddressMapping: AddressMapping<Runtime::AccountId>,
{
	/// Whether `signature` is by `signer`'s enabled Routine key of `scheme` over
	/// `"pq-account/msg/v1" ‖ hash`. False if it is not; an unknown scheme is false
	/// without the verify's gas. Reverts only when the input does not decode, a signature over
	/// `MAX_PQ_SIGNATURE_LEN` included. Neither scheme can recover a public key from a
	/// signature, so the signer is an input.
	#[precompile::public("verify(address,bytes32,uint8,bytes)")]
	#[precompile::view]
	fn verify(
		handle: &mut impl PrecompileHandle,
		signer: Address,
		hash: H256,
		scheme: u8,
		signature: SignatureBytes,
	) -> EvmResult<bool> {
		let Some(scheme) = Self::charge_verify(handle, scheme)? else { return Ok(false) };
		let who = <Runtime::AddressMapping as AddressMapping<Runtime::AccountId>>::into_account_id(
			signer.into(),
		);
		Ok(PqAccount::<Runtime>::verify_message(&who, &hash.0, scheme, signature.as_bytes()))
	}

	/// Whether `signature` is by `publicKey` of `scheme` over `"pq-account/msg/v1" ‖ hash`. It does
	/// not look at accounts, so a key's registration and role do not matter (for a contract's own
	/// signer set, an off-chain or cross-chain signer). Same results and gas as `verify`, except
	/// that any well-formed key is accepted; a scheme governance disabled is false. Reverts only
	/// when the input does not decode, a key over `MAX_PQ_PUBLIC_KEY_LEN` included.
	#[precompile::public("verifyWithKey(bytes,bytes32,uint8,bytes)")]
	#[precompile::view]
	fn verify_with_key(
		handle: &mut impl PrecompileHandle,
		public_key: PublicKeyBytes,
		hash: H256,
		scheme: u8,
		signature: SignatureBytes,
	) -> EvmResult<bool> {
		let Some(scheme) = Self::charge_verify(handle, scheme)? else { return Ok(false) };
		Ok(PqAccount::<Runtime>::verify_message_with_key(
			public_key.as_bytes(),
			&hash.0,
			scheme,
			signature.as_bytes(),
		))
	}
}

impl<Runtime> PqVerifierPrecompile<Runtime>
where
	Runtime: pallet_pq_account::Config + pallet_evm::Config,
	Runtime::RuntimeCall: Dispatchable<PostInfo = PostDispatchInfo> + GetDispatchInfo,
{
	/// Charges a verify of `scheme`; `None`, without gas, for an unknown scheme. `verifyWithKey`
	/// reads less than this weight counts (the disabled schemes, no account), a small overcharge
	/// kept so both functions cost the same.
	fn charge_verify(
		handle: &mut impl PrecompileHandle,
		scheme: u8,
	) -> EvmResult<Option<PqScheme>> {
		let Ok(scheme) = PqScheme::decode(&mut &[scheme][..]) else { return Ok(None) };
		let weight =
			<Runtime as pallet_pq_account::Config>::WeightInfo::verify_pq_signature(slh_count([
				scheme,
			]));
		RuntimeHelper::<Runtime>::record_external_cost(handle, weight, 0)?;
		handle.record_cost(Runtime::GasWeightMapping::weight_to_gas(weight))?;
		Ok(Some(scheme))
	}
}
