#![cfg_attr(not(feature = "std"), no_std)]

//! EVM precompile for `pallet-pq-transaction`: the extra gas a PQ transaction pays, for wallets
//! setting its gas limit. The runtime picks its address (the template uses 0x0A02).

use pallet_pq_transaction::Pallet as PqTransaction;
use parity_scale_codec::Decode;
use pq_signatures::PqScheme;
use precompile_utils::prelude::*;
use sp_core::H160;
use sp_std::marker::PhantomData;

pub struct PqTransactionPrecompile<Runtime>(PhantomData<Runtime>);

#[precompile_utils::precompile]
impl<Runtime> PqTransactionPrecompile<Runtime>
where
	Runtime: pallet_pq_transaction::Config,
	Runtime::AccountId: From<H160>,
{
	/// Gas a PQ transaction of `scheme` pays on top of an Ethereum transaction's intrinsic gas,
	/// the same value the chain charges. Add it to `eth_estimateGas`'s estimate.
	#[precompile::public("txExtraGas(uint8)")]
	#[precompile::view]
	fn tx_extra_gas(_handle: &mut impl PrecompileHandle, scheme: u8) -> EvmResult<u64> {
		Ok(PqTransaction::<Runtime>::tx_extra_gas(Self::scheme(scheme)?))
	}

	/// Gas a new PQ account's first transaction pays on top of `txExtraGas`: its public key's
	/// bytes and the storage gas of what it stores, the same value the chain charges.
	#[precompile::public("initExtraGas(uint8)")]
	#[precompile::view]
	fn init_extra_gas(_handle: &mut impl PrecompileHandle, scheme: u8) -> EvmResult<u64> {
		Ok(PqTransaction::<Runtime>::init_extra_gas(Self::scheme(scheme)?))
	}
}

impl<Runtime> PqTransactionPrecompile<Runtime> {
	fn scheme(value: u8) -> EvmResult<PqScheme> {
		PqScheme::decode(&mut &[value][..]).map_err(|_| revert("PqTransaction: unknown scheme"))
	}
}
