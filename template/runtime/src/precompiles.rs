use core::marker::PhantomData;
use pallet_evm::{
	IsPrecompileResult, Precompile, PrecompileHandle, PrecompileResult, PrecompileSet,
};
use sp_core::H160;

use pallet_evm_precompile_modexp::Modexp;
use pallet_evm_precompile_simple::{Identity, Ripemd160, Sha256};
use precompile_pq_account::{GatedECRecover, PqAccountPrecompile};
use precompile_pq_transaction::PqTransactionPrecompile;
use precompile_pq_verifier::PqVerifierPrecompile;

/// Register and manage an account's PQ keys.
pub const PQ_ACCOUNT_PRECOMPILE: u64 = 0x0A00;
/// `verify`: a signature by an account's PQ key.
pub const PQ_VERIFIER_PRECOMPILE: u64 = 0x0A01;
/// `txExtraGas`, `initExtraGas`: the extra gas of a PQ transaction.
pub const PQ_TRANSACTION_PRECOMPILE: u64 = 0x0A02;

pub struct FrontierPrecompiles<R>(PhantomData<R>);

impl<R> FrontierPrecompiles<R>
where
	R: pallet_evm::Config,
{
	pub fn new() -> Self {
		Self(Default::default())
	}
	pub fn used_addresses() -> [H160; 8] {
		[
			hash(1),
			hash(2),
			hash(3),
			hash(4),
			hash(5),
			hash(PQ_ACCOUNT_PRECOMPILE),
			hash(PQ_VERIFIER_PRECOMPILE),
			hash(PQ_TRANSACTION_PRECOMPILE),
		]
	}
}
impl<R> PrecompileSet for FrontierPrecompiles<R>
where
	R: pallet_evm::Config,
	GatedECRecover<R>: Precompile,
	PqAccountPrecompile<R>: Precompile,
	PqVerifierPrecompile<R>: Precompile,
	PqTransactionPrecompile<R>: Precompile,
{
	fn execute(&self, handle: &mut impl PrecompileHandle) -> Option<PrecompileResult> {
		match handle.code_address() {
			// Ethereum precompiles (`ecrecover` recovers nothing for a blocked ECDSA signer) :
			a if a == hash(1) => Some(GatedECRecover::<R>::execute(handle)),
			a if a == hash(2) => Some(Sha256::execute(handle)),
			a if a == hash(3) => Some(Ripemd160::execute(handle)),
			a if a == hash(4) => Some(Identity::execute(handle)),
			a if a == hash(5) => Some(Modexp::execute(handle)),
			// PQ precompiles :
			a if a == hash(PQ_ACCOUNT_PRECOMPILE) =>
				Some(PqAccountPrecompile::<R>::execute(handle)),
			a if a == hash(PQ_VERIFIER_PRECOMPILE) =>
				Some(PqVerifierPrecompile::<R>::execute(handle)),
			a if a == hash(PQ_TRANSACTION_PRECOMPILE) =>
				Some(PqTransactionPrecompile::<R>::execute(handle)),
			_ => None,
		}
	}

	fn is_precompile(&self, address: H160, _gas: u64) -> IsPrecompileResult {
		IsPrecompileResult::Answer {
			is_precompile: Self::used_addresses().contains(&address),
			extra_cost: 0,
		}
	}
}

fn hash(a: u64) -> H160 {
	H160::from_low_u64_be(a)
}
