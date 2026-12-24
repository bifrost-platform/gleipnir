use crate::{GatedECRecover, PqAccountPrecompile, PqAccountPrecompileCall};
use fp_account::AccountId20;
use fp_evm::{Context, Precompile, PrecompileFailure};
use frame_support::{
	assert_ok, construct_runtime, derive_impl, parameter_types,
	traits::{ConstU64, Contains},
};
use pallet_evm::{GasWeightMapping, IdentityAddressMapping};
use pallet_pq_account::{PqAccountOf, PqPublicKeyOf};
use pq_signatures::{testing::TestKey, PqScheme};
use precompile_utils::testing::{decode_revert_message, Alice, MockHandle};
use sp_core::{ecdsa, Pair, H160, H256, U256};
use sp_runtime::BuildStorage;

construct_runtime!(
	pub enum Test {
		System: frame_system,
		Balances: pallet_balances,
		Timestamp: pallet_timestamp,
		EVM: pallet_evm,
		PqAccount: pallet_pq_account,
	}
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
	type Block = frame_system::mocking::MockBlock<Test>;
	type AccountId = AccountId20;
	type Lookup = sp_runtime::traits::IdentityLookup<AccountId20>;
	type AccountData = pallet_balances::AccountData<u64>;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
	type Balance = u64;
	type AccountStore = System;
}

impl pallet_timestamp::Config for Test {
	type Moment = u64;
	type OnTimestampSet = ();
	type MinimumPeriod = ConstU64<1>;
	type WeightInfo = ();
}

parameter_types! {
	pub WeightPerGas: frame_support::weights::Weight =
		frame_support::weights::Weight::from_parts(6_250, 0);
	pub GasLimit: U256 = U256::from(10_000_000);
}

impl pallet_evm::Config for Test {
	type AccountProvider = pallet_evm::FrameSystemAccountProvider<Self>;
	type FeeCalculator = ();
	type GasWeightMapping = pallet_evm::FixedGasWeightMapping<Self>;
	type WeightPerGas = WeightPerGas;
	type BlockHashMapping = pallet_evm::SubstrateBlockHashMapping<Self>;
	type CallOrigin = pallet_evm::EnsureAddressRoot<AccountId20>;
	type WithdrawOrigin = pallet_evm::EnsureAddressNever<AccountId20>;
	type AddressMapping = IdentityAddressMapping;
	type Currency = Balances;
	type PrecompilesType = ();
	type PrecompilesValue = ();
	type ChainId = ConstU64<1>;
	type BlockGasLimit = GasLimit;
	type TransactionGasLimit = GasLimit;
	type Runner = pallet_evm::runner::stack::Runner<Self>;
	type OnChargeTransaction = ();
	type OnCreate = ();
	type FindAuthor = ();
	type GasLimitPovSizeRatio = ();
	type GasLimitStorageGrowthRatio = ();
	type CreateOriginFilter = ();
	type CreateInnerOriginFilter = ();
	type FeelessCallFilter = ();
	type Timestamp = Timestamp;
	type WeightInfo = ();
}

parameter_types! {
	pub static Delegated: bool = false;
}

pub struct HasCode;
impl Contains<AccountId20> for HasCode {
	fn contains(_: &AccountId20) -> bool {
		Delegated::get()
	}
}

impl pallet_pq_account::Config for Test {
	type Currency = Balances;
	type OnStorageCharge = ();
	type StorageFeePerByte = ConstU64<0>;
	type GovernanceOrigin = frame_system::EnsureRoot<AccountId20>;
	type HasCode = HasCode;
	type FreezeGuardians = ();
	type WeightInfo = ();
}

/// `registerKeys` with an ML-DSA Routine key of the mock handle's origin (`Alice`), run with the
/// precompile's code at `0x0A00` and the call's own address `address`.
fn register_keys_at(address: H160) -> Result<(), PrecompileFailure> {
	let precompile = H160::from_low_u64_be(0x0A00);
	let who = AccountId20::from(H160::from(Alice));
	let key = TestKey::ml(1);
	let pop = key.sign(&pallet_pq_account::Pallet::<Test>::pop_message(&who));
	let mut handle = MockHandle::new(
		precompile,
		Context { address, caller: Alice.into(), apparent_value: U256::zero() },
	);
	handle.input = PqAccountPrecompileCall::<Test>::register_keys {
		keys: vec![(1, 0, key.public().into(), pop.into())].into(),
	}
	.into();
	<PqAccountPrecompile<Test> as Precompile>::execute(&mut handle).map(|_| ())
}

fn new_test_ext() -> sp_io::TestExternalities {
	frame_system::GenesisConfig::<Test>::default().build_storage().unwrap().into()
}

#[test]
fn key_changes_refuse_delegatecall() {
	new_test_ext().execute_with(|| {
		let who = AccountId20::from(H160::from(Alice));
		// A contract at another address runs the precompile's code with `msg.sender` = Alice.
		match register_keys_at(H160::repeat_byte(0xcc)) {
			Err(PrecompileFailure::Revert { output, .. }) =>
				assert_eq!(decode_revert_message(&output), b"PqAccount: no delegatecall"),
			other => panic!("expected a revert, got {other:?}"),
		}
		assert!(PqAccountOf::<Test>::get(who).is_none());

		// The same call made directly registers the key.
		register_keys_at(H160::from_low_u64_be(0x0A00)).expect("direct call");
		assert!(PqPublicKeyOf::<Test>::get(who, PqScheme::MlDsa65).is_some());
	});
}

#[test]
fn a_pallet_error_reverts_with_its_name() {
	new_test_ext().execute_with(|| {
		let precompile = H160::from_low_u64_be(0x0A00);
		register_keys_at(precompile).expect("registered");
		match register_keys_at(precompile) {
			Err(PrecompileFailure::Revert { output, .. }) =>
				assert_eq!(decode_revert_message(&output), b"PqAccount: AlreadyRegistered"),
			other => panic!("expected a revert, got {other:?}"),
		}
	});
}

#[test]
fn a_delegated_account_cannot_register_from_the_evm() {
	new_test_ext().execute_with(|| {
		let precompile = H160::from_low_u64_be(0x0A00);
		Delegated::set(true);
		match register_keys_at(precompile) {
			Err(PrecompileFailure::Revert { output, .. }) =>
				assert_eq!(decode_revert_message(&output), b"PqAccount: HasCode"),
			other => panic!("expected a revert, got {other:?}"),
		}
		assert!(PqAccountOf::<Test>::get(AccountId20::from(H160::from(Alice))).is_none());
		Delegated::set(false);
		register_keys_at(precompile).expect("undelegated");
	});
}

#[test]
fn a_failed_key_change_costs_its_gas() {
	new_test_ext().execute_with(|| {
		let precompile = H160::from_low_u64_be(0x0A00);
		let key = TestKey::ml(1);
		let mut handle = MockHandle::new(
			precompile,
			Context { address: precompile, caller: Alice.into(), apparent_value: U256::zero() },
		);
		handle.input = PqAccountPrecompileCall::<Test>::register_keys {
			keys: vec![(1, 0, key.public().into(), key.sign(b"not the message").into())].into(),
		}
		.into();
		assert!(<PqAccountPrecompile<Test> as Precompile>::execute(&mut handle).is_err());
		let verify = <() as pallet_pq_account::WeightInfo>::verify_pq_signature(0);
		let gas = <Test as pallet_evm::Config>::GasWeightMapping::weight_to_gas(verify);
		assert!(handle.gas_used >= gas, "{} < {gas}", handle.gas_used);
	});
}

#[test]
fn disable_ecdsa_turns_the_callers_ecdsa_off() {
	new_test_ext().execute_with(|| {
		let who = AccountId20::from(H160::from(Alice));
		register_keys_at(H160::from_low_u64_be(0x0A00)).expect("registered");
		let auth = pallet_pq_account::AuthAction::DisableEcdsa;
		let sig =
			TestKey::ml(1).sign(&pallet_pq_account::Pallet::<Test>::auth_message(&who, 0, &auth));
		let precompile = H160::from_low_u64_be(0x0A00);
		let mut handle = MockHandle::new(
			precompile,
			Context { address: precompile, caller: Alice.into(), apparent_value: U256::zero() },
		);
		handle.input =
			PqAccountPrecompileCall::<Test>::disable_ecdsa { auth_scheme: 1, auth_sig: sig.into() }
				.into();
		<PqAccountPrecompile<Test> as Precompile>::execute(&mut handle).expect("disabled");
		assert!(PqAccountOf::<Test>::get(who).unwrap().ecdsa_disabled);
	});
}

#[test]
fn gated_ecrecover_recovers_nothing_for_a_blocked_signer() {
	new_test_ext().execute_with(|| {
		let pair = ecdsa::Pair::from_seed(&[1; 32]);
		let signer = H160::from(AccountId20::from(pair.public()));
		let hash = H256::repeat_byte(7);
		let sig = pair.sign_prehashed(&hash.0);
		let sig: &[u8] = sig.as_ref();
		// hash ‖ v (27 or 28, as a word) ‖ r ‖ s
		let mut input = hash.0.to_vec();
		input.extend(H256::from_low_u64_be(27 + sig[64] as u64).0);
		input.extend(&sig[..64]);
		let ecrecover = |input: &[u8]| {
			let mut handle = MockHandle::new(
				H160::from_low_u64_be(1),
				Context {
					address: H160::from_low_u64_be(1),
					caller: Alice.into(),
					apparent_value: U256::zero(),
				},
			);
			handle.input = input.to_vec();
			GatedECRecover::<Test>::execute(&mut handle).expect("never fails").output
		};
		assert_eq!(ecrecover(&input), H256::from(signer).0.to_vec());

		// The signer turned ECDSA off.
		let header =
			pallet_pq_account::PqAccountInfo { ecdsa_disabled: true, ..Default::default() };
		PqAccountOf::<Test>::insert(AccountId20::from(signer), header);
		assert!(ecrecover(&input).is_empty());
		PqAccountOf::<Test>::remove(AccountId20::from(signer));
		assert!(!ecrecover(&input).is_empty());

		// The freeze blocks every signer.
		assert_ok!(pallet_pq_account::Pallet::<Test>::freeze_ecdsa(RuntimeOrigin::root(), 2));
		System::set_block_number(2);
		assert!(ecrecover(&input).is_empty());
	});
}
