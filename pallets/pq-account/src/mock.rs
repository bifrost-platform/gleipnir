use crate as pallet_pq_account;

pub use fp_account::AccountId20;
use frame_support::{
	construct_runtime, derive_impl, parameter_types,
	traits::{
		fungible::{Balanced, Credit},
		ConstU64, Contains, OnUnbalanced,
	},
};
use frame_system::EnsureRoot;
use sp_runtime::BuildStorage;

pub type AccountId = AccountId20;
pub type Balance = u64;

pub const ALICE: AccountId = AccountId20([1; 20]);
pub const BOB: AccountId = AccountId20([2; 20]);
/// Receives the storage charge.
pub const TREASURY: AccountId = AccountId20([99; 20]);
pub const FEE_PER_BYTE: Balance = 10;
/// Has EVM code: an EIP-7702 delegation.
pub const DELEGATED: AccountId = AccountId20([7; 20]);

construct_runtime!(
	pub enum Test {
		System: frame_system,
		Balances: pallet_balances,
		PqAccount: pallet_pq_account,
	}
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
	type Block = frame_system::mocking::MockBlock<Test>;
	type AccountId = AccountId;
	type Lookup = sp_runtime::traits::IdentityLookup<AccountId>;
	type AccountData = pallet_balances::AccountData<Balance>;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Test {
	type Balance = Balance;
	type AccountStore = System;
}

/// Like many runtimes' fee handler (`DealWithFees`): implements only `on_unbalanceds` (fees, then
/// tips), so a charge handed over through `on_unbalanced` would be dropped.
pub struct FeeHandler;
impl OnUnbalanced<Credit<AccountId, Balances>> for FeeHandler {
	fn on_unbalanceds(mut fees_then_tips: impl Iterator<Item = Credit<AccountId, Balances>>) {
		if let Some(fees) = fees_then_tips.next() {
			let _ = Balances::resolve(&TREASURY, fees);
		}
	}
}

pub struct HasCode;
impl Contains<AccountId> for HasCode {
	fn contains(who: &AccountId) -> bool {
		*who == DELEGATED
	}
}

parameter_types! {
	pub static Guardians: Vec<AccountId> = vec![];
}

impl pallet_pq_account::Config for Test {
	type Currency = Balances;
	type OnStorageCharge = FeeHandler;
	type StorageFeePerByte = ConstU64<FEE_PER_BYTE>;
	type GovernanceOrigin = EnsureRoot<AccountId>;
	type HasCode = HasCode;
	type FreezeGuardians = Guardians;
	type WeightInfo = ();
}

pub fn new_test_ext() -> sp_io::TestExternalities {
	let mut t = frame_system::GenesisConfig::<Test>::default().build_storage().unwrap();
	pallet_balances::GenesisConfig::<Test> {
		balances: vec![(ALICE, 1_000_000), (BOB, 1_000_000), (DELEGATED, 1_000_000), (TREASURY, 1)],
		..Default::default()
	}
	.assimilate_storage(&mut t)
	.unwrap();
	let mut ext = sp_io::TestExternalities::new(t);
	ext.execute_with(|| System::set_block_number(1));
	ext
}

pub use pq_signatures::testing::TestKey;
