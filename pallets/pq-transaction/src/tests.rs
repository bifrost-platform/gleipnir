use crate::mock::*;
use frame_support::{
	assert_ok,
	dispatch::{DispatchResult, DispatchResultWithPostInfo},
};
use pallet_pq_account::{
	AuthAction, Event, KeyRole, NewPqKey, PqAccountOf, PqPublicKeyOf, PqScheme, WeightInfo,
};
use sp_core::H256;
use sp_runtime::DispatchError;

use KeyRole::{Recovery, Routine};
use PqScheme::{MlDsa65, SlhDsaSha2_192s};

fn new_key(who: AccountId, key: &TestKey, role: KeyRole) -> NewPqKey {
	NewPqKey {
		scheme: key.scheme(),
		role,
		public: key.public().try_into().unwrap(),
		pop_sig: key.sign(&PqAccount::pop_message(&who)).try_into().unwrap(),
	}
}

fn register(who: AccountId, keys: Vec<NewPqKey>) -> DispatchResult {
	PqAccount::register_pq_keys(RuntimeOrigin::signed(who), keys.try_into().unwrap())
}

mod pq_transactions {
	use super::*;
	use crate::VerifyPqSignature;
	use frame_support::{dispatch::GetDispatchInfo, pallet_prelude::TransactionSource};
	use parity_scale_codec::Encode;
	use pq_signatures::TX_DOMAIN;
	use sp_core::H160;
	use sp_runtime::{
		traits::{AsSystemOriginSigner, DispatchTransaction, TransactionExtension},
		transaction_validity::{InvalidTransaction, TransactionValidityError},
	};

	/// A PQ pipeline cut down to the signature and the nonce, enough to show what is signed.
	type Pipeline = (VerifyPqSignature<Test>, frame_system::CheckNonce<Test>);
	const VERSION: u8 = 1;

	fn remark() -> RuntimeCall {
		RuntimeCall::System(frame_system::Call::remark { remark: vec![1, 2, 3] })
	}

	/// Signs `call` with `nonce` the way a wallet does: over the extension version, the call and
	/// the data of the extensions after `VerifyPqSignature`.
	fn signed(who: AccountId, key: &TestKey, call: &RuntimeCall, nonce: u32) -> Pipeline {
		signed_with_key(who, key, call, nonce, None)
	}

	/// [`signed`], carrying `public` as a new PQ account's transactions do.
	fn signed_with_key(
		who: AccountId,
		key: &TestKey,
		call: &RuntimeCall,
		nonce: u32,
		public: Option<Vec<u8>>,
	) -> Pipeline {
		let nonce_ext = frame_system::CheckNonce::<Test>::from(nonce);
		let hash = sp_io::hashing::blake2_256(&(VERSION, call, &nonce_ext).encode());
		let sig = key.sign(&PqTransaction::tx_message(&who, &hash, public.as_deref()));
		let public = public.map(|p| p.try_into().unwrap());
		(VerifyPqSignature::new(who, key.scheme(), sig.try_into().unwrap(), public), nonce_ext)
	}

	/// Validates, prepares and dispatches `call` as a block does; the call's own result inside.
	fn dispatch(
		ext: Pipeline,
		call: RuntimeCall,
	) -> Result<DispatchResult, TransactionValidityError> {
		let info = call.get_dispatch_info();
		ext.dispatch_transaction(RuntimeOrigin::none(), call, &info, 0, VERSION)
			.map(|result| result.map(|_| ()).map_err(|e| e.error))
	}

	fn validate(
		ext: &Pipeline,
		call: &RuntimeCall,
	) -> Result<Option<AccountId>, TransactionValidityError> {
		let (_, _, origin) = ext.validate_only(
			RuntimeOrigin::none(),
			call,
			&call.get_dispatch_info(),
			0,
			TransactionSource::External,
			VERSION,
		)?;
		Ok(origin.as_system_origin_signer().copied())
	}

	#[test]
	fn a_routine_key_signs_a_transaction() {
		new_test_ext().execute_with(|| {
			let k = TestKey::ml(1);
			assert_ok!(register(ALICE, vec![new_key(ALICE, &k, Routine)]));
			let call = remark();

			assert_eq!(validate(&signed(ALICE, &k, &call, 0), &call), Ok(Some(ALICE)));
			assert_eq!(
				PqTransaction::tx_message(&ALICE, &[7; 32], None),
				[TX_DOMAIN, &ALICE.0, &[7; 32]].concat()
			);
			assert_eq!(
				PqTransaction::tx_message(&ALICE, &[7; 32], Some(&[9; 3])),
				[TX_DOMAIN, &ALICE.0, &[7; 32], &[9; 3]].concat()
			);
		});
	}

	#[test]
	fn the_signature_covers_the_call_and_later_extensions() {
		new_test_ext().execute_with(|| {
			let k = TestKey::ml(1);
			assert_ok!(register(ALICE, vec![new_key(ALICE, &k, Routine)]));
			let call = remark();
			let bad_proof = Err(InvalidTransaction::BadProof.into());

			// The nonce is another extension's data.
			let (sig, _) = signed(ALICE, &k, &call, 0);
			assert_eq!(validate(&(sig, frame_system::CheckNonce::from(1)), &call), bad_proof);
			// Another call.
			let other = RuntimeCall::System(frame_system::Call::remark { remark: vec![] });
			assert_eq!(validate(&signed(ALICE, &k, &call, 0), &other), bad_proof);
			// Another account with the same key cannot reuse it.
			assert_ok!(register(BOB, vec![new_key(BOB, &k, Routine)]));
			let (mut sig, nonce) = signed(ALICE, &k, &call, 0);
			sig.account = BOB;
			assert_eq!(validate(&(sig, nonce), &call), bad_proof);
		});
	}

	#[test]
	fn a_recovery_key_signs_only_key_management() {
		new_test_ext().execute_with(|| {
			let (ml, slh) = (TestKey::ml(1), TestKey::slh(1));
			assert_ok!(register(
				ALICE,
				vec![new_key(ALICE, &ml, Routine), new_key(ALICE, &slh, Recovery)]
			));
			let call = remark();
			assert_eq!(
				validate(&signed(ALICE, &slh, &call, 0), &call),
				Err(InvalidTransaction::BadSigner.into())
			);

			let manage = RuntimeCall::PqAccount(pallet_pq_account::Call::remove_pq_key {
				scheme: MlDsa65,
				auth_scheme: SlhDsaSha2_192s,
				auth_sig: Default::default(),
			});
			assert_eq!(validate(&signed(ALICE, &slh, &manage, 0), &manage), Ok(Some(ALICE)));
			let disable = RuntimeCall::PqAccount(pallet_pq_account::Call::disable_ecdsa {
				auth_scheme: SlhDsaSha2_192s,
				auth_sig: Default::default(),
			});
			assert_eq!(validate(&signed(ALICE, &slh, &disable, 0), &disable), Ok(Some(ALICE)));
		});
	}

	#[test]
	fn ecdsa_transactions_stop_once_ecdsa_is_blocked() {
		new_test_ext().execute_with(|| {
			let ext = crate::CheckEcdsaSigner::<Test>::new();
			let call = remark();
			let validate_ecdsa = |origin: RuntimeOrigin| {
				ext.validate_only(
					origin,
					&call,
					&call.get_dispatch_info(),
					0,
					TransactionSource::External,
					0,
				)
				.map(|_| ())
			};
			let bad_signer = Err(InvalidTransaction::BadSigner.into());
			let k = TestKey::ml(1);
			assert_ok!(register(ALICE, vec![new_key(ALICE, &k, Routine)]));
			// A Hybrid account still signs with ECDSA.
			assert_ok!(validate_ecdsa(RuntimeOrigin::signed(ALICE)));

			let sig = k.sign(&PqAccount::auth_message(&ALICE, 0, &AuthAction::DisableEcdsa));
			assert_ok!(PqAccount::disable_ecdsa(
				RuntimeOrigin::signed(ALICE),
				MlDsa65,
				sig.try_into().unwrap()
			));
			assert_eq!(validate_ecdsa(RuntimeOrigin::signed(ALICE)), bad_signer);
			assert_ok!(validate_ecdsa(RuntimeOrigin::signed(BOB)));
			// Its PQ transactions still go through.
			assert_eq!(validate(&signed(ALICE, &k, &call, 0), &call), Ok(Some(ALICE)));

			// The freeze stops every ECDSA signer.
			assert_ok!(PqAccount::freeze_ecdsa(RuntimeOrigin::root(), 2));
			System::set_block_number(2);
			assert_eq!(validate_ecdsa(RuntimeOrigin::signed(BOB)), bad_signer);
		});
	}

	#[test]
	fn cheap_checks_come_before_the_verify() {
		new_test_ext().execute_with(|| {
			let k = TestKey::ml(1);
			let call = remark();
			let bad_signer = Err(InvalidTransaction::BadSigner.into());

			// No keys.
			assert_eq!(validate(&signed(ALICE, &k, &call, 0), &call), bad_signer);

			assert_ok!(register(ALICE, vec![new_key(ALICE, &k, Routine)]));
			// No key of the scheme.
			let (mut ext, nonce) = signed(ALICE, &k, &call, 0);
			ext.scheme = SlhDsaSha2_192s;
			assert_eq!(validate(&(ext, nonce), &call), bad_signer);
			// Wrong signature length.
			let (mut ext, nonce) = signed(ALICE, &k, &call, 0);
			ext.signature = vec![0; 10].try_into().unwrap();
			assert_eq!(validate(&(ext, nonce), &call), Err(InvalidTransaction::BadProof.into()));
			// Disabled scheme.
			assert_ok!(PqAccount::set_scheme_status(RuntimeOrigin::root(), MlDsa65, false));
			assert_eq!(validate(&signed(ALICE, &k, &call, 0), &call), bad_signer);
			assert_ok!(PqAccount::set_scheme_status(RuntimeOrigin::root(), MlDsa65, true));
			// No balance to pay a fee.
			assert_ok!(Balances::force_set_balance(RuntimeOrigin::root(), ALICE, 0));
			assert_eq!(
				validate(&signed(ALICE, &k, &call, 0), &call),
				Err(InvalidTransaction::Payment.into())
			);
		});
	}

	/// The new account whose address `key` derives, funded with `balance`.
	fn new_pq_account(key: &TestKey, balance: u64) -> AccountId {
		let who = AccountId::from(pq_signatures::pq_address(key.scheme(), &key.public()));
		assert_ok!(Balances::force_set_balance(RuntimeOrigin::root(), who, balance));
		who
	}

	const INIT_CHARGE: u64 = 1_963 * FEE_PER_BYTE;

	#[test]
	fn a_new_pq_account_initializes_with_its_first_transaction() {
		new_test_ext().execute_with(|| {
			let key = TestKey::ml(3);
			let who = new_pq_account(&key, 100_000);
			assert_eq!(
				who,
				AccountId::from(H160::from_slice(
					&sp_io::hashing::keccak_256(
						&[pq_signatures::ADDRESS_DOMAIN, &[1], &key.public()].concat()
					)[12..]
				))
			);
			let call = remark();
			let first = signed_with_key(who, &key, &call, 0, Some(key.public()));
			// Weighs the init too.
			let verify = <() as WeightInfo>::verify_pq_signature(0);
			assert!(first.0.weight(&call).all_gt(verify));

			assert_eq!(dispatch(first, call.clone()), Ok(Ok(())));
			let header = PqAccountOf::<Test>::get(who).unwrap();
			assert_eq!(header.keys.to_vec(), vec![(MlDsa65, Routine)]);
			assert!(header.ecdsa_disabled);
			assert_eq!(PqPublicKeyOf::<Test>::get(who, MlDsa65).unwrap().to_vec(), key.public());
			assert_eq!(Balances::free_balance(who), 100_000 - INIT_CHARGE);
			assert_eq!(Balances::free_balance(TREASURY), 1 + INIT_CHARGE);
			System::assert_has_event(
				Event::PqKeySet { account: who, scheme: MlDsa65, role: Routine }.into(),
			);

			// The key may still ride along, which charges nothing more; or be left out.
			let again = signed_with_key(who, &key, &call, 1, Some(key.public()));
			assert_eq!(dispatch(again, call.clone()), Ok(Ok(())));
			assert_eq!(dispatch(signed(who, &key, &call, 2), call.clone()), Ok(Ok(())));
			assert_eq!(Balances::free_balance(who), 100_000 - INIT_CHARGE);
			assert_eq!(System::account_nonce(who), 3);

			// Another key is refused, even one whose address it is not.
			let other = TestKey::ml(4);
			let ext = signed_with_key(who, &other, &call, 3, Some(other.public()));
			assert_eq!(validate(&ext, &call), Err(InvalidTransaction::BadSigner.into()));
		});
	}

	#[test]
	fn the_init_stays_when_the_call_fails() {
		new_test_ext().execute_with(|| {
			let key = TestKey::ml(3);
			let who = new_pq_account(&key, 100_000);
			let call = RuntimeCall::PqAccount(pallet_pq_account::Call::set_scheme_status {
				scheme: MlDsa65,
				enabled: false,
			});
			let ext = signed_with_key(who, &key, &call, 0, Some(key.public()));
			assert_eq!(dispatch(ext, call), Ok(Err(DispatchError::BadOrigin)));
			assert!(PqAccountOf::<Test>::contains_key(who));
			assert_eq!(Balances::free_balance(who), 100_000 - INIT_CHARGE);
		});
	}

	#[test]
	fn an_init_the_account_cannot_pay_after_its_call_is_skipped() {
		new_test_ext().execute_with(|| {
			let key = TestKey::ml(3);
			let who = new_pq_account(&key, 100_000);
			// The pool lets it in, but the call leaves too little for the storage charge, as a
			// fee and tip could.
			let call = RuntimeCall::Balances(pallet_balances::Call::transfer_keep_alive {
				dest: BOB,
				value: 100_000 - INIT_CHARGE,
			});
			let ext = signed_with_key(who, &key, &call, 0, Some(key.public()));
			assert_eq!(validate(&ext, &call), Ok(Some(who)));
			// The transaction stays valid, so it pays its fee; only the init is skipped.
			assert_eq!(dispatch(ext, call), Ok(Ok(())));
			assert!(!PqAccountOf::<Test>::contains_key(who));
			assert_eq!(Balances::free_balance(who), INIT_CHARGE);
			assert_eq!(System::account_nonce(who), 1);
		});
	}

	#[test]
	fn a_new_pq_account_needs_its_own_key_and_the_storage_charge() {
		new_test_ext().execute_with(|| {
			let key = TestKey::ml(3);
			let who = new_pq_account(&key, 100_000);
			let call = remark();
			let bad_signer = Err(InvalidTransaction::BadSigner.into());

			// Without the key, or with one whose address is another.
			assert_eq!(validate(&signed(who, &key, &call, 0), &call), bad_signer);
			let other = TestKey::ml(4);
			let ext = signed_with_key(who, &other, &call, 0, Some(other.public()));
			assert_eq!(validate(&ext, &call), bad_signer);
			// The key under another scheme id.
			let (mut ext, nonce) = signed_with_key(who, &key, &call, 0, Some(key.public()));
			ext.scheme = SlhDsaSha2_192s;
			assert_eq!(validate(&(ext, nonce), &call), bad_signer);
			// A disabled scheme.
			assert_ok!(PqAccount::set_scheme_status(RuntimeOrigin::root(), MlDsa65, false));
			let first = || signed_with_key(who, &key, &call, 0, Some(key.public()));
			assert_eq!(validate(&first(), &call), bad_signer);
			assert_ok!(PqAccount::set_scheme_status(RuntimeOrigin::root(), MlDsa65, true));
			// Code at the address (EIP-3607).
			let address = H160::from(who);
			pallet_evm::AccountCodes::<Test>::insert(address, vec![0x60]);
			assert_eq!(validate(&first(), &call), bad_signer);
			pallet_evm::AccountCodes::<Test>::remove(address);
			// Too little balance for the storage charge.
			assert_ok!(Balances::force_set_balance(RuntimeOrigin::root(), who, INIT_CHARGE));
			assert_eq!(validate(&first(), &call), Err(InvalidTransaction::Payment.into()));

			assert_ok!(Balances::force_set_balance(RuntimeOrigin::root(), who, INIT_CHARGE + 1));
			assert_eq!(validate(&first(), &call), Ok(Some(who)));
		});
	}

	#[test]
	fn an_existing_account_accepts_only_its_routine_key_attached() {
		new_test_ext().execute_with(|| {
			let (ml, slh) = (TestKey::ml(1), TestKey::slh(1));
			assert_ok!(register(
				ALICE,
				vec![new_key(ALICE, &ml, Routine), new_key(ALICE, &slh, Recovery)]
			));
			let manage = RuntimeCall::PqAccount(pallet_pq_account::Call::remove_pq_key {
				scheme: MlDsa65,
				auth_scheme: SlhDsaSha2_192s,
				auth_sig: Default::default(),
			});
			let ext = signed_with_key(ALICE, &ml, &manage, 0, Some(ml.public()));
			assert_eq!(validate(&ext, &manage), Ok(Some(ALICE)));
			let ext = signed_with_key(ALICE, &slh, &manage, 0, Some(slh.public()));
			assert_eq!(validate(&ext, &manage), Err(InvalidTransaction::BadSigner.into()));

			// The signature covers the attached key: no one else can add it, or strip it.
			let (mut ext, nonce) = signed(ALICE, &ml, &manage, 0);
			ext.public = Some(ml.public().try_into().unwrap());
			assert_eq!(validate(&(ext, nonce), &manage), Err(InvalidTransaction::BadProof.into()));
			let (mut ext, nonce) = signed_with_key(ALICE, &ml, &manage, 0, Some(ml.public()));
			ext.public = None;
			assert_eq!(validate(&(ext, nonce), &manage), Err(InvalidTransaction::BadProof.into()));
		});
	}

	#[test]
	fn an_already_authorized_origin_is_rejected() {
		new_test_ext().execute_with(|| {
			let k = TestKey::ml(1);
			assert_ok!(register(ALICE, vec![new_key(ALICE, &k, Routine)]));
			let call = remark();
			let (ext, _) = signed(ALICE, &k, &call, 0);
			let result = ext.validate_only(
				RuntimeOrigin::signed(BOB),
				&call,
				&call.get_dispatch_info(),
				0,
				TransactionSource::External,
				VERSION,
			);
			assert_eq!(result.err(), Some(InvalidTransaction::BadSigner.into()));
		});
	}
}

mod eth_transactions {
	use super::*;
	use crate::Call;
	use ethereum::{
		eip1559::TransactionSignature, eip2930::MalleableTransactionSignature,
		AuthorizationListItem, EIP1559Transaction, EIP1559TransactionMessage, EIP7702Transaction,
		EIP7702TransactionMessage, TransactionAction, TransactionV3,
	};
	use frame_support::{dispatch::GetDispatchInfo, traits::fungible::Mutate};
	use pallet_evm::{FeelessCallFilter, GasWeightMapping, TransactionValidationError};
	use pallet_pq_account::PqAccountInfo;
	use parity_scale_codec::Encode;
	use pq_signatures::eth::{self, PqAuthorization};
	use sp_core::{ecdsa, Pair, H160, U256};
	use sp_runtime::{
		traits::Dispatchable,
		transaction_validity::{InvalidTransaction, TransactionValidityError},
	};

	/// The expected `txExtraGas`: verify weight / 6,250 ps per gas + 16 gas per signature byte.
	const ML_EXTRA_GAS: u64 = 64_800 + 52_944;
	const SLH_EXTRA_GAS: u64 = 178_720 + 259_584;
	const GAS_LIMIT: u64 = 200_000;
	const VALUE: u64 = 1_000;

	fn h160(who: AccountId) -> H160 {
		who.into()
	}

	fn transfer(from: AccountId, scheme: PqScheme) -> EIP1559Transaction {
		EIP1559Transaction {
			chain_id: CHAIN_ID,
			nonce: U256::zero(),
			max_priority_fee_per_gas: U256::zero(),
			max_fee_per_gas: GAS_PRICE.into(),
			gas_limit: GAS_LIMIT.into(),
			action: TransactionAction::Call(h160(BOB)),
			value: VALUE.into(),
			input: vec![],
			access_list: vec![],
			signature: eth::record_signature(scheme, h160(from)),
		}
	}

	/// Signs `tx` with `key` as a wallet does, and turns the envelope into the call the node
	/// submits.
	fn signed(tx: EIP1559Transaction, from: AccountId, key: &TestKey) -> Call<Test> {
		signed_with_key(tx, from, key, None)
	}

	/// [`signed`], with `public` appended as a new PQ account's transactions do.
	fn signed_with_key(
		tx: EIP1559Transaction,
		from: AccountId,
		key: &TestKey,
		public: Option<&[u8]>,
	) -> Call<Test> {
		signed_with(tx, from, key, public, &[])
	}

	/// [`signed_with_key`], with `authorizations`.
	fn signed_with(
		tx: EIP1559Transaction,
		from: AccountId,
		key: &TestKey,
		public: Option<&[u8]>,
		authorizations: &[PqAuthorization],
	) -> Call<Test> {
		let (from, scheme) = (h160(from), key.scheme());
		let sig = key.sign(&eth::signing_message(&tx, from, scheme, public, authorizations));
		let envelope = eth::encode_envelope(&tx, from, scheme, &sig, public, authorizations);
		Call::from_envelope(&envelope).unwrap().0
	}

	/// `authority`'s authorization, signed by `key`, to delegate to `address`.
	fn authorization(
		authority: AccountId,
		key: &TestKey,
		address: H160,
		nonce: u64,
	) -> PqAuthorization {
		let (authority, scheme) = (h160(authority), key.scheme());
		let msg = eth::authorization_message(CHAIN_ID, address, nonce, authority, scheme);
		let signature = key.sign(&msg).try_into().unwrap();
		PqAuthorization { chain_id: CHAIN_ID, address, nonce, authority, scheme, signature }
	}

	/// A correctly sized signature that does not verify, for checks that come before the verify.
	fn unsigned(tx: EIP1559Transaction, scheme: PqScheme) -> Call<Test> {
		let signature = vec![0u8; scheme.signature_len()].try_into().unwrap();
		Call::transact {
			transaction: tx,
			signature,
			public: None,
			authorizations: Default::default(),
		}
	}

	fn check(call: &Call<Test>) -> Result<H160, TransactionValidityError> {
		call.check_self_contained().unwrap()
	}

	fn custom(error: TransactionValidationError) -> TransactionValidityError {
		InvalidTransaction::Custom(error as u8).into()
	}

	/// Checks, pre-dispatches and dispatches `call` as a block does a self-contained extrinsic.
	fn apply(call: Call<Test>) -> DispatchResultWithPostInfo {
		let from = check(&call).unwrap();
		let call = RuntimeCall::from(call);
		let RuntimeCall::PqTransaction(inner) = &call else { unreachable!() };
		inner
			.pre_dispatch_self_contained(&from, &call.get_dispatch_info(), 0)
			.unwrap()
			.unwrap();
		call.dispatch(pallet_ethereum::RawOrigin::EthereumTransaction(from).into())
	}

	fn register_ml(who: AccountId) -> TestKey {
		let key = TestKey::ml(1);
		assert_ok!(register(who, vec![new_key(who, &key, Routine)]));
		key
	}

	/// A key pair and its address, for ECDSA-signed Ethereum transactions.
	fn ecdsa_account(seed: u8) -> (ecdsa::Pair, H160) {
		let pair = ecdsa::Pair::from_seed(&[seed; 32]);
		let address = AccountId20::from(pair.public()).into();
		(pair, address)
	}

	/// `(odd_y_parity, r, s)` of `pair`'s signature over `hash`.
	fn ecdsa_sign(pair: &ecdsa::Pair, hash: H256) -> (bool, H256, H256) {
		let sig = pair.sign_prehashed(&hash.0);
		let sig: &[u8] = sig.as_ref();
		(sig[64] == 1, H256::from_slice(&sig[..32]), H256::from_slice(&sig[32..64]))
	}

	fn ecdsa_signature(pair: &ecdsa::Pair, hash: H256) -> TransactionSignature {
		let (odd_y_parity, r, s) = ecdsa_sign(pair, hash);
		TransactionSignature::new(odd_y_parity, r, s).unwrap()
	}

	/// An ECDSA-signed transfer, as `eth_sendRawTransaction` hands it to `pallet_ethereum`.
	fn ecdsa_transfer(pair: &ecdsa::Pair) -> pallet_ethereum::Call<Test> {
		let mut tx = transfer(ALICE, MlDsa65);
		tx.signature = ecdsa_signature(pair, EIP1559TransactionMessage::from(tx.clone()).hash());
		pallet_ethereum::Call::transact { transaction: TransactionV3::EIP1559(tx) }
	}

	/// An EIP-7702 authorization by `pair`.
	fn ecdsa_authorization(pair: &ecdsa::Pair) -> AuthorizationListItem {
		let mut item = AuthorizationListItem {
			chain_id: CHAIN_ID,
			address: H160::repeat_byte(0xde),
			nonce: U256::zero(),
			signature: MalleableTransactionSignature {
				odd_y_parity: false,
				r: H256::zero(),
				s: H256::zero(),
			},
		};
		let (odd_y_parity, r, s) = ecdsa_sign(pair, item.authorization_message_hash());
		item.signature = MalleableTransactionSignature { odd_y_parity, r, s };
		item
	}

	/// An EIP-7702 transaction by `sender` carrying `authorizations`.
	fn delegation(
		sender: &ecdsa::Pair,
		authorizations: Vec<AuthorizationListItem>,
	) -> pallet_ethereum::Call<Test> {
		delegation_with(sender, authorizations, |_| {})
	}

	/// [`delegation`], with `edit` applied before signing.
	fn delegation_with(
		sender: &ecdsa::Pair,
		authorizations: Vec<AuthorizationListItem>,
		edit: impl FnOnce(&mut EIP7702Transaction),
	) -> pallet_ethereum::Call<Test> {
		let mut tx = EIP7702Transaction {
			chain_id: CHAIN_ID,
			nonce: U256::zero(),
			max_priority_fee_per_gas: U256::zero(),
			max_fee_per_gas: GAS_PRICE.into(),
			gas_limit: 100_000.into(),
			destination: TransactionAction::Call(h160(BOB)),
			value: U256::zero(),
			data: vec![],
			access_list: vec![],
			authorization_list: authorizations,
			signature: ecdsa_signature(sender, H256::zero()),
		};
		edit(&mut tx);
		tx.signature = ecdsa_signature(sender, EIP7702TransactionMessage::from(tx.clone()).hash());
		pallet_ethereum::Call::transact { transaction: TransactionV3::EIP7702(tx) }
	}

	fn check_ecdsa(call: &pallet_ethereum::Call<Test>) -> Result<H160, TransactionValidityError> {
		PqTransaction::check_ethereum_self_contained(call).unwrap()
	}

	fn disable_ecdsa_of(address: H160) {
		let header = PqAccountInfo { ecdsa_disabled: true, ..Default::default() };
		PqAccountOf::<Test>::insert(AccountId::from(address), header);
	}

	#[test]
	fn ecdsa_transactions_of_a_blocked_account_are_refused() {
		new_test_ext().execute_with(|| {
			let (pair, from) = ecdsa_account(1);
			let call = ecdsa_transfer(&pair);
			assert_eq!(check_ecdsa(&call), Ok(from));
			disable_ecdsa_of(from);
			let invalid_sender = Err(custom(TransactionValidationError::InvalidSignature));
			assert_eq!(check_ecdsa(&call), invalid_sender);

			// The freeze refuses every ECDSA transaction.
			let (other, other_from) = ecdsa_account(2);
			assert_eq!(check_ecdsa(&ecdsa_transfer(&other)), Ok(other_from));
			assert_ok!(PqAccount::freeze_ecdsa(RuntimeOrigin::root(), 2));
			System::set_block_number(2);
			assert_eq!(check_ecdsa(&ecdsa_transfer(&other)), invalid_sender);
		});
	}

	#[test]
	fn an_authorization_by_a_blocked_account_refuses_the_transaction() {
		new_test_ext().execute_with(|| {
			let (sender, from) = ecdsa_account(1);
			let (signer, authority) = ecdsa_account(2);
			let call = delegation(&sender, vec![ecdsa_authorization(&signer)]);
			// No authorization is recovered from a list over Frontier's limit, or below the base
			// fee, where a zero fee would let an empty account pass the balance check...
			let too_many =
				delegation_with(&sender, vec![ecdsa_authorization(&signer); 256], |tx| {
					tx.gas_limit = 10_000_000.into()
				});
			assert_eq!(
				check_ecdsa(&too_many),
				Err(custom(TransactionValidationError::AuthorizationListTooLarge))
			);
			let free = delegation_with(&sender, vec![ecdsa_authorization(&signer)], |tx| {
				tx.max_fee_per_gas = U256::zero()
			});
			assert_eq!(check_ecdsa(&free), Err(custom(TransactionValidationError::GasPriceTooLow)));
			// ...or for a sender who cannot pay for the gas limit...
			assert_eq!(check_ecdsa(&call), Err(InvalidTransaction::Payment.into()));
			<Balances as Mutate<AccountId>>::set_balance(&from.into(), 1_000_000);
			assert_eq!(check_ecdsa(&call), Ok(from));
			// ...and a gas limit that covers 25,000 gas per authorization.
			let many = delegation(&sender, vec![ecdsa_authorization(&signer); 5]);
			assert_eq!(check_ecdsa(&many), Err(custom(TransactionValidationError::GasLimitTooLow)));

			disable_ecdsa_of(authority);
			assert_eq!(
				check_ecdsa(&call),
				Err(custom(TransactionValidationError::InvalidSignature))
			);
			// Without authorizations, the sender alone counts.
			assert_eq!(check_ecdsa(&delegation(&sender, vec![])), Ok(from));
		});
	}

	#[test]
	fn extra_gas_pays_for_the_verify_and_the_signature_bytes() {
		new_test_ext().execute_with(|| {
			assert_eq!(PqTransaction::tx_extra_gas(MlDsa65), ML_EXTRA_GAS);
			assert_eq!(PqTransaction::tx_extra_gas(SlhDsaSha2_192s), SLH_EXTRA_GAS);
			let config = PqTransaction::evm_config(PqTransaction::tx_extra_gas(MlDsa65));
			assert_eq!(config.gas_transaction_call, 21_000 + ML_EXTRA_GAS);
			assert_eq!(config.gas_transaction_create, 53_000 + ML_EXTRA_GAS);
		});
	}

	#[test]
	fn envelope_and_record_layout() {
		let key = TestKey::ml(1);
		let tx = transfer(ALICE, MlDsa65);
		let sig = key.sign(&eth::signing_message(&tx, h160(ALICE), MlDsa65, None, &[]));
		let envelope = eth::encode_envelope(&tx, h160(ALICE), MlDsa65, &sig, None, &[]);
		assert_eq!(envelope[0], 0x50);

		let (record, signature, public, authorizations) = eth::decode_envelope(&envelope).unwrap();
		assert_eq!(record, tx);
		assert_eq!(signature.to_vec(), sig);
		assert_eq!((public, authorizations), (None, vec![]));

		// A 13th item is the attached public key; the record, so the hash, is the same.
		let with_key =
			eth::encode_envelope(&tx, h160(ALICE), MlDsa65, &sig, Some(&key.public()), &[]);
		let (keyed_record, _, public, _) = eth::decode_envelope(&with_key).unwrap();
		assert_eq!(keyed_record, record);
		assert_eq!(public.unwrap().to_vec(), key.public());
		// A 14th item that is not authorizations, or a key longer than any scheme's, is malformed.
		let mut s = rlp::RlpStream::new_list(14);
		for item in rlp::Rlp::new(&with_key[1..]).iter() {
			s.append_raw(item.as_raw(), 1);
		}
		s.append(&0u8);
		assert!(eth::decode_envelope(&[&[0x50][..], &s.out()].concat()).is_none());
		let too_long =
			eth::encode_envelope(&tx, h160(ALICE), MlDsa65, &sig, Some(&[1; 1_953]), &[]);
		assert!(eth::decode_envelope(&too_long).is_none());

		// v = 0, r = "pq-account1" ‖ scheme id ‖ from, s = 1.
		let r = record.signature.r().as_bytes();
		assert_eq!([&r[..11], &r[11..12], &r[12..]], [b"pq-account1", &[1][..], &ALICE.0[..]]);
		assert_eq!(*record.signature.s(), H256::from_low_u64_be(1));
		assert!(!record.signature.odd_y_parity());
		assert_eq!(eth::record_sender(&record), Some((h160(ALICE), MlDsa65)));

		// The record is a standard EIP-1559 transaction, and its hash the transaction hash.
		let record = TransactionV3::EIP1559(record);
		let bytes = ethereum::EnvelopedEncodable::encode(&record);
		assert_eq!(bytes[0], 2);
		let decoded: TransactionV3 = ethereum::EnvelopedDecodable::decode(&bytes).unwrap();
		assert_eq!(decoded.hash(), record.hash());
		assert!(PqTransaction::is_pq_record(&decoded));

		// Malformed envelopes.
		assert!(eth::decode_envelope(&[&[0x02], &envelope[1..]].concat()).is_none());
		assert!(eth::decode_envelope(&[&envelope[..], &[0]].concat()).is_none());
		assert!(eth::decode_envelope(&envelope[..envelope.len() - 1]).is_none());
		assert!(eth::decode_envelope(&[]).is_none());

		// Another scheme id, `s` or `v` is not a PQ record.
		let mut other_scheme = tx.signature.r().0;
		other_scheme[11] = 9;
		let one = H256::from_low_u64_be(1);
		for (odd_y_parity, r, s) in [
			(false, H256(other_scheme), one),
			(false, *tx.signature.r(), H256::from_low_u64_be(2)),
			(true, *tx.signature.r(), one),
		] {
			let signature = TransactionSignature::new(odd_y_parity, r, s).unwrap();
			let other = EIP1559Transaction { signature, ..tx.clone() };
			assert_eq!(eth::record_sender(&other), None);
		}
	}

	#[test]
	fn a_routine_key_sends_an_ethereum_transaction() {
		new_test_ext().execute_with(|| {
			let key = register_ml(ALICE);
			let (alice_before, bob_before) =
				(Balances::free_balance(ALICE), Balances::free_balance(BOB));
			let call = signed(transfer(ALICE, MlDsa65), ALICE, &key);
			let record = call.ethereum_transaction().unwrap();

			// Weighed by its gas limit, like an Ethereum transaction.
			let info = RuntimeCall::from(call.clone()).get_dispatch_info();
			assert_eq!(
				info.call_weight,
				<Test as pallet_evm::Config>::GasWeightMapping::gas_to_weight(GAS_LIMIT, true)
			);

			// The pool tags it by (sender, nonce), as an Ethereum transaction.
			assert_eq!(check(&call), Ok(h160(ALICE)));
			let valid = call.validate_self_contained(&h160(ALICE), &info, 0).unwrap().unwrap();
			assert_eq!(valid.provides, vec![(h160(ALICE), U256::zero()).encode()]);

			assert_ok!(apply(call));

			// In the EVM block: the record, its sender, and the extra gas in gasUsed.
			let (tx, status, receipt) = pallet_ethereum::Pending::<Test>::get(0).unwrap();
			assert_eq!(tx, record);
			assert_eq!((status.from, status.transaction_hash), (h160(ALICE), record.hash()));
			let ethereum::ReceiptV4::EIP1559(receipt) = receipt else { panic!("not EIP-1559") };
			let used = 21_000 + ML_EXTRA_GAS;
			assert_eq!((receipt.status_code, receipt.used_gas), (1, used.into()));
			assert_eq!(Balances::free_balance(ALICE), alice_before - used * GAS_PRICE - VALUE);
			assert_eq!(Balances::free_balance(BOB), bob_before + VALUE);
			assert_eq!(System::account_nonce(ALICE), 1);

			// The same transaction again is stale.
			let replay = signed(transfer(ALICE, MlDsa65), ALICE, &key);
			assert_eq!(check(&replay), Err(InvalidTransaction::Stale.into()));
		});
	}

	#[test]
	fn cheap_checks_come_before_the_verify() {
		new_test_ext().execute_with(|| {
			let tx = || transfer(ALICE, MlDsa65);
			// Not registered.
			assert_eq!(check(&unsigned(tx(), MlDsa65)), Err(InvalidTransaction::BadSigner.into()));

			let ml = TestKey::ml(1);
			let slh = TestKey::slh(2);
			assert_ok!(register(
				ALICE,
				vec![new_key(ALICE, &ml, Routine), new_key(ALICE, &slh, Recovery)]
			));
			// Every call below carries a signature that does not verify, so each error shows
			// that its check runs first.
			let cases = [
				(
					EIP1559Transaction { chain_id: 1, ..tx() },
					MlDsa65,
					custom(TransactionValidationError::InvalidChainId),
				),
				// A Recovery key does not sign transactions.
				(
					transfer(ALICE, SlhDsaSha2_192s),
					SlhDsaSha2_192s,
					InvalidTransaction::BadSigner.into(),
				),
				(
					EIP1559Transaction { value: U256::from(1_000_000), ..tx() },
					MlDsa65,
					InvalidTransaction::Payment.into(),
				),
				(
					EIP1559Transaction { gas_limit: (21_000 + ML_EXTRA_GAS - 1).into(), ..tx() },
					MlDsa65,
					custom(TransactionValidationError::GasLimitTooLow),
				),
				(tx(), MlDsa65, custom(TransactionValidationError::InvalidSignature)),
			];
			for (tx, scheme, error) in cases {
				assert_eq!(check(&unsigned(tx, scheme)), Err(error));
			}
			let short = Call::<Test>::transact {
				transaction: tx(),
				signature: vec![0; 10].try_into().unwrap(),
				public: None,
				authorizations: Default::default(),
			};
			assert_eq!(check(&short), Err(custom(TransactionValidationError::InvalidSignature)));

			System::inc_account_nonce(ALICE);
			assert_eq!(check(&unsigned(tx(), MlDsa65)), Err(InvalidTransaction::Stale.into()));

			assert_ok!(PqAccount::set_scheme_status(RuntimeOrigin::root(), MlDsa65, false));
			let next = EIP1559Transaction { nonce: 1.into(), ..tx() };
			assert_eq!(check(&signed(next, ALICE, &ml)), Err(InvalidTransaction::BadSigner.into()));
		});
	}

	#[test]
	fn the_signature_covers_every_field() {
		new_test_ext().execute_with(|| {
			let key = register_ml(ALICE);
			let call = signed(transfer(ALICE, MlDsa65), ALICE, &key);
			assert_ok!(check(&call));
			let Call::transact { transaction, signature, .. } = call;
			let tampered = [
				EIP1559Transaction { value: (VALUE + 1).into(), ..transaction.clone() },
				EIP1559Transaction { action: TransactionAction::Create, ..transaction.clone() },
				EIP1559Transaction { input: vec![1], ..transaction.clone() },
			];
			for transaction in tampered {
				let call = Call::<Test>::transact {
					transaction,
					signature: signature.clone(),
					public: None,
					authorizations: Default::default(),
				};
				assert_eq!(check(&call), Err(custom(TransactionValidationError::InvalidSignature)));
			}
			// A record that does not name a PQ sender.
			let ecdsa_signature =
				TransactionSignature::new(false, H256::repeat_byte(1), H256::repeat_byte(1))
					.unwrap();
			let ecdsa = EIP1559Transaction { signature: ecdsa_signature, ..transaction };
			let call = Call::<Test>::transact {
				transaction: ecdsa,
				signature,
				public: None,
				authorizations: Default::default(),
			};
			assert_eq!(check(&call), Err(custom(TransactionValidationError::InvalidSignature)));
		});
	}

	#[test]
	fn validation_checks_the_exact_intrinsic_gas_with_the_extra() {
		new_test_ext().execute_with(|| {
			let key = register_ml(ALICE);
			// 100 non-zero data bytes cost 1,600 gas, which the precheck's lower bound leaves out.
			let tx = EIP1559Transaction {
				input: vec![1; 100],
				gas_limit: (21_000 + ML_EXTRA_GAS + 100).into(),
				..transfer(ALICE, MlDsa65)
			};
			let call = signed(tx, ALICE, &key);
			assert_ok!(check(&call));
			let info = RuntimeCall::from(call.clone()).get_dispatch_info();
			let gas_too_low = Some(Err(custom(TransactionValidationError::GasLimitTooLow)));
			assert_eq!(call.validate_self_contained(&h160(ALICE), &info, 0), gas_too_low);
			assert_eq!(
				call.pre_dispatch_self_contained(&h160(ALICE), &info, 0),
				gas_too_low.map(|r| r.map(|_| ()))
			);
		});
	}

	#[test]
	fn transact_needs_its_senders_ethereum_origin() {
		new_test_ext().execute_with(|| {
			let key = register_ml(ALICE);
			let call = RuntimeCall::from(signed(transfer(ALICE, MlDsa65), ALICE, &key));
			for origin in [
				RuntimeOrigin::signed(ALICE),
				pallet_ethereum::RawOrigin::EthereumTransaction(h160(BOB)).into(),
			] {
				assert_eq!(
					call.clone().dispatch(origin).unwrap_err().error,
					DispatchError::BadOrigin
				);
			}
			assert!(pallet_ethereum::Pending::<Test>::get(0).is_none());
		});
	}

	/// `init_extra_gas(ML-DSA-65)`: 16 gas per key byte + 146 gas per stored byte.
	const ML_INIT_GAS: u64 = 16 * 1_952 + 146 * 1_963;
	const ML_KEY_GAS: u64 = 16 * 1_952;

	#[test]
	fn init_extra_gas_pays_for_the_key_bytes_and_its_storage() {
		new_test_ext().execute_with(|| {
			// What `register_pq_keys` stores for one ML-DSA-65 key, and charges natively.
			assert_eq!(pallet_pq_account::init_storage_bytes(MlDsa65), 1_963);
			assert_eq!(PqTransaction::init_extra_gas(MlDsa65), ML_INIT_GAS);
			assert_eq!(
				PqTransaction::init_extra_gas(SlhDsaSha2_192s),
				16 * 48 + 146 * pallet_pq_account::init_storage_bytes(SlhDsaSha2_192s)
			);
			let extra =
				|attached, init| PqTransaction::transaction_extra_gas(MlDsa65, attached, init, &[]);
			assert_eq!(extra(false, false), ML_EXTRA_GAS);
			assert_eq!(extra(true, false), ML_EXTRA_GAS + ML_KEY_GAS);
			assert_eq!(extra(true, true), ML_EXTRA_GAS + ML_INIT_GAS);
		});
	}

	#[test]
	fn a_new_pq_account_initializes_with_its_first_ethereum_transaction() {
		new_test_ext().execute_with(|| {
			let key = TestKey::ml(3);
			let who = AccountId::from(pq_signatures::pq_address(MlDsa65, &key.public()));
			assert_ok!(Balances::force_set_balance(RuntimeOrigin::root(), who, 10_000_000));
			let gas_limit = 21_000 + ML_EXTRA_GAS + ML_INIT_GAS;
			let tx = |nonce: u64| EIP1559Transaction {
				nonce: nonce.into(),
				gas_limit: gas_limit.into(),
				..transfer(who, MlDsa65)
			};

			// The key is required, and the gas limit must cover the init.
			assert_eq!(check(&signed(tx(0), who, &key)), Err(InvalidTransaction::BadSigner.into()));
			let short_gas = EIP1559Transaction { gas_limit: (gas_limit - 1).into(), ..tx(0) };
			assert_eq!(
				check(&signed_with_key(short_gas, who, &key, Some(&key.public()))),
				Err(custom(TransactionValidationError::GasLimitTooLow))
			);
			let other = TestKey::ml(4);
			assert_eq!(
				check(&signed_with_key(tx(0), who, &key, Some(&other.public()))),
				Err(InvalidTransaction::BadSigner.into())
			);

			// With or without the key, the transaction has the same record and hash; but the
			// signature covers the key, so no one else can add it.
			let first = signed_with_key(tx(0), who, &key, Some(&key.public()));
			assert_eq!(
				first.ethereum_transaction(),
				signed(tx(0), who, &key).ethereum_transaction()
			);
			let Call::transact { transaction, signature, .. } = signed(tx(0), who, &key);
			let added = Call::<Test>::transact {
				transaction,
				signature,
				public: Some(key.public().try_into().unwrap()),
				authorizations: Default::default(),
			};
			assert_eq!(check(&added), Err(custom(TransactionValidationError::InvalidSignature)));

			// Receipts hold the block's cumulative gas.
			let cumulative = |index: u32| {
				let (_, _, receipt) = pallet_ethereum::Pending::<Test>::get(index).unwrap();
				let ethereum::ReceiptV4::EIP1559(receipt) = receipt else { panic!("not EIP-1559") };
				assert_eq!(receipt.status_code, 1);
				receipt.used_gas.as_u64()
			};
			let used = |index: u32| {
				cumulative(index) - index.checked_sub(1).map_or(0, |prev| cumulative(prev))
			};
			let before = Balances::free_balance(who);
			assert_ok!(apply(first));
			let header = PqAccountOf::<Test>::get(who).unwrap();
			assert_eq!(header.keys.to_vec(), vec![(MlDsa65, Routine)]);
			assert!(header.ecdsa_disabled);
			assert_eq!(used(0), gas_limit);
			assert_eq!(Balances::free_balance(who), before - gas_limit * GAS_PRICE - VALUE);

			// Later: the attached key pays only its bytes; without it, the usual extra.
			assert_ok!(apply(signed_with_key(tx(1), who, &key, Some(&key.public()))));
			assert_eq!(used(1), 21_000 + ML_EXTRA_GAS + ML_KEY_GAS);
			assert_ok!(apply(signed(tx(2), who, &key)));
			assert_eq!(used(2), 21_000 + ML_EXTRA_GAS);
		});
	}

	/// EIP-7702's gas per authorization, and its refund when the authority already exists.
	const PER_AUTHORIZATION: u64 = 25_000;
	const EXISTING_REFUND: u64 = 25_000 - 12_500;

	#[test]
	fn envelope_with_authorizations() {
		let key = TestKey::ml(1);
		let tx = transfer(ALICE, MlDsa65);
		let auth = authorization(BOB, &TestKey::ml(2), H160::repeat_byte(7), 0);
		let encode = |public: Option<&[u8]>, authorizations: &[PqAuthorization]| {
			let sig =
				key.sign(&eth::signing_message(&tx, h160(ALICE), MlDsa65, public, authorizations));
			eth::encode_envelope(&tx, h160(ALICE), MlDsa65, &sig, public, authorizations)
		};

		// 14 items: the 13th is empty without a key; the record, so the hash, is the same.
		let (record, _, public, authorizations) =
			eth::decode_envelope(&encode(None, &[auth.clone()])).unwrap();
		assert_eq!((record, public, authorizations), (tx.clone(), None, vec![auth.clone()]));
		let (_, _, public, authorizations) =
			eth::decode_envelope(&encode(Some(&key.public()), &[auth.clone()])).unwrap();
		assert_eq!(public.unwrap().to_vec(), key.public());
		assert_eq!(authorizations, vec![auth.clone()]);

		// At least one authorization and at most 8, each of 6 items.
		let with_list = |list: &[u8]| {
			let mut s = rlp::RlpStream::new_list(14);
			for item in rlp::Rlp::new(&encode(None, &[]).as_slice()[1..]).iter() {
				s.append_raw(item.as_raw(), 1);
			}
			s.append_empty_data();
			s.append_raw(list, 1);
			[&[0x50][..], &s.out()].concat()
		};
		let list = |items: &[PqAuthorization], fields: usize| {
			let mut s = rlp::RlpStream::new_list(items.len());
			for item in items {
				s.begin_list(fields);
				s.append(&item.chain_id).append(&item.address).append(&item.nonce);
				s.append(&item.authority).append(&1u8);
				if fields == 6 {
					s.append(&&item.signature[..]);
				}
			}
			s.out().to_vec()
		};
		assert!(eth::decode_envelope(&with_list(&list(&[auth.clone()], 6))).is_some());
		assert!(eth::decode_envelope(&with_list(&list(&[], 6))).is_none());
		assert!(eth::decode_envelope(&with_list(&list(&vec![auth.clone(); 9], 6))).is_none());
		assert!(eth::decode_envelope(&with_list(&list(&[auth], 5))).is_none());
	}

	#[test]
	fn a_pq_authorization_delegates_its_authority() {
		new_test_ext().execute_with(|| {
			let alice = register_ml(ALICE);
			let (bob, bob_recovery) = (TestKey::ml(2), TestKey::slh(2));
			assert_ok!(register(
				BOB,
				vec![new_key(BOB, &bob, Routine), new_key(BOB, &bob_recovery, Recovery)]
			));
			// Seven transactions of 300,000 to 600,000 gas.
			assert_ok!(Balances::force_set_balance(RuntimeOrigin::root(), ALICE, 10_000_000));
			let target = H160::repeat_byte(7);
			let gas_limit = 21_000 + 2 * ML_EXTRA_GAS + PER_AUTHORIZATION;
			let tx = |nonce: u64| EIP1559Transaction {
				nonce: nonce.into(),
				gas_limit: gas_limit.into(),
				..transfer(ALICE, MlDsa65)
			};
			let used = |index: u32| {
				let receipt = |index| match pallet_ethereum::Pending::<Test>::get(index) {
					Some((_, _, ethereum::ReceiptV4::EIP1559(receipt))) =>
						receipt.used_gas.as_u64(),
					_ => panic!("no EIP-1559 receipt"),
				};
				receipt(index) - index.checked_sub(1).map_or(0, receipt)
			};
			let delegation = |address: H160| [&[0xef, 0x01, 0x00][..], address.as_bytes()].concat();

			// Bob's Routine key signs; Alice sends and pays, less the refund for an existing
			// authority, as in EIP-7702.
			let auth = authorization(BOB, &bob, target, 0);
			assert_ok!(apply(signed_with(tx(0), ALICE, &alice, None, &[auth.clone()])));
			assert_eq!(pallet_evm::AccountCodes::<Test>::get(h160(BOB)), delegation(target));
			assert_eq!(System::account_nonce(BOB), 1);
			assert_eq!(used(0), gas_limit - EXISTING_REFUND);

			// Skipped, but paid for: a stale nonce, a key that is not the authority's Routine key.
			let other = H160::repeat_byte(8);
			let skipped =
				[authorization(BOB, &bob, other, 0), authorization(BOB, &alice, other, 1)];
			for (index, auth) in skipped.into_iter().enumerate() {
				let nonce = index as u64 + 1;
				assert_ok!(apply(signed_with(tx(nonce), ALICE, &alice, None, &[auth])));
				assert_eq!(used(nonce as u32), gas_limit);
			}
			assert_eq!(pallet_evm::AccountCodes::<Test>::get(h160(BOB)), delegation(target));

			// The sender delegates itself with the nonce after its transaction's, and the
			// delegation stays when the call reverts.
			let reverts = H160::repeat_byte(9);
			pallet_evm::AccountCodes::<Test>::insert(reverts, vec![0x60, 0, 0x60, 0, 0xfd]);
			let call = EIP1559Transaction { action: TransactionAction::Call(reverts), ..tx(3) };
			let own = authorization(ALICE, &alice, target, 4);
			assert_ok!(apply(signed_with(call, ALICE, &alice, None, &[own])));
			let (_, _, receipt) = pallet_ethereum::Pending::<Test>::get(3).unwrap();
			let ethereum::ReceiptV4::EIP1559(receipt) = receipt else { panic!("not EIP-1559") };
			assert_eq!(receipt.status_code, 0);
			assert_eq!(pallet_evm::AccountCodes::<Test>::get(h160(ALICE)), delegation(target));
			assert_eq!(System::account_nonce(ALICE), 5);

			// Delegating to the zero address clears the code.
			let clear = authorization(BOB, &bob, H160::zero(), 1);
			assert_ok!(apply(signed_with(tx(5), ALICE, &alice, None, &[clear])));
			assert!(pallet_evm::AccountCodes::<Test>::get(h160(BOB)).is_empty());

			// The Recovery key does not delegate: it only manages keys.
			let gas_limit = 21_000 + ML_EXTRA_GAS + SLH_EXTRA_GAS + PER_AUTHORIZATION;
			let recovery = authorization(BOB, &bob_recovery, target, 2);
			let tx = EIP1559Transaction { gas_limit: gas_limit.into(), ..tx(6) };
			assert_ok!(apply(signed_with(tx, ALICE, &alice, None, &[recovery])));
			// The sixth in the block: the self-delegation took nonce 4.
			assert_eq!(used(5), gas_limit);
			assert!(pallet_evm::AccountCodes::<Test>::get(h160(BOB)).is_empty());
		});
	}

	#[test]
	fn a_new_pq_account_can_delegate_itself_in_its_first_transaction() {
		new_test_ext().execute_with(|| {
			let key = TestKey::ml(3);
			let who = AccountId::from(pq_signatures::pq_address(MlDsa65, &key.public()));
			assert_ok!(Balances::force_set_balance(RuntimeOrigin::root(), who, 10_000_000));
			let gas_limit = 21_000 + 2 * ML_EXTRA_GAS + ML_INIT_GAS + PER_AUTHORIZATION;
			let tx = EIP1559Transaction { gas_limit: gas_limit.into(), ..transfer(who, MlDsa65) };
			let target = H160::repeat_byte(7);
			// Its key is set before the authorization is checked; the transaction takes nonce 0.
			let own = authorization(who, &key, target, 1);
			assert_ok!(apply(signed_with(tx, who, &key, Some(&key.public()), &[own])));
			assert_eq!(
				pallet_evm::AccountCodes::<Test>::get(h160(who)),
				[&[0xef, 0x01, 0x00][..], target.as_bytes()].concat()
			);
		});
	}

	#[test]
	fn a_feeless_call_pays() {
		new_test_ext().execute_with(|| {
			let alice = register_ml(ALICE);
			let tx = EIP1559Transaction {
				action: TransactionAction::Call(FEELESS),
				value: 0.into(),
				..transfer(ALICE, MlDsa65)
			};
			// An ordinary Ethereum transaction may make it for nothing.
			assert!(<Test as pallet_evm::Config>::FeelessCallFilter::is_feeless(
				h160(ALICE),
				Some(FEELESS),
				&[]
			));

			let free = EIP1559Transaction { max_fee_per_gas: 0.into(), ..tx.clone() };
			let call = signed_with(free, ALICE, &alice, None, &[]);
			let too_low = custom(TransactionValidationError::GasPriceTooLow);
			assert_eq!(check(&call), Err(too_low));
			// `pallet_ethereum`'s own checks do not exempt it either.
			let info = RuntimeCall::from(call.clone()).get_dispatch_info();
			assert_eq!(call.validate_self_contained(&h160(ALICE), &info, 0), Some(Err(too_low)));
			assert_eq!(
				call.pre_dispatch_self_contained(&h160(ALICE), &info, 0),
				Some(Err(too_low))
			);

			let before = Balances::free_balance(ALICE);
			assert_ok!(apply(signed_with(tx, ALICE, &alice, None, &[])));
			assert_eq!(before - Balances::free_balance(ALICE), (21_000 + ML_EXTRA_GAS) * GAS_PRICE);
		});
	}

	#[test]
	fn authorizations_are_checked_for_their_shape_and_covered_by_the_signature() {
		new_test_ext().execute_with(|| {
			let alice = register_ml(ALICE);
			let auth = authorization(BOB, &TestKey::ml(2), H160::repeat_byte(7), 0);
			let gas_limit = 21_000 + 2 * ML_EXTRA_GAS + PER_AUTHORIZATION;
			let tx = EIP1559Transaction { gas_limit: gas_limit.into(), ..transfer(ALICE, MlDsa65) };
			let with = |tx: EIP1559Transaction, auth: &PqAuthorization| {
				signed_with(tx, ALICE, &alice, None, &[auth.clone()])
			};
			assert_eq!(check(&with(tx.clone(), &auth)), Ok(h160(ALICE)));

			let short =
				PqAuthorization { signature: vec![0; 10].try_into().unwrap(), ..auth.clone() };
			let cases = [
				(
					with(
						EIP1559Transaction { action: TransactionAction::Create, ..tx.clone() },
						&auth,
					),
					InvalidTransaction::Call.into(),
				),
				(
					with(EIP1559Transaction { max_fee_per_gas: 0.into(), ..tx.clone() }, &auth),
					custom(TransactionValidationError::GasPriceTooLow),
				),
				(with(tx.clone(), &short), custom(TransactionValidationError::InvalidSignature)),
				(
					with(
						EIP1559Transaction { gas_limit: (gas_limit - 1).into(), ..tx.clone() },
						&auth,
					),
					custom(TransactionValidationError::GasLimitTooLow),
				),
			];
			for (call, error) in cases {
				assert_eq!(check(&call), Err(error));
			}

			// The pool's and the block's checks count EIP-7702's gas per authorization.
			let data = EIP1559Transaction { input: vec![1; 100], ..tx.clone() };
			let call = with(data, &auth);
			assert_ok!(check(&call));
			let info = RuntimeCall::from(call.clone()).get_dispatch_info();
			assert_eq!(
				call.validate_self_contained(&h160(ALICE), &info, 0),
				Some(Err(custom(TransactionValidationError::GasLimitTooLow)))
			);

			// The sender's signature covers the authorizations.
			let Call::transact { transaction, signature, .. } = with(tx, &auth);
			let other = PqAuthorization { address: H160::repeat_byte(8), ..auth };
			let swapped = Call::<Test>::transact {
				transaction,
				signature,
				public: None,
				authorizations: vec![other].try_into().unwrap(),
			};
			assert_eq!(check(&swapped), Err(custom(TransactionValidationError::InvalidSignature)));

			assert_eq!(
				PqTransaction::transaction_extra_gas(
					MlDsa65,
					false,
					false,
					&[authorization(BOB, &TestKey::slh(3), H160::zero(), 0)]
				),
				ML_EXTRA_GAS + SLH_EXTRA_GAS
			);
		});
	}
}
