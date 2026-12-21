//! Benchmarks for `pallet-pq-account`.
//!
//! Signature verification dominates every call, and an SLH-DSA-SHA2-192s verify costs several
//! ML-DSA-65 verifies, so the weights take the number of SLH-DSA signatures (`s`) as a
//! component. The signatures are made in the setup with real keys
//! (`pq_signatures::testing::TestKey`).
//!
//! The key benchmarks measure the `do_*` functions, which the extrinsics and the precompile
//! share; `charge_storage` measures the native path's storage charge on its own, since the
//! precompile records storage gas instead.
//!
//! Generate the weights with `--steps 3 --output-analysis median-slopes`: three steps measure
//! `set_pq_key` at `s = 1` (every key addition), and min-squares fits `register_pq_keys` with a
//! base cost that undercounts registering both keys by ~110 µs.

#![cfg(feature = "runtime-benchmarks")]

use super::*;
use alloc::vec;
use frame_benchmarking::v2::*;
use pq_signatures::testing::TestKey;
use KeyRole::Routine;

fn new_key<T: Config>(who: &T::AccountId, key: &TestKey) -> NewPqKey {
	NewPqKey {
		scheme: key.scheme(),
		role: Routine,
		public: key.public().try_into().expect("scheme length"),
		pop_sig: key.sign(&Pallet::<T>::pop_message(who)).try_into().expect("scheme length"),
	}
}

/// Stores an ML-DSA and an SLH-DSA Routine key, without verifying anything.
fn store_keys<T: Config>(who: &T::AccountId, ml: &TestKey, slh: &TestKey) {
	let mut info = PqAccountInfo::default();
	for key in [ml, slh] {
		info.keys.try_push((key.scheme(), Routine)).expect("<= MAX_PQ_KEYS");
		PqPublicKeyOf::<T>::insert(who, key.scheme(), PqPublicKey::truncate_from(key.public()));
	}
	PqAccountOf::<T>::insert(who, info);
}

fn auth_sig<T: Config>(who: &T::AccountId, key: &TestKey, action: &AuthAction) -> PqSignature {
	let nonce = PqAccountOf::<T>::get(who).map_or(0, |a| a.nonce);
	key.sign(&Pallet::<T>::auth_message(who, nonce, action))
		.try_into()
		.expect("scheme length")
}

#[benchmarks]
mod benchmarks {
	use super::*;

	/// `m` ML-DSA keys and `s` SLH-DSA keys (one key per scheme).
	#[benchmark]
	fn register_pq_keys(m: Linear<0, 1>, s: Linear<0, 1>) -> Result<(), BenchmarkError> {
		let who: T::AccountId = whitelisted_caller();
		let mut keys = Vec::new();
		if m == 1 {
			keys.push(new_key::<T>(&who, &TestKey::ml(1)));
		}
		if s == 1 {
			keys.push(new_key::<T>(&who, &TestKey::slh(1)));
		}

		#[block]
		{
			Pallet::<T>::do_register_pq_keys(&who, keys)?;
		}

		assert_eq!(PqAccountOf::<T>::get(&who).expect("registered").keys.len(), (m + s) as usize);
		Ok(())
	}

	/// `s` of the two signatures (authorization, proof of possession) are SLH-DSA: the ML-DSA
	/// key is replaced by itself (0) or by the SLH-DSA key (1), or the SLH-DSA key replaces
	/// itself (2). Adding a key does the same reads and writes; only its charge differs.
	#[benchmark]
	fn set_pq_key(s: Linear<0, 2>) -> Result<(), BenchmarkError> {
		let who: T::AccountId = whitelisted_caller();
		let (ml, slh) = (TestKey::ml(1), TestKey::slh(1));
		store_keys::<T>(&who, &ml, &slh);
		let auth = if s == 0 { &ml } else { &slh };
		let new = new_key::<T>(&who, &if s == 2 { TestKey::slh(2) } else { TestKey::ml(2) });
		let action = AuthAction::Set {
			scheme: new.scheme,
			role: new.role,
			public_hash: H256(sp_io::hashing::keccak_256(&new.public)),
		};
		let sig = auth_sig::<T>(&who, auth, &action);

		#[block]
		{
			Pallet::<T>::do_set_pq_key(&who, new, auth.scheme(), &sig)?;
		}

		assert_eq!(PqAccountOf::<T>::get(&who).expect("registered").nonce, 1);
		Ok(())
	}

	/// `s` = 1 if the authorizing key is SLH-DSA. Each key removes the other.
	#[benchmark]
	fn remove_pq_key(s: Linear<0, 1>) -> Result<(), BenchmarkError> {
		let who: T::AccountId = whitelisted_caller();
		let (ml, slh) = (TestKey::ml(1), TestKey::slh(1));
		store_keys::<T>(&who, &ml, &slh);
		let (auth, removed) = if s == 1 { (&slh, &ml) } else { (&ml, &slh) };
		let sig = auth_sig::<T>(&who, auth, &AuthAction::Remove { scheme: removed.scheme() });

		#[block]
		{
			Pallet::<T>::do_remove_pq_key(&who, removed.scheme(), auth.scheme(), &sig)?;
		}

		assert!(PqPublicKeyOf::<T>::get(&who, removed.scheme()).is_none());
		Ok(())
	}

	/// A signature by an account's key ([`Pallet::verify_message`]): the header, disabled-scheme
	/// and key reads, and the verify. `s` = 1 if the SLH-DSA key signed. A PQ transaction's
	/// signature check (`pallet-pq-transaction`) costs the same, plus the sender's balance read.
	#[benchmark]
	fn verify_pq_signature(s: Linear<0, 1>) -> Result<(), BenchmarkError> {
		let who: T::AccountId = whitelisted_caller();
		let (ml, slh) = (TestKey::ml(1), TestKey::slh(1));
		store_keys::<T>(&who, &ml, &slh);
		let key = if s == 1 { &slh } else { &ml };
		let hash = [7u8; 32];
		let sig = key.sign(&[MSG_DOMAIN, &hash].concat());
		let verified;

		#[block]
		{
			verified = Pallet::<T>::verify_message(&who, &hash, key.scheme(), &sig);
		}

		assert!(verified);
		Ok(())
	}

	/// The native path's storage charge: withdraw and hand to `OnStorageCharge`.
	#[benchmark]
	fn charge_storage() -> Result<(), BenchmarkError> {
		let who: T::AccountId = whitelisted_caller();
		let amount = Pallet::<T>::storage_charge(2_014);
		let _ = <T as Config>::Currency::deposit(
			&who,
			amount.saturating_add(<T as Config>::Currency::minimum_balance()),
			Precision::BestEffort,
		);

		#[block]
		{
			Pallet::<T>::charge_storage(&who, 2_014)?;
		}

		assert_eq!(
			<T as Config>::Currency::balance(&who),
			<T as Config>::Currency::minimum_balance()
		);
		Ok(())
	}

	#[benchmark]
	fn set_scheme_status() -> Result<(), BenchmarkError> {
		let origin =
			T::GovernanceOrigin::try_successful_origin().map_err(|_| BenchmarkError::Weightless)?;

		#[extrinsic_call]
		_(origin as T::RuntimeOrigin, PqScheme::MlDsa65, false);

		assert_eq!(DisabledSchemes::<T>::get().to_vec(), vec![PqScheme::MlDsa65]);
		Ok(())
	}

	/// `s` = 1 if the authorizing key is SLH-DSA.
	#[benchmark]
	fn disable_ecdsa(s: Linear<0, 1>) -> Result<(), BenchmarkError> {
		let who: T::AccountId = whitelisted_caller();
		let (ml, slh) = (TestKey::ml(1), TestKey::slh(1));
		store_keys::<T>(&who, &ml, &slh);
		let auth = if s == 1 { &slh } else { &ml };
		let sig = auth_sig::<T>(&who, auth, &AuthAction::DisableEcdsa);

		#[block]
		{
			Pallet::<T>::do_disable_ecdsa(&who, auth.scheme(), &sig)?;
		}

		assert!(PqAccountOf::<T>::get(&who).expect("registered").ecdsa_disabled);
		Ok(())
	}

	/// `g` guardians, each holding a PQ key. The runtime's `FreezeGuardians` reads come on top.
	#[benchmark]
	fn freeze_ecdsa(g: Linear<0, 100>) -> Result<(), BenchmarkError> {
		let guardians: Vec<T::AccountId> = (0..g).map(|i| account("guardian", i, 0)).collect();
		for who in &guardians {
			PqAccountOf::<T>::insert(who, init_header(PqScheme::MlDsa65));
		}
		// The harness moves block 0 to 1 after this setup, so set the block here.
		frame_system::Pallet::<T>::set_block_number(1u32.into());
		let at = 2u32.into();

		#[block]
		{
			Pallet::<T>::do_freeze_ecdsa(at, &guardians)?;
		}

		assert_eq!(EcdsaFreezeAt::<T>::get(), Some(at));
		Ok(())
	}

	impl_benchmark_test_suite!(Pallet, crate::mock::new_test_ext(), crate::mock::Test);
}
