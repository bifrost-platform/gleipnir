//! Node-side support for PQ transactions.
//!
//! [`PqEthConfig`] makes the Ethereum RPC accept PQ transactions: `eth_sendRawTransaction` takes
//! their envelope (type [`PQ_TX_TYPE`]), which the runtime turns into `PqTransaction::transact`,
//! and the pool views (`eth_getTransactionByHash`, `txpool_*`, …) show their sender, which their
//! record's signature names. Pass it to `fc_rpc::Eth` and `fc_rpc::TxPool` with
//! `replace_config`. The runtime must implement [`PqTransactionApi`].
//!
//! A PQ transaction's record is an EIP-1559 transaction, so the RPC shows it as type 2, which
//! Ethereum tools read. Its transaction object adds the fields that carry its authorization, and
//! its receipt the first two:
//!
//! - `pqType`: [`PQ_TX_TYPE`], `"0x50"`.
//! - `pqScheme`: the scheme's id, as in the envelope: `"0x1"` ML-DSA-65, `"0x2"` SLH-DSA.
//! - `pqSignature`: the PQ signature.
//! - `pqPublicKey`: the public key the envelope attached, if it did.
//! - `pqAuthorizationList`: its EIP-7702 authorizations signed by PQ keys, if it carries any:
//!   `{chainId, address, nonce, authority, scheme, signature}` each. The standard
//!   `authorizationList` would make Ethereum libraries recover an ECDSA signer.
//!
//! A block's transaction gets them only if the runtime recorded the address in its signature as its
//! sender. An ECDSA transaction can have a signature of the same form, but another sender: this
//! runtime refuses one, but the chain may hold some from before it took PQ transactions.
//!
//! The last three come from the extrinsic that carries the transaction, so they are missing when
//! the node no longer has the block's body.
//!
//! `eth_call` and `eth_estimateGas` take a request's PQ authorizations in `pqAuthorizationList`,
//! in the form above, at most `MAX_PQ_AUTHORIZATIONS`. Its `scheme` and `signature` may be left
//! out, as they are not checked: the RPC applies an authorization as a transaction would (chain
//! id, nonce, no other code), and raises its authority's nonce if the `RuntimeStorageOverride`
//! can write storage. A contract creation that carries any is refused.

use std::{collections::BTreeMap, marker::PhantomData};

use ethereum::EIP1559Transaction;
use fc_rpc::{Carriers, EthereumTransaction, RequestAuthorization};
use fc_rpc_core::types::ExtraFields;
use pallet_pq_transaction::PqTransactionApi;
use parity_scale_codec::{Compact, Decode, DecodeAll, Encode};
use pq_signatures::{
	eth::{
		encode_envelope, pq_sender, record_sender, PqAuthorization, MAX_PQ_AUTHORIZATIONS,
		PQ_TX_TYPE,
	},
	PqPublicKey, PqScheme, PqSignature,
};
use sc_client_api::BlockBackend;
use sp_api::ProvideRuntimeApi;
use sp_core::{bytes::to_hex, H160, H256, U256};
use sp_runtime::traits::Block as BlockT;

/// `Inner`, the node's own Ethereum RPC config, plus PQ transactions.
pub struct PqEthConfig<Inner>(PhantomData<Inner>);

impl<B, C, Inner> fc_rpc::EthConfig<B, C> for PqEthConfig<Inner>
where
	B: BlockT,
	C: ProvideRuntimeApi<B> + BlockBackend<B>,
	C::Api: PqTransactionApi<B>,
	Inner: fc_rpc::EthConfig<B, C>,
{
	type EstimateGasAdapter = Inner::EstimateGasAdapter;
	type RuntimeStorageOverride = Inner::RuntimeStorageOverride;

	fn convert_raw_transaction(
		client: &C,
		at: B::Hash,
		bytes: &[u8],
	) -> Option<Result<(B::Extrinsic, H256), String>> {
		if bytes.first() != Some(&PQ_TX_TYPE) {
			return Inner::convert_raw_transaction(client, at, bytes);
		}
		Some(match client.runtime_api().convert_pq_transaction(at, bytes.to_vec()) {
			Ok(Some(converted)) => Ok(converted),
			Ok(None) => Err("decode transaction failed".into()),
			Err(err) => Err(format!("runtime call failed: {err}")),
		})
	}

	fn pending_sender(transaction: &EthereumTransaction) -> Option<H160> {
		pq_sender(transaction)
			.map(|(from, _)| from)
			.or_else(|| Inner::pending_sender(transaction))
	}

	fn transaction_fields(
		client: &C,
		carriers: Carriers<'_, B>,
		transactions: &[EthereumTransaction],
		senders: &[H160],
	) -> Vec<ExtraFields> {
		let mut fields = Inner::transaction_fields(client, carriers, transactions, senders);
		if transactions
			.iter()
			.zip(senders)
			.all(|(tx, from)| pq_scheme(tx, *from).is_none())
		{
			return fields;
		}
		let (at, extrinsics) = match carriers {
			Carriers::Block(hash) =>
				(hash, client.block_body(hash).ok().flatten().unwrap_or_default()),
			Carriers::Pool(at, collect) => (at, collect()),
		};
		let carried = transact_prefix(client, at, transactions)
			.map(|prefix| {
				extrinsics
					.iter()
					.filter_map(|extrinsic| transact_arguments(&extrinsic.encode(), &prefix))
					.collect()
			})
			.unwrap_or_default();
		add_pq_fields(&mut fields, transactions, senders, carried);
		fields
	}

	fn receipt_fields(transaction: &EthereumTransaction, sender: H160) -> ExtraFields {
		let mut fields = Inner::receipt_fields(transaction, sender);
		if let Some(scheme) = pq_scheme(transaction, sender) {
			fields.extend(record_fields(scheme));
		}
		fields
	}

	fn request_authorizations(fields: &ExtraFields) -> Result<Vec<RequestAuthorization>, String> {
		let mut authorizations = Inner::request_authorizations(fields)?;
		if let Some(list) = fields.get("pqAuthorizationList") {
			authorizations.extend(request_pq_authorizations(list)?);
		}
		Ok(authorizations)
	}
}

/// The scheme of `transaction`, sent by `sender`, if it is a PQ transaction: one whose signature
/// names `sender`.
fn pq_scheme(transaction: &EthereumTransaction, sender: H160) -> Option<PqScheme> {
	pq_sender(transaction).and_then(|(from, scheme)| (from == sender).then_some(scheme))
}

/// The authorizations in a request's `pqAuthorizationList`.
fn request_pq_authorizations(
	list: &serde_json::Value,
) -> Result<Vec<RequestAuthorization>, String> {
	let items = list.as_array().ok_or("pqAuthorizationList: not a list")?;
	if items.len() > MAX_PQ_AUTHORIZATIONS as usize {
		return Err(format!("pqAuthorizationList: more than {MAX_PQ_AUTHORIZATIONS} items"));
	}
	items
		.iter()
		.map(|item| {
			let field = |name: &str| {
				item.get(name).ok_or_else(|| format!("pqAuthorizationList: no {name}"))
			};
			let address = |name: &str| {
				serde_json::from_value(field(name)?.clone())
					.map_err(|_| format!("pqAuthorizationList: invalid {name}"))
			};
			Ok(RequestAuthorization {
				chain_id: quantity(field("chainId")?)?
					.try_into()
					.map_err(|_| "pqAuthorizationList: chainId over 64 bits".to_string())?,
				address: address("address")?,
				nonce: quantity(field("nonce")?)?,
				authority: address("authority")?,
			})
		})
		.collect()
}

/// A quantity: a hex string, as the RPC writes one, or a number.
fn quantity(value: &serde_json::Value) -> Result<U256, String> {
	let invalid = || format!("pqAuthorizationList: invalid quantity {value}");
	match value {
		serde_json::Value::Number(number) => number.as_u64().map(U256::from).ok_or_else(invalid),
		serde_json::Value::String(text) => text
			.strip_prefix("0x")
			.filter(|digits| !digits.is_empty())
			.and_then(|digits| U256::from_str_radix(digits, 16).ok())
			.ok_or_else(invalid),
		_ => Err(invalid()),
	}
}

/// The arguments of `PqTransaction::transact`: the record, the signature, the public key and the
/// authorizations.
type TransactArguments =
	(EIP1559Transaction, PqSignature, Option<PqPublicKey>, Vec<PqAuthorization>);

/// Adds to `fields`, one map per transaction, the fields of the PQ transactions among
/// `transactions`, sent by `senders`, whose signatures the `carried` calls hold.
fn add_pq_fields(
	fields: &mut Vec<ExtraFields>,
	transactions: &[EthereumTransaction],
	senders: &[H160],
	carried: Vec<TransactArguments>,
) {
	let mut signed: BTreeMap<H256, _> = carried
		.into_iter()
		.map(|(record, signature, public, authorizations)| {
			(record.hash(), (signature, public, authorizations))
		})
		.collect();
	fields.resize(transactions.len(), ExtraFields::new());
	for ((fields, transaction), sender) in fields.iter_mut().zip(transactions).zip(senders) {
		let Some(scheme) = pq_scheme(transaction, *sender) else { continue };
		fields.extend(record_fields(scheme));
		let Some((signature, public, authorizations)) = signed.remove(&transaction.hash()) else {
			continue;
		};
		fields.insert("pqSignature".into(), to_hex(&signature, false).into());
		if let Some(public) = public {
			fields.insert("pqPublicKey".into(), to_hex(&public, false).into());
		}
		if !authorizations.is_empty() {
			let list = authorizations.iter().map(authorization_fields).collect();
			fields.insert("pqAuthorizationList".into(), serde_json::Value::Array(list));
		}
	}
}

fn authorization_fields(authorization: &PqAuthorization) -> serde_json::Value {
	serde_json::json!({
		"chainId": format!("{:#x}", authorization.chain_id),
		"address": authorization.address,
		"nonce": format!("{:#x}", authorization.nonce),
		"authority": authorization.authority,
		"scheme": format!("{:#x}", authorization.scheme.using_encoded(|id| id[0])),
		"signature": to_hex(&authorization.signature, false),
	})
}

/// The fields a PQ transaction's record gives.
fn record_fields(scheme: PqScheme) -> ExtraFields {
	let id = scheme.using_encoded(|id| id[0]);
	ExtraFields::from([
		("pqType".into(), format!("{PQ_TX_TYPE:#x}").into()),
		("pqScheme".into(), format!("{id:#x}").into()),
	])
}

/// What a `PqTransaction::transact` extrinsic starts with after its length, as the runtime at
/// `at` builds one: its version byte and its call's pallet and call indexes. `None` if the
/// runtime does not build one for the first PQ record in `transactions`.
fn transact_prefix<B, C>(
	client: &C,
	at: B::Hash,
	transactions: &[EthereumTransaction],
) -> Option<[u8; 3]>
where
	B: BlockT,
	C: ProvideRuntimeApi<B>,
	C::Api: PqTransactionApi<B>,
{
	let (record, from, scheme) = transactions.iter().find_map(|transaction| match transaction {
		EthereumTransaction::EIP1559(record) =>
			record_sender(record).map(|(from, scheme)| (record, from, scheme)),
		_ => None,
	})?;
	// Converting checks no signature, so an empty one does.
	let envelope = encode_envelope(record, from, scheme, &[], None, &[]);
	let (extrinsic, _) = client.runtime_api().convert_pq_transaction(at, envelope).ok()??;
	let encoded = extrinsic.encode();
	let mut input = &encoded[..];
	Compact::<u32>::decode(&mut input).ok()?;
	input.get(..3)?.try_into().ok()
}

/// The arguments of the encoded `extrinsic` if it is a `PqTransaction::transact` extrinsic: one
/// that starts with `prefix`, from [`transact_prefix`]. A runtime from before authorizations has
/// no fourth argument.
fn transact_arguments(extrinsic: &[u8], prefix: &[u8; 3]) -> Option<TransactArguments> {
	let mut input = extrinsic;
	let length = Compact::<u32>::decode(&mut input).ok()?.0 as usize;
	if input.len() != length {
		return None;
	}
	let arguments = input.strip_prefix(prefix)?;
	DecodeAll::decode_all(&mut &arguments[..]).ok().or_else(|| {
		let (record, signature, public) = DecodeAll::decode_all(&mut &arguments[..]).ok()?;
		Some((record, signature, public, Vec::new()))
	})
}

#[cfg(test)]
mod tests {
	use super::*;
	use pq_signatures::eth::record_signature;
	use serde_json::json;

	fn record(nonce: u64) -> EIP1559Transaction {
		EIP1559Transaction {
			chain_id: 0xbfc,
			nonce: nonce.into(),
			max_priority_fee_per_gas: 0.into(),
			max_fee_per_gas: 1.into(),
			gas_limit: 21_000.into(),
			action: ethereum::TransactionAction::Call(H160::repeat_byte(2)),
			value: 1.into(),
			input: vec![],
			access_list: vec![],
			signature: record_signature(PqScheme::MlDsa65, H160::repeat_byte(1)),
		}
	}

	/// A bare extrinsic calling `PqTransaction::transact`, if it is pallet 89's call 0.
	const TRANSACT: [u8; 3] = [4, 89, 0];

	/// An encoded extrinsic that starts with `prefix` (version, pallet, call), then `arguments`.
	fn extrinsic(prefix: [u8; 3], arguments: impl Encode) -> Vec<u8> {
		let mut extrinsic = prefix.to_vec();
		arguments.encode_to(&mut extrinsic);
		extrinsic.encode()
	}

	#[test]
	fn pq_transactions_show_their_signature() {
		let signature = PqSignature::truncate_from(vec![7; 3309]);
		let public = PqPublicKey::truncate_from(vec![8; 1952]);
		let ecdsa = EthereumTransaction::EIP1559(EIP1559Transaction {
			signature: ethereum::eip1559::TransactionSignature::new(
				true,
				H256::repeat_byte(3),
				H256::repeat_byte(4),
			)
			.unwrap(),
			..record(9)
		});
		let transactions = [
			ecdsa,
			EthereumTransaction::EIP1559(record(0)),
			EthereumTransaction::EIP1559(record(1)),
			EthereumTransaction::EIP1559(record(2)),
			EthereumTransaction::EIP1559(record(3)),
		];
		// The last one is an ECDSA transaction whose signature names another account.
		let sender = H160::repeat_byte(1);
		let senders = [H160::repeat_byte(9), sender, sender, sender, H160::repeat_byte(9)];
		let authorization = PqAuthorization {
			chain_id: 0xbfc,
			address: H160::repeat_byte(5),
			nonce: 3,
			authority: H160::repeat_byte(6),
			scheme: PqScheme::SlhDsaSha2_192s,
			signature: PqSignature::truncate_from(vec![9; 16_224]),
		};
		// The block carries no call for the last two.
		let carried = vec![
			(record(0), signature.clone(), Some(public.clone()), vec![]),
			(record(1), signature.clone(), None, vec![authorization.clone()]),
		];

		let mut fields = Vec::new();
		add_pq_fields(&mut fields, &transactions, &senders, carried);

		let fields: Vec<_> = fields.into_iter().map(|f| serde_json::to_value(f).unwrap()).collect();
		let signature = to_hex(&signature, false);
		assert_eq!(fields[0], json!({}));
		assert_eq!(
			fields[1],
			json!({
				"pqType": "0x50",
				"pqScheme": "0x1",
				"pqSignature": signature,
				"pqPublicKey": to_hex(&public, false),
			})
		);
		assert_eq!(
			fields[2],
			json!({
				"pqType": "0x50",
				"pqScheme": "0x1",
				"pqSignature": signature,
				"pqAuthorizationList": [{
					"chainId": "0xbfc",
					"address": "0x0505050505050505050505050505050505050505",
					"nonce": "0x3",
					"authority": "0x0606060606060606060606060606060606060606",
					"scheme": "0x2",
					"signature": to_hex(&authorization.signature, false),
				}],
			})
		);
		assert_eq!(fields[3], json!({ "pqType": "0x50", "pqScheme": "0x1" }));
		assert_eq!(fields[4], json!({}));
	}

	#[test]
	fn only_transact_extrinsics_carry_pq_transactions() {
		let signature = PqSignature::truncate_from(vec![7; 3309]);
		let arguments = (record(0), &signature, None::<PqPublicKey>, Vec::<PqAuthorization>::new());
		let mut trailing = extrinsic(TRANSACT, &arguments);
		trailing.push(0);

		assert_eq!(
			transact_arguments(&extrinsic(TRANSACT, &arguments), &TRANSACT),
			Some((record(0), signature.clone(), None, vec![]))
		);
		// A runtime's from before authorizations.
		let old = (record(0), &signature, None::<PqPublicKey>);
		assert_eq!(
			transact_arguments(&extrinsic(TRANSACT, old), &TRANSACT),
			Some((record(0), signature.clone(), None, vec![]))
		);
		// Another pallet's or call's arguments, even ones that decode as `transact`'s.
		assert_eq!(transact_arguments(&extrinsic([4, 90, 0], &arguments), &TRANSACT), None);
		assert_eq!(transact_arguments(&extrinsic([4, 89, 1], &arguments), &TRANSACT), None);
		// Signed rather than bare.
		assert_eq!(transact_arguments(&extrinsic([0x84, 89, 0], &arguments), &TRANSACT), None);
		assert_eq!(transact_arguments(&trailing, &TRANSACT), None);
		assert_eq!(transact_arguments(&extrinsic(TRANSACT, 42u32), &TRANSACT), None);
		assert_eq!(transact_arguments(&[], &TRANSACT), None);
	}

	#[test]
	fn requests_carry_pq_authorizations() {
		// The transaction object's form, and numbers, without a scheme or signature.
		let list = json!([
			{
				"chainId": "0xbfc",
				"address": "0x0505050505050505050505050505050505050505",
				"nonce": "0x3",
				"authority": "0x0606060606060606060606060606060606060606",
				"scheme": "0x1",
				"signature": "0x00",
			},
			{
				"chainId": 0,
				"address": "0x0000000000000000000000000000000000000000",
				"nonce": 4,
				"authority": "0x0606060606060606060606060606060606060606",
			},
		]);
		assert_eq!(
			request_pq_authorizations(&list),
			Ok(vec![
				RequestAuthorization {
					chain_id: 0xbfc,
					address: H160::repeat_byte(5),
					nonce: 3.into(),
					authority: H160::repeat_byte(6),
				},
				RequestAuthorization {
					chain_id: 0,
					address: H160::zero(),
					nonce: 4.into(),
					authority: H160::repeat_byte(6),
				},
			])
		);

		let item = |nonce: serde_json::Value| {
			json!({
				"chainId": "0x1",
				"address": "0x0505050505050505050505050505050505050505",
				"nonce": nonce,
				"authority": "0x0606060606060606060606060606060606060606",
			})
		};
		assert!(request_pq_authorizations(&json!([item(json!("0x"))])).is_err());
		assert!(request_pq_authorizations(&json!([item(json!("3"))])).is_err());
		assert!(request_pq_authorizations(&json!([{ "chainId": "0x1" }])).is_err());
		assert!(request_pq_authorizations(&json!({})).is_err());
		let nine = vec![item(json!("0x0")); MAX_PQ_AUTHORIZATIONS as usize + 1];
		assert!(request_pq_authorizations(&serde_json::Value::Array(nine)).is_err());
	}
}
