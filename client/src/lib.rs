//! Node-side support for PQ transactions.
//!
//! [`PqEthConfig`] makes the Ethereum RPC accept PQ transactions: `eth_sendRawTransaction` takes
//! their envelope (type [`PQ_TX_TYPE`]), which the runtime turns into `PqTransaction::transact`,
//! and the pool views (`eth_getTransactionByHash`, `txpool_*`, …) show their sender, which their
//! record's signature names. Pass it to `fc_rpc::Eth` and `fc_rpc::TxPool` with
//! `replace_config`. The runtime must implement [`PqTransactionApi`].

use std::marker::PhantomData;

use pallet_pq_transaction::PqTransactionApi;
use pq_signatures::eth::{pq_sender, PQ_TX_TYPE};
use sp_api::ProvideRuntimeApi;
use sp_core::{H160, H256};
use sp_runtime::traits::Block as BlockT;

/// `Inner`, the node's own Ethereum RPC config, plus PQ transactions.
pub struct PqEthConfig<Inner>(PhantomData<Inner>);

impl<B, C, Inner> fc_rpc::EthConfig<B, C> for PqEthConfig<Inner>
where
	B: BlockT,
	C: ProvideRuntimeApi<B>,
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

	fn pending_sender(transaction: &fc_rpc::EthereumTransaction) -> Option<H160> {
		pq_sender(transaction)
			.map(|(from, _)| from)
			.or_else(|| Inner::pending_sender(transaction))
	}
}
