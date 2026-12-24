<div align="center">

# Gleipnir

**Pluggable post-quantum signatures for Substrate chains with a Frontier EVM.**<br/>Keep your Ethereum addresses. Plug in the signature schemes you choose.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE) [![Rust](https://img.shields.io/badge/rust-1.94-orange.svg)](rust-toolchain.toml) [![polkadot-sdk](https://img.shields.io/badge/polkadot--sdk-stable2611-E6007A.svg)](#dependencies) [![Status](https://img.shields.io/badge/status-work%20in%20progress-orange.svg)](#security)

[Overview](#overview) • [Architecture](#architecture) • [Quick start](#quick-start) • [Integration](#integrating-into-a-runtime) • [Specification](#specification) • [Security](#security)

</div>

> [!WARNING]
> **Work in progress, experimental and unaudited.** APIs, storage layouts and signed-message formats may still change, without migrations, before a first release. The scheme implementations it ships with (RustCrypto `ml-dsa`, `slh-dsa`) are pre-1.0 and unaudited as well. Do not use it on a chain that holds real value before an independent security review.

## Overview

A large enough quantum computer breaks ECDSA, and with it every account on an EVM chain. Gleipnir lets a Substrate chain running the Frontier EVM (`AccountId20`) move its accounts to post-quantum signature schemes of its choice, **without changing a single address**: balances, staking positions and contract roles stay where they are.

- 🔑 **Same address, new keys.** An account registers PQ public keys next to its ECDSA key.
- 🆕 **PQ-only accounts.** An account can start from a PQ key alone; its first transaction creates it.
- ⛓️ **Substrate and Ethereum transactions.** Sign extrinsics with a PQ key, or send PQ-signed transactions with `eth_sendRawTransaction`. They land in EVM blocks as standard EIP-1559 records with receipts and logs, so explorers, indexers and wallets keep working.
- 🪪 **EIP-7702 with PQ keys.** A PQ transaction can carry EIP-7702 authorizations signed by PQ keys, so a PQ account can delegate to a smart-wallet contract.
- 🛡️ **Roles and recovery.** Routine keys sign transactions; an optional Recovery key, ideally of another scheme, only manages keys.
- 🔒 **Turn ECDSA off.** An account can switch its own ECDSA off for good, and governance can switch it off for every account from a set block (the freeze). Its ECDSA transactions, EIP-7702 authorizations and `ecrecover` results then stop counting.
- 🧩 **Any signature scheme.** Nothing outside one enum assumes an algorithm: keys, addresses, transactions and precompiles name a scheme by a one-byte ID. Adding a scheme is purely additive, and governance can switch off a broken one chain-wide.
- 📜 **Contract verification.** `verify` and `verifyWithKey` precompiles, the PQ counterpart of `ecrecover`.
- 💾 **Pay for what you store.** Key storage is charged in the fee or as EVM storage gas; no deposits to reclaim.

### Included schemes

The framework is scheme-agnostic. It ships with two NIST-standardized schemes as the first candidates; a chain can turn either off, or add its own.

| ID | Scheme | Standard | Public key | Signature | Suggested role |
|:--:|--------|----------|-----------:|----------:|----------------|
| `1` | ML-DSA-65 | FIPS 204, NIST category 3 | 1,952 B | 3,309 B | Routine |
| `2` | SLH-DSA-SHA2-192s | FIPS 205, NIST category 3 | 48 B | 16,224 B | Recovery |

Both use the RustCrypto implementations ([`ml-dsa`](https://crates.io/crates/ml-dsa) 0.1.3, [`slh-dsa`](https://crates.io/crates/slh-dsa) 0.2.0, pinned) in pure mode with an empty context string. Domain separation lives in the signed messages. ID `0` is reserved for ECDSA.

### Verification runs in the runtime

PQ signatures are verified by `no_std` Rust compiled into the runtime (WASM), not by a node host function. ECDSA, by contrast, goes through the `secp256k1_ecdsa_recover` host function that `sp-io` provides.

- **Ships with a runtime upgrade.** A new host function needs every node, archive and RPC nodes included, upgraded before the runtime that calls it, or they stop importing blocks.
- **Nothing to keep forever.** Nodes keep every host function a past block called, to sync from genesis. A verification bug fixed in the runtime needs no new versioned host function.
- **One implementation.** Every node runs the same WASM, so nodes on different native builds cannot disagree on a signature.
- **The cost is speed.** WASM verification is several times slower than native: on an M3 Pro, ML-DSA-65 verifies in about 250 µs against 66 µs native. The weights measure the WASM path. A chain that needs more throughput can add a host function later and re-run the benchmarks.

### Adding a scheme

Any scheme whose verification runs in the runtime (`no_std` Rust) fits. Addresses, envelopes, storage and the precompile ABIs stay as they are; the changes are all in [`pq-signatures`](primitives/pq-signatures) plus the weights:

1. Add a `PqScheme` variant with a new, never-reused codec index.
2. Give it `public_key_len`, `signature_len` and `verify`.
3. Raise `MAX_PQ_PUBLIC_KEY_LEN` or `MAX_PQ_SIGNATURE_LEN` if its keys or signatures are larger.
4. Add a `TestKey` for it, so tests and benchmarks can sign.
5. Weigh its verify: the weight functions count SLH-DSA signatures (`slh_count`) on top of an ML-DSA-priced base, so a scheme that verifies more slowly than ML-DSA must be counted there, or get its own benchmark component. Then re-run the benchmarks.

## Architecture

```mermaid
flowchart TB
    wallet["Wallet / SDK"]
    contract["Smart contract"]

    subgraph nodeSide["Node"]
        client["pq-account-client<br/>PqEthConfig"]
    end

    subgraph runtimeSide["Runtime"]
        tx["pallet-pq-transaction<br/>signature check · transact · first-tx init"]
        acc["pallet-pq-account<br/>key registry"]
        p0["PqAccount<br/>0x0A00"]
        p1["PqVerifier<br/>0x0A01"]
        p2["PqTransaction<br/>0x0A02"]
    end

    prim["pq-signatures<br/>schemes · message formats · 0x50 envelope"]

    wallet -- "eth_sendRawTransaction (type 0x50)" --> client
    wallet -- "extrinsic v5, extension version 1" --> tx
    client -- "PqTransactionApi" --> tx
    contract --> p0 & p1 & p2
    tx --> acc
    p0 --> acc
    p1 --> acc
    p2 --> tx
    acc -.-> prim
    tx -.-> prim
    client -.-> prim
```

| Crate | Path | Role |
|-------|------|------|
| `pq-signatures` | [`primitives/pq-signatures`](primitives/pq-signatures) | Schemes and verification, signed-message domains, `pq_address`, the `0x50` envelope. No FRAME dependency, so wallets and SDKs can use it too. |
| `pallet-pq-account` | [`pallets/pq-account`](pallets/pq-account) | Key registry: register, replace and remove keys, Routine and Recovery roles, scheme kill switch, message verification, ECDSA switch-off (`disable_ecdsa`, the freeze). EVM-agnostic. |
| `pallet-pq-transaction` | [`pallets/pq-transaction`](pallets/pq-transaction) | PQ-signed transactions: the `VerifyPqSignature` extension, self-contained `transact`, first-transaction account creation, extra intrinsic gas, the `PqTransactionApi` runtime API. Refuses blocked ECDSA signers (`CheckEcdsaSigner`, `check_ethereum_self_contained`). |
| `precompile-pq-account` | [`precompiles/pq-account`](precompiles/pq-account) | Key management from the EVM: `registerKeys`, `setKey`, `removeKey`, `disableEcdsa`, `getAccount`, `getKey`. `GatedECRecover`, the `ecrecover` that honours the ECDSA switch-off. |
| `precompile-pq-verifier` | [`precompiles/pq-verifier`](precompiles/pq-verifier) | Signature checks for contracts: `verify`, `verifyWithKey`. |
| `precompile-pq-transaction` | [`precompiles/pq-transaction`](precompiles/pq-transaction) | `txExtraGas`, `initExtraGas`: the extra gas a wallet adds to `eth_estimateGas`. |
| `pq-account-client` | [`client`](client) | Node side: lets the Ethereum RPC and transaction pool accept PQ transactions, adds their PQ signatures to the RPC's transaction objects, and applies the PQ authorizations of an `eth_call` or `eth_estimateGas` request. |
| `pq-template-node`, `pq-template-runtime` | [`template`](template) | A minimal Frontier node with everything wired in. |

Each precompile ships its Solidity interface in `src/interface.sol`.

## Quick start

### Build and run the template

Install [Rust](https://rustup.rs) (the toolchain in [`rust-toolchain.toml`](rust-toolchain.toml) is picked up automatically) and the system packages polkadot-sdk needs (`clang`, `protobuf`).

```sh
cargo build --release
./target/release/pq-template-node --dev
```

The dev chain serves JSON-RPC and WebSocket on `127.0.0.1:9944`, EVM chain ID `42`.

### Send a PQ transaction

The first transaction of a new PQ-only account, with [ethers](https://www.npmjs.com/package/ethers) v6 and [@noble/post-quantum](https://www.npmjs.com/package/@noble/post-quantum):

```ts
import { ethers } from 'ethers';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

const ML_DSA_65 = 1;
const provider = new ethers.JsonRpcProvider('http://127.0.0.1:9944');
const { publicKey, secretKey } = ml_dsa65.keygen(seed); // seed: 32 random bytes

// The account's address is derived from its key. Fund it before sending.
const from = ethers.getAddress(ethers.dataSlice(ethers.keccak256(ethers.concat([
  ethers.toUtf8Bytes('pq-account/address/v1'), new Uint8Array([ML_DSA_65]), publicKey,
])), 12));

// Gas: the usual estimate plus the PQ extras, read from the chain.
const pqGas = new ethers.Contract('0x0000000000000000000000000000000000000a02', [
  'function txExtraGas(uint8) view returns (uint64)',
  'function initExtraGas(uint8) view returns (uint64)',
], provider);
const estimate = await provider.estimateGas({ from, to, value });
const gasLimit = estimate + await pqGas.txExtraGas(ML_DSA_65) + await pqGas.initExtraGas(ML_DSA_65);

const int = (n: bigint | number) => ethers.toBeArray(n);
const fields = [
  int(chainId), int(0), int(0), int(maxFeePerGas), int(gasLimit),
  to, int(value), '0x', [], from, int(ML_DSA_65),
];
// A new account's transactions carry its public key, and sign it as the last item.
const digest = ethers.keccak256(ethers.concat(['0x50', ethers.encodeRlp([...fields, publicKey])]));
const signature = ml_dsa65.sign(
  ethers.getBytes(ethers.concat([ethers.toUtf8Bytes('pq-account/eth-tx/v1'), digest])),
  secretKey,
);
const raw = ethers.concat(['0x50', ethers.encodeRlp([...fields, signature, publicKey])]);
const hash = await provider.send('eth_sendRawTransaction', [raw]);
```

Once the account exists, leave `publicKey` out of both the signed digest and the envelope, and drop `initExtraGas` from the gas limit.

### Verify a PQ signature in a contract

```solidity
import {PQ_VERIFIER_CONTRACT} from "./interface.sol";

// An EIP-712 digest (OpenZeppelin's EIP712 here) binds the signature to this chain, this
// contract and a nonce.
bytes32 digest = _hashTypedDataV4(
    keccak256(abi.encode(WITHDRAW_TYPEHASH, recipient, amount, nonces[signer]++))
);
require(PQ_VERIFIER_CONTRACT.verify(signer, digest, 1, signature), "bad PQ signature");
```

## Integrating into a runtime

The [template runtime](template/runtime/src/lib.rs) shows every step in context.

<details open>
<summary><b>1. Configure the pallets</b></summary>

```rust
impl pallet_pq_account::Config for Runtime {
    type Currency = Balances;
    type OnStorageCharge = ResolveTo<StorageChargeAccount, Balances>; // or () to burn it
    type StorageFeePerByte = PqStorageFeePerByte; // match the EVM's storage gas per byte
    type GovernanceOrigin = EnsureRoot<AccountId>;
    type HasCode = pallet_pq_transaction::HasEvmCode<Runtime>; // EIP-7702 delegations
    type FreezeGuardians = PqFreezeGuardians; // sudo key + governance members: need PQ keys first
    type WeightInfo = pallet_pq_account::weights::SubstrateWeight<Runtime>;
}

impl pallet_pq_transaction::Config for Runtime {
    type EthereumOrigin = pallet_ethereum::EnsureEthereumTransaction;
}
```

</details>

<details open>
<summary><b>2. Set up the extensions</b></summary>

Add `CheckEcdsaSigner` to your version-0 (ECDSA-signed) extensions. It carries no data, so the transaction format does not change; wallets see one more extension in the metadata.

```rust
pub type TxExtension = (
    pallet_pq_transaction::CheckEcdsaSigner<Runtime>,
    frame_system::CheckNonZeroSender<Runtime>,
    // ... the rest of your version-0 extensions
);
```

Then add the PQ pipeline. `VerifyPqSignature` must come first: it verifies the signature, which covers the extensions after it, and sets the signed origin for them.

```rust
pub type TxExtensionV1 = sp_runtime::traits::PipelineAtVers<1, (
    pallet_pq_transaction::VerifyPqSignature<Runtime>,
    frame_system::CheckNonZeroSender<Runtime>,
    frame_system::CheckSpecVersion<Runtime>,
    // ... the rest of your version-0 extensions
)>;

pub type UncheckedExtrinsic = fp_self_contained::UncheckedExtrinsic<
    Address, RuntimeCall, Signature, TxExtension, TxExtensionV1,
>;
```

</details>

<details open>
<summary><b>3. Wire the self-contained calls</b></summary>

Route `PqTransaction` like `Ethereum` in every `SelfContainedCall` method, and check Ethereum transactions through `check_ethereum_self_contained`:

```rust
fn check_self_contained(&self) -> Option<Result<H160, TransactionValidityError>> {
    match self {
        // Refuses ECDSA transactions that carry the PQ record tag, come from a blocked
        // account or carry its EIP-7702 authorization.
        RuntimeCall::Ethereum(call) => PqTransaction::check_ethereum_self_contained(call),
        RuntimeCall::PqTransaction(call) => call.check_self_contained(),
        _ => None,
    }
}
```

> **Important:** skipping `check_ethereum_self_contained` lets an ECDSA transaction pose as a PQ transaction's record, and lets a blocked account keep sending ECDSA transactions.

</details>

<details open>
<summary><b>4. Implement the runtime APIs</b></summary>

```rust
impl pallet_pq_transaction::PqTransactionApi<Block> for Runtime {
    fn convert_pq_transaction(envelope: Vec<u8>) -> Option<(<Block as BlockT>::Extrinsic, H256)> {
        let (call, hash) = pallet_pq_transaction::Call::<Runtime>::from_envelope(&envelope)?;
        Some((UncheckedExtrinsic::new_bare(call.into()), hash))
    }
}
```

Also add an arm to the `extrinsic_filter` of `EthereumRuntimeRPCApi` (and of the tx-pool and tracing APIs, if you have them), so RPCs and tracing see PQ transactions:

```rust
RuntimeCall::PqTransaction(call) => call.ethereum_transaction(),
```

</details>

<details open>
<summary><b>5. Register the precompiles</b></summary>

Add `PqAccountPrecompile`, `PqVerifierPrecompile` and `PqTransactionPrecompile` to your precompile set at addresses of your choice. The template uses `0x0A00`, `0x0A01` and `0x0A02`. Put `GatedECRecover` at address `1` in place of `ECRecover`.

</details>

<details open>
<summary><b>6. Wire the node</b></summary>

```rust
type EthConfig<C, BE> = pq_account_client::PqEthConfig<YourEthConfig<C, BE>>;

io.merge(Eth::new(/* ... */).replace_config::<EthConfig<C, BE>>().into_rpc())?;
io.merge(TxPool::new(client, pool).replace_config::<EthConfig<C, BE>>().into_rpc())?;
```

and require `pallet_pq_transaction::PqTransactionApi<Block>` from the runtime API and `BlockBackend<Block>` from the client.

</details>

## Specification

### Signed messages

`‖` is byte concatenation. Every scheme signs the message as given; the included ones use pure mode with an empty context string.

| Purpose | Signed by | Message |
|---------|-----------|---------|
| Proof of possession | the new key | `"pq-account/pop/v1" ‖ genesisHash ‖ account` |
| Key change | an existing key | `"pq-account/auth/v1" ‖ genesisHash ‖ account ‖ nonce (u32 LE) ‖ SCALE(action)` |
| Substrate transaction | a Routine key | `"pq-account/tx/v1" ‖ account ‖ blake2_256(version ‖ call ‖ extension data) [‖ publicKey]` |
| Ethereum transaction | a Routine key | `"pq-account/eth-tx/v1" ‖ keccak256(0x50 ‖ RLP(envelope items without pqSignature))` |
| EIP-7702 authorization | the authority's Routine key | `"pq-account/eth-auth/v1" ‖ keccak256(RLP([chainId, address, nonce, authority, scheme]))` |
| Contract message | a Routine key, or any key for `verifyWithKey` | `"pq-account/msg/v1" ‖ hash` |

A key-change `action` is `0x00 ‖ scheme ‖ role ‖ keccak256(publicKey)` to set a key, `0x01 ‖ scheme` to remove one and `0x02` to turn ECDSA off.

### Keys and roles

| Role | Signs transactions | Manages Routine keys | Manages Recovery keys |
|------|:-----------------:|:--------------------:|:---------------------:|
| **Routine** | ✅ | ✅ | only the first one |
| **Recovery** | — | ✅ | ✅ |

An account holds at most one key per scheme and always keeps at least one Routine key. The first registration is authorized by the account's ECDSA signature; every later change also needs a PQ signature, so a stolen ECDSA key cannot change PQ keys.

### PQ-only accounts

```
address = keccak256("pq-account/address/v1" ‖ scheme ‖ publicKey)[12..32]
```

The account's transactions carry `publicKey` until one of them creates it: in `VerifyPqSignature` on the Substrate path, as the envelope's 13th item on the Ethereum path. The signature covers the key, so no one else can attach it. The account starts with ECDSA disabled and that key as its Routine key.

### Turning ECDSA off

| | `disable_ecdsa` / `disableEcdsa` | `freeze_ecdsa` |
|--|--|--|
| Who | the account, with an `authSig` by any of its keys | `GovernanceOrigin` (root) |
| Scope | that account | every account, from block `at` |
| Refused when | the account has no PQ keys, or has EVM code (an EIP-7702 delegation: undelegate first) | `at` is not in the future, a freeze is in effect, or a `FreezeGuardians` account has no PQ keys |
| Undo | none | until block `at`: call it again to move it, or `cancel_ecdsa_freeze`. After that, none (a runtime upgrade can) |

A blocked account's ECDSA-signed Substrate transactions (`CheckEcdsaSigner`, "Invalid signing address") and Ethereum transactions are refused, as is any Ethereum transaction carrying an EIP-7702 authorization it signed ("invalid sender"). `ecrecover` (`GatedECRecover`) returns nothing for its signatures, as for an invalid one, so contracts reject them: a forged `permit` moves nothing. Once the freeze is in effect, a Legacy account can no longer register keys either, since an ECDSA signature then proves nothing.

Before scheduling the freeze:

- **Accounts without PQ keys are locked** until the chain offers a recovery path (for example a proof of the wallet's seed); none is included here.
- **`EVM.call` must not be open to accounts.** `pallet_evm`'s `call`, `create` and `create2` apply EIP-7702 authorizations without checking the switch-off. Set `CallOrigin = EnsureAddressRoot<AccountId>` (or `EnsureAddressNever`), as the template does.
- **The chain's own ECDSA checks are not covered.** Pallets that verify ECDSA signatures themselves (relayer or oracle messages, for example) keep accepting them until they move to PQ signatures.
- **Contracts that rely on `ecrecover`** stop accepting signatures: multisig wallets, `permit`, off-chain orders. They need `verify` instead.
- **Existing EIP-7702 delegations stay**, and their code keeps running when called.
- **Keep the guardians' PQ keys until the freeze block.** `FreezeGuardians` is checked only when the freeze is scheduled or moved: hand the sudo key or a governance seat to an account without PQ keys in between, and after the freeze it can sign nothing, not even the runtime upgrade that would undo it.
- **Custodians and exchanges** must register keys for every address they keep, or move funds to PQ accounts.

### Ethereum envelope and block record

```
envelope = 0x50 ‖ RLP([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit,
                       to, value, data, accessList, from, scheme, pqSignature
                       (, publicKey (, authorizationList))])
authorization = [chainId, address, nonce, authority, scheme, signature]
```

With authorizations, `publicKey` is empty when there is none.

The node turns the envelope into `PqTransaction::transact`. The EVM block records it as the EIP-1559 transaction with the same fields and this signature:

| Field | Value |
|-------|-------|
| `v` | `0` |
| `r` | `"pq-account1"` (11 B) ‖ `scheme` (1 B) ‖ `from` (20 B) |
| `s` | `1` |

Its EIP-1559 hash is the transaction hash everywhere: the pool, the result of `eth_sendRawTransaction`, the block and the receipt. The PQ signature itself stays in the extrinsic. The envelope and record layouts are frozen for type `0x50`: new items may only be appended, as the authorizations were.

The RPC shows the record as a type-2 transaction, which Ethereum libraries read, and adds these fields to its transaction object (`eth_getTransactionByHash`, `eth_getBlockByNumber` with full transactions, …):

| Field | Value |
|-------|-------|
| `pqType` | `"0x50"` |
| `pqScheme` | the envelope's `scheme`: `"0x1"` ML-DSA-65, `"0x2"` SLH-DSA-SHA2-192s |
| `pqSignature` | the envelope's `pqSignature` |
| `pqPublicKey` | the envelope's `publicKey`, if it has one |
| `pqAuthorizationList` | the envelope's authorizations, if it has any: `{chainId, address, nonce, authority, scheme, signature}` each |

Its receipt adds `pqType` and `pqScheme`. The last three fields come from the block's body, so a node that no longer has it leaves them out. Ethereum libraries that build typed objects (ethers, web3.js) drop unknown fields; read them from the raw JSON-RPC response. viem and web3.py keep them. The names avoid the standard ones on purpose: ethers fails on a `signature` or `authorizationList` it cannot read as ECDSA.

An `eth_call` or `eth_estimateGas` request takes PQ authorizations in a `pqAuthorizationList` field of the same form; `scheme` and `signature` may be left out, as they are not checked. The RPC applies each as the transaction would (its chain ID, the authority's nonce, an authority with no code but a delegation), so the call runs the delegated code. Each applied authorization also raises its authority's nonce, if the node's `RuntimeStorageOverride` can write storage, as Frontier's `SystemAccountId20StorageOverride` does. A request takes at most 8, and a contract creation that carries any is refused.

### EIP-7702 authorizations

A PQ transaction can carry from 1 to 8 authorizations, each signed by its authority's Routine key. They work as EIP-7702's, which name no authority because they recover it from the ECDSA signature:

- The EVM applies each one before the call, and keeps it if the call reverts. It skips one whose `chainId` is neither `0` nor the chain's, whose `nonce` is not the authority's account nonce, or whose authority has contract code. Applying one increments the authority's nonce: a sender that authorizes itself signs the nonce after its transaction's.
- One with a bad signature, or by an account without a Routine key of its `scheme`, is skipped too. Signatures are verified when the transaction is applied, so the sender pays for every authorization, applied or not.
- The transaction must be a call, and its `maxFeePerGas` at least the base fee.
- An account whose ECDSA is off, a PQ-only one included, can delegate this way: its PQ key chooses the code. An account with code still cannot turn its ECDSA off.
- A new PQ account's first transaction can authorize the account itself: the key it carries is set first.

### Gas

| Item | Gas | Template, ML-DSA-65 |
|------|-----|--------------------:|
| `txExtraGas(scheme)` | verify weight as gas + 16 per signature byte | 117,744 |
| `initExtraGas(scheme)` | 16 per public-key byte + storage gas of the stored bytes | 317,830 |
| per authorization | `txExtraGas` of its scheme + EIP-7702's 25,000 (12,500 back if the authority exists) | 142,744 |
| `ecrecover` (`GatedECRecover`) | 3,000 + one storage read as gas when it recovers a signer | 7,000 |

The template uses bifrost's gas model: `RocksDbWeight`, 160 M gas per second of weight (6,250 ps per gas), a 60 M block gas limit, 146 storage gas per byte and no proof-size gas (`GasLimitPovSizeRatio = 0`, right for a solochain; a parachain sets it).

The template wires its precompiles directly. A precompile set built from precompile-utils' `PrecompileAt` charges one more storage read on every precompile call, to check whether the caller is a contract. On such a chain `ecrecover` costs 11,000 when it recovers a signer (7,000 without Gleipnir), and `verify` and `verifyWithKey` cost 4,000 more than their weight.

Set the gas limit to `eth_estimateGas × margin + txExtraGas`, plus `initExtraGas` for a new account's transactions and the gas of each authorization. For a transaction that carries authorizations, put them in the `eth_estimateGas` request as `pqAuthorizationList`: the estimate then covers the code they delegate to, though not their own gas. Values depend on the chain's gas configuration: read them from the precompile instead of hard-coding them.

### Weights

[`weights.rs`](pallets/pq-account/src/weights.rs) holds reference weights measured on the template runtime. Re-run the benchmarks on your runtime and hardware:

```sh
cargo build --release -p pq-template-node --features runtime-benchmarks
./target/release/pq-template-node benchmark pallet --chain dev --pallet pallet_pq_account \
  --extrinsic '*' --steps 3 --repeat 20 --output-analysis median-slopes \
  --output pallets/pq-account/src/weights.rs --template scripts/frame-weight-template.hbs
```

`pallet-pq-transaction` has no weights of its own: it uses the registry's `verify_pq_signature`, plus one balance read and the account-creation writes. `CheckEcdsaSigner` weighs two reads.

## Security

- **Review status.** Neither this code nor the PQ implementations it uses have been audited.
- **Sender recovery.** A PQ transaction's record carries no ECDSA signature. Tools that `ecrecover` the sender from `v`, `r`, `s` get no address or a wrong one. Use `from` as the RPC returns it. Do not read it from `r` alone: anyone can make an ECDSA transaction whose `r` has the same form and names another account, and a chain that did not take PQ transactions yet accepts it. It is a PQ transaction only if `r` names `from`; the RPC adds the `pq*` fields under that rule.
- **Replay in contracts.** The `pq-account/msg/v1` prefix keeps contract signatures apart from transaction signatures, but binds them to no chain or contract. Put the chain ID, the contract's address and a nonce into `hash`. An EIP-712 digest does.
- **Recovery keys.** If an account has no Recovery key and governance disables its only Routine scheme, the account can no longer change its keys. Register a Recovery key of a different scheme.
- **Key changes from the EVM** require `msg.sender == tx.origin` and refuse `DELEGATECALL`, so a contract cannot change its caller's keys. An EIP-7702 delegate runs as the account itself, so `registerKeys` also refuses an account with code (register with the `register_pq_keys` extrinsic, or undelegate first); the other changes need an `authSig`.
- **Fees.** A PQ transaction always pays: a call the runtime's `FeelessCallFilter` rules feeless is charged like any other.
- **Spam.** Cheap checks (lengths, key, nonce, balance, base fee) run before the signature is verified. An EIP-7702 transaction's authorizations are recovered only when there are at most 255 of them, its fee is at least the base fee and its sender can pay its gas limit; a refused one still costs a node up to 255 signer recoveries, as a geth pool spends on any EIP-7702 transaction.
- **EIP-7702.** A transaction carrying an authorization by a blocked account is refused whole. EIP-7702 would skip just that authorization, which needs a change to the EVM. A PQ transaction's authorizations are checked in the pool only for their shape (at most 8, signature lengths, gas, fee); their signatures are verified when it is applied, at the sender's cost, so they cost a node nothing to refuse.
- **Reporting.** Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) explains.

## Dependencies

polkadot-sdk and Frontier come from bifrost-platform's forks, branch `bifrost-polkadot-stable2611`. The Ethereum transaction path needs hooks the Frontier fork adds for transactions not authorized by ECDSA:

- `EthConfig::convert_raw_transaction`, `pending_sender`, `transaction_fields`, `receipt_fields` and `request_authorizations`,
- `TxPool::replace_config`,
- `pallet_ethereum`'s `*_with_config` functions, and `pallet_evm`'s `Runner::call_with_authorities`, which applies authorizations the runtime checked,
- a fifth type parameter on `fp_self_contained::UncheckedExtrinsic`, for extension versions beyond 0.

A node using these crates must take polkadot-sdk and Frontier from the same sources.

All crates share one version. Take them from the same git tag:

```toml
pallet-pq-account = { git = "https://github.com/bifrost-platform/gleipnir", tag = "v0.3.0", default-features = false }
```

Before 1.0, a minor release (0.1 → 0.2) may break the API, storage or signed formats, or move to a new polkadot-sdk release. A patch release (0.1.0 → 0.1.1) does not.

## Testing

```sh
cargo test -p pq-signatures -p pallet-pq-account -p pallet-pq-transaction \
  -p precompile-pq-account -p precompile-pq-verifier -p precompile-pq-transaction -p pq-account-client
cargo test -p pallet-pq-account --features runtime-benchmarks   # benchmark tests
```

## Contributing

Issues and pull requests are welcome: see [CONTRIBUTING.md](.github/CONTRIBUTING.md). Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) explains.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
