// SPDX-License-Identifier: Apache-2.0
pragma solidity >=0.8.0;

/// @dev The PqTransaction contract's address in the template; a chain picks its own.
address constant PQ_TRANSACTION_ADDRESS = 0x0000000000000000000000000000000000000a02;

/// @dev The PqTransaction contract's instance.
PqTransaction constant PQ_TRANSACTION_CONTRACT = PqTransaction(PQ_TRANSACTION_ADDRESS);

/**
 * @title PqTransaction Precompile Interface
 * @notice The extra gas of a PQ transaction (type 0x50, sent with eth_sendRawTransaction), for
 *         setting its gas limit.
 *
 *         scheme: 1 = ML-DSA-65, 2 = SLH-DSA-SHA2-192s.
 */
interface PqTransaction {
    /// @dev Gas a PQ transaction signed with `scheme` pays on top of an Ethereum transaction's
    ///      intrinsic gas: the signature verify plus 16 gas per signature byte. Set the gas
    ///      limit to eth_estimateGas × your margin + txExtraGas(scheme). Reverts on an unknown
    ///      scheme.
    function txExtraGas(uint8 scheme) external view returns (uint64);

    /// @dev Gas a new PQ account's first transaction pays on top of txExtraGas(scheme): 16 gas
    ///      per public key byte, plus the storage gas of the key and account it stores. A new
    ///      account's address is the last 20 bytes of
    ///          keccak256("pq-account/address/v1" || scheme || publicKey)
    ///      and its transactions carry publicKey until one of them initializes the account. Set
    ///      their gas limit to eth_estimateGas × your margin + txExtraGas + initExtraGas.
    ///      Reverts on an unknown scheme.
    function initExtraGas(uint8 scheme) external view returns (uint64);
}
