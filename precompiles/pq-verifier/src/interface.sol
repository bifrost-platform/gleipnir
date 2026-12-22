// SPDX-License-Identifier: Apache-2.0
pragma solidity >=0.8.0;

/// @dev The PqVerifier contract's address in the template; a chain picks its own.
address constant PQ_VERIFIER_ADDRESS = 0x0000000000000000000000000000000000000a01;

/// @dev The PqVerifier contract's instance.
PqVerifier constant PQ_VERIFIER_CONTRACT = PqVerifier(PQ_VERIFIER_ADDRESS);

/**
 * @title PqVerifier Precompile Interface
 * @notice Checks post-quantum signatures: the PQ counterpart of ecrecover.
 *
 *         scheme: 1 = ML-DSA-65 (signature 3,309 B), 2 = SLH-DSA-SHA2-192s (signature 16,224 B).
 *
 *         hash is the 32-byte digest the contract wants signed, as for ecrecover. The signer
 *         signs "pq-account/msg/v1" || hash, which keeps these signatures apart from
 *         transaction signatures but binds them to no chain or contract: put the chain id, the
 *         contract's address and a nonce into hash (an EIP-712 digest does) so a signature
 *         cannot be replayed elsewhere.
 */
interface PqVerifier {
    /// @dev Whether `signature` is by `signer`'s enabled Routine key of `scheme` over
    ///          "pq-account/msg/v1" || hash
    ///      (pure mode, empty context string). Returns false on a bad signature or an unknown
    ///      scheme; reverts only on malformed input or a signature over 16,224 bytes. Costs
    ///      the verify's gas. PQ signatures do not recover a public key, so unlike ecrecover the
    ///      signer is an input.
    function verify(address signer, bytes32 hash, uint8 scheme, bytes calldata signature)
        external
        view
        returns (bool);

    /// @dev Whether `signature` is by `publicKey` of `scheme` over
    ///          "pq-account/msg/v1" || hash
    ///      It does not look at accounts, so whether and how the key is registered does not
    ///      matter. For a contract's own signer set, an off-chain or cross-chain signer.
    ///      publicKey is 1,952 B for ML-DSA-65 and 48 B for SLH-DSA-SHA2-192s. Returns false on
    ///      a bad signature, a key of the wrong length, an unknown scheme or one governance
    ///      disabled; reverts only on malformed input or a key over 1,952 bytes. Costs the same
    ///      gas as verify.
    function verifyWithKey(bytes calldata publicKey, bytes32 hash, uint8 scheme, bytes calldata signature)
        external
        view
        returns (bool);
}
