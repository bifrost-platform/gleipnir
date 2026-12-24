// SPDX-License-Identifier: Apache-2.0
pragma solidity >=0.8.0;

/// @dev The PqAccount contract's address.
address constant PQ_ACCOUNT_ADDRESS = 0x0000000000000000000000000000000000000A00;

/// @dev The PqAccount contract's instance.
PqAccount constant PQ_ACCOUNT_CONTRACT = PqAccount(PQ_ACCOUNT_ADDRESS);

/**
 * @title PqAccount Precompile Interface
 * @dev At 0x0000000000000000000000000000000000000A00 in the template; a chain picks its own.
 * @notice Registers post-quantum public keys for the caller's existing address.
 *
 *         Key changes are callable by EOAs only (msg.sender == tx.origin); the views are open
 *         to contracts.
 *
 *         scheme: 1 = ML-DSA-65 (public key 1,952 B, signature 3,309 B),
 *                 2 = SLH-DSA-SHA2-192s (public key 48 B, signature 16,224 B).
 *         role:   0 = Routine (signs transactions, manages Routine keys),
 *                 1 = Recovery (manages keys only).
 *
 *         One key per scheme. At least one Routine key always remains. A Recovery key, once
 *         registered, is the only key that can replace, remove or add Recovery keys.
 *
 *         popSig: signature by the new key over
 *             "pq-account/pop/v1" || genesisHash (32 B) || account (20 B)
 *         authSig: signature by the account's `authScheme` key over
 *             "pq-account/auth/v1" || genesisHash (32 B) || account (20 B)
 *             || nonce (uint32, little-endian) || action
 *         where nonce is from getAccount and action is SCALE-encoded:
 *             set:          0x00 || scheme || role || keccak256(publicKey)
 *             remove:       0x01 || scheme
 *             disableEcdsa: 0x02
 *         All signatures use the pure (non-prehash) mode with an empty context string.
 *
 *         Storage is charged as EVM storage gas for the bytes the call adds.
 */
interface PqAccount {
    struct NewKey {
        uint8 scheme;
        uint8 role;
        bytes publicKey;
        bytes popSig;
    }

    /// @dev First registration for an account with no PQ keys. Needs at least one Routine key.
    ///      Refused for an account with code (an EIP-7702 delegation), whose delegate could
    ///      otherwise register a key of its own: undelegate first.
    function registerKeys(NewKey[] calldata keys) external;

    /// @dev Adds a key, or replaces the caller's key of the same scheme.
    function setKey(
        uint8 scheme,
        uint8 role,
        bytes calldata publicKey,
        bytes calldata popSig,
        uint8 authScheme,
        bytes calldata authSig
    ) external;

    /// @dev Removes the caller's key of `scheme`.
    function removeKey(uint8 scheme, uint8 authScheme, bytes calldata authSig) external;

    /// @dev Turns the caller's ECDSA off for good: its ECDSA transactions, EIP-7702
    ///      authorizations and ecrecover results stop counting. Refused for an account with
    ///      code (an EIP-7702 delegation): undelegate first.
    function disableEcdsa(uint8 authScheme, bytes calldata authSig) external;

    /// @dev The account's keys as parallel arrays (empty for an account with none), whether
    ///      it turned ECDSA off (true for an account that started with a PQ key; the chain-wide
    ///      freeze is not counted here) and the nonce the next authSig signs.
    function getAccount(address account)
        external
        view
        returns (uint8[] memory schemes, uint8[] memory roles, bool ecdsaDisabled, uint32 nonce);

    /// @dev The account's public key of `scheme`, or empty bytes if it has none.
    function getKey(address account, uint8 scheme) external view returns (bytes memory);
}
