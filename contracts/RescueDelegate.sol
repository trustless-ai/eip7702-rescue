// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

interface IERC721 {
    function transferFrom(address from, address to, uint256 id) external;
}

/// @title RescueDelegate — atomic EIP-7702 asset rescue
/// @notice Delegated onto a compromised EOA via a single sponsored type-4 transaction
///         (the 7702 authorization and the call execute atomically, in order). When the
///         EOA executes this code, `address(this) == the EOA`, so it transfers the EOA's
///         OWN tokens out — replacing any malicious sweeper delegate in the same tx, with
///         no window for an attacker to interleave.
/// @dev    HARDENED: the safe destination is fixed at deploy (`SAFE` immutable). Even
///         though `rescue()` is public and stays callable while the EOA remains delegated,
///         a caller can NEVER redirect assets — they can only ever land at `SAFE`. This
///         removes the "anyone can drain while delegated" exposure of an open-destination
///         variant, so the EOA is safe to leave delegated (clearing it afterwards is then
///         optional hygiene, not a security requirement).
contract RescueDelegate {
    /// @notice The only address tokens can ever be moved to.
    address public immutable SAFE;

    constructor(address safe) {
        require(safe != address(0), "SAFE=0");
        SAFE = safe;
    }

    /// @notice Move the listed ERC-721 token ids from this address (the delegated EOA) to SAFE.
    /// @param wrap The ERC-721 collection contract.
    /// @param ids  Token ids the EOA currently owns.
    function rescue(address wrap, uint256[] calldata ids) external {
        for (uint256 i; i < ids.length; ++i) {
            IERC721(wrap).transferFrom(address(this), SAFE, ids[i]);
        }
    }
}
