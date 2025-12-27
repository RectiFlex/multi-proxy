# Security Audit Report: Rubic Multi-Proxy Smart Contracts

**Audit Date:** December 27, 2025
**Auditor:** Claude Code (AI-Assisted Review)
**Solidity Version:** 0.8.17
**Scope:** Full codebase review of Rubic Multi-Proxy diamond proxy implementation

---

## Executive Summary

The Rubic Multi-Proxy is a sophisticated DeFi protocol implementing the EIP-2535 Diamond Standard for modular cross-chain bridging and token swapping. The codebase demonstrates solid architectural decisions with whitelist-based security controls, reentrancy protection, and proper access control patterns.

**Overall Risk Assessment: MEDIUM**

| Severity | Count |
|----------|-------|
| Critical | 1 |
| High | 3 |
| Medium | 5 |
| Low | 6 |
| Informational | 4 |

---

## Architecture Overview

The system follows the Diamond Proxy pattern (EIP-2535) with:
- **RubicMultiProxy.sol**: Main entry point delegating calls to facets
- **17 Facet contracts**: Modular functionality for swapping, bridging, and admin operations
- **11 Library contracts**: Shared logic for storage, asset handling, and fees
- **3 Periphery contracts**: External entry points (ERC20Proxy, StargateV2Receiver)

---

## Critical Findings

### [C-01] StargateV2Receiver Arbitrary External Call with User-Controlled Data

**Location:** `src/Periphery/StargateV2Receiver.sol:40`

**Description:**
The `lzCompose` function decodes a target address and calldata from an incoming cross-chain message and executes an arbitrary call:

```solidity
(address _target, address _token, address _receiver, bytes memory _calldata) =
    abi.decode(_composeMessage, (address, address, address, bytes));

IERC20(_token).approve(address(_target), amountLD);
(bool success, ) = _target.call{ value: msg.value }(_calldata);
```

While the caller is restricted to the LayerZero endpoint, the message content originates from the source chain. A malicious actor who can craft a valid LayerZero message could:
1. Set `_target` to a malicious contract
2. Drain approved tokens via the unlimited approval
3. Execute arbitrary logic in the context of this contract

**Recommendation:**
1. Implement a whitelist for allowed `_target` addresses
2. Consider using specific approval amounts instead of `amountLD`
3. Add validation for the decoded parameters
4. Consider implementing signature verification for cross-chain messages

---

## High Severity Findings

### [H-01] Unlimited Token Approvals Create Persistent Risk

**Location:** `src/Libraries/LibAsset.sol:55-70`

**Description:**
The `maxApproveERC20` function sets unlimited (`MAX_UINT`) approvals:

```solidity
if (allowance < amount)
    SafeERC20.safeIncreaseAllowance(
        IERC20(assetId),
        spender,
        MAX_UINT - allowance
    );
```

Once a DEX or router is approved, it retains unlimited spending rights on the diamond's tokens. If any whitelisted contract is compromised, all approved tokens in the diamond can be drained.

**Recommendation:**
Implement exact-amount approvals followed by resetting approvals to zero after operations, or use permit-based flows where possible.

---

### [H-02] WithdrawFacet Allows Arbitrary External Calls

**Location:** `src/Facets/WithdrawFacet.sol:34-56`

**Description:**
The `executeCallAndWithdraw` function allows authorized callers to execute arbitrary calls to any contract:

```solidity
(success, ) = _callTo.call(_callData);
```

While access-controlled, this function could be abused by a compromised owner/admin to:
1. Execute malicious operations on any contract
2. Drain funds through carefully crafted calldata
3. Manipulate external protocol state

**Recommendation:**
1. Remove the arbitrary call capability if not strictly necessary
2. If needed, implement a specific whitelist of callable functions/contracts
3. Add timelock for sensitive operations

---

### [H-03] GenericCrossChainFacet Calldata Patching Vulnerability

**Location:** `src/Facets/GenericCrossChainFacet.sol:195-230`

**Description:**
The `_patchGenericCrossChainData` function modifies user-provided calldata by replacing 32 bytes at a configured offset:

```solidity
return GenericCrossChainData(
    _genericData.router,
    _genericData.approveTo,
    _genericData.extraNative,
    bytes.concat(
        _genericData.callData[:info.offset],
        abi.encode(amount),
        _genericData.callData[info.offset + 32:]
    )
);
```

If the offset configuration is incorrect or the original calldata is maliciously crafted, this could result in:
1. Corrupted function calls to routers
2. Unexpected token amounts being bridged
3. Potential fund loss on destination chains

**Recommendation:**
1. Add validation that offset falls within expected bounds
2. Verify the resulting calldata matches expected function signatures
3. Consider using structured encoding rather than byte manipulation

---

## Medium Severity Findings

### [M-01] Missing Refundee Validation in Bridge Functions

**Location:** Multiple facets (GenericCrossChainFacet, StargateFacet, etc.)

**Description:**
The `refundExcessNative` modifier uses `_bridgeData.refundee` without validation:

```solidity
modifier refundExcessNative(address payable _refundReceiver) {
    // ...
    if (excess > 0) {
        LibAsset.transferAsset(LibAsset.NATIVE_ASSETID, _refundReceiver, excess);
    }
}
```

If `refundee` is set to zero address (which passes the `validateBridgeData` modifier since only `receiver` is checked), excess native tokens would be lost.

**Recommendation:**
Add explicit validation for `refundee` address in bridge data validation.

---

### [M-02] Fee Calculation Potential for Precision Loss

**Location:** `src/Libraries/LibFees.sol:151-168`

**Description:**
The fee calculation uses a two-step multiplication and division:

```solidity
_totalFee = FullMath.mulDiv(_amountWithFee, _info.tokenFee, DENOMINATOR);
_RubicFee = FullMath.mulDiv(_totalFee, _info.RubicTokenShare, DENOMINATOR);
```

While `FullMath.mulDiv` prevents overflow, sequential divisions can accumulate rounding errors, especially for small amounts or when fee percentages result in remainders.

**Recommendation:**
Consider calculating the final Rubic fee directly from the original amount when possible to minimize precision loss.

---

### [M-03] DexManagerFacet BatchAddDex Loop Skip Issue

**Location:** `src/Facets/DexManagerFacet.sol:49-61`

**Description:**
The `batchAddDex` function uses `continue` without incrementing the counter:

```solidity
for (uint256 i = 0; i < length; ) {
    address dex = _dexs[i];
    if (dex == address(this)) {
        revert CannotAuthoriseSelf();
    }
    if (LibAllowList.contractIsAllowed(dex)) continue;  // Missing ++i
    LibAllowList.addAllowedContract(dex);
    emit DexAdded(dex);
    unchecked {
        ++i;
    }
}
```

When a DEX is already allowed, the loop will skip the increment and enter an infinite loop, causing transaction reversion due to gas exhaustion.

**Recommendation:**
Move the counter increment outside the conditional:

```solidity
for (uint256 i = 0; i < length; ) {
    address dex = _dexs[i];
    if (dex != address(this) && !LibAllowList.contractIsAllowed(dex)) {
        LibAllowList.addAllowedContract(dex);
        emit DexAdded(dex);
    }
    unchecked { ++i; }
}
```

---

### [M-04] Missing Zero-Amount Check in LibFees.accrueFixedNativeFee

**Location:** `src/Libraries/LibFees.sol:61-101`

**Description:**
The function transfers fees without checking if the amount is zero for the integrator's share calculation:

```solidity
if (_fixedNativeFee - _RubicPart > 0)
    LibAsset.transferNativeAsset(payable(_integrator), _fixedNativeFee - _RubicPart);
```

While there's a check before transfer, if `_integrator` is set but `fixedFeeAmount` is configured as 0, unnecessary gas is spent on storage reads and calculations.

**Recommendation:**
Add early return if `_fixedNativeFee` is 0.

---

### [M-05] ERC20Proxy Diamond Address Can Be Changed

**Location:** `src/Periphery/ERC20Proxy.sol:24-29`

**Description:**
The `setDiamond` function allows the owner to change the diamond address:

```solidity
function setDiamond(address _diamond) external onlyOwner {
    if (_diamond == address(0)) revert ZeroAddress();
    diamond = _diamond;
}
```

If users have granted token approvals to ERC20Proxy, changing the diamond address could redirect their funds to a different contract.

**Recommendation:**
1. Consider making the diamond address immutable after initial setup
2. Or implement a timelock for diamond address changes
3. Add event monitoring for diamond changes

---

## Low Severity Findings

### [L-01] Missing Events for Critical State Changes

**Location:** Multiple locations

Several administrative functions lack event emissions:
- `LibDiamond.setContractOwner` emits but `FeesFacet.setFeeTreasure` does not
- `LibAccess` modifications have no events

**Recommendation:** Add events for all state-changing admin operations.

---

### [L-02] Inconsistent Access Control Patterns

**Location:** Various facets

Access control is implemented differently across facets:
- Some use `LibDiamond.enforceIsContractOwner()` only
- Others use `onlyAuthorized` modifier combining owner + access list
- Some check inline

**Recommendation:** Standardize access control patterns across all facets.

---

### [L-03] ReentrancyGuard Uses Non-Standard Initial Value

**Location:** `src/Helpers/ReentrancyGuard.sol:24-25`

```solidity
uint256 private constant _NOT_ENTERED = 0;
uint256 private constant _ENTERED = 1;
```

Using 0 as `_NOT_ENTERED` means fresh storage slots are "unlocked" by default. While functional, OpenZeppelin uses 1 and 2 to avoid potential edge cases with storage resets.

**Recommendation:** Consider using 1 and 2 for added safety margin.

---

### [L-04] LibAsset.transferFromERC20 Balance Check May Fail for Fee-on-Transfer Tokens

**Location:** `src/Libraries/LibAsset.sol:104-108`

```solidity
uint256 prevBalance = asset.balanceOf(to);
SafeERC20.safeTransferFrom(asset, from, to, amount);
if (asset.balanceOf(to) - prevBalance != amount) revert InvalidAmount();
```

This check will always revert for fee-on-transfer tokens, which may be intentional but should be documented.

**Recommendation:** Document this behavior or handle fee-on-transfer tokens explicitly.

---

### [L-05] Missing Input Validation in initStargate

**Location:** `src/Facets/StargateFacet.sol:82-111`

The function doesn't validate:
- Empty arrays
- Duplicate entries
- Zero pool IDs (which would fail later)

**Recommendation:** Add input validation for edge cases.

---

### [L-06] Potential DoS in LibAllowList.removeAllowedContract

**Location:** `src/Libraries/LibAllowList.sol:42-62`

The function iterates through all contracts to find and remove one:

```solidity
for (uint256 i = 0; i < length; i++) {
    if (als.contracts[i] == _contract) {
        als.contracts[i] = als.contracts[length - 1];
        als.contracts.pop();
        break;
    }
}
```

With many whitelisted contracts, this becomes expensive.

**Recommendation:** Consider using a mapping-based index for O(1) removal.

---

## Informational Findings

### [I-01] Solidity Version Lock

The contracts use `pragma solidity 0.8.17;` which is good for consistency but is not the latest version. Consider updating to 0.8.20+ for gas optimizations and bug fixes.

---

### [I-02] Missing NatSpec Documentation

Many internal functions lack NatSpec comments, making code review and maintenance more difficult.

---

### [I-03] Magic Numbers in Code

Several constants are used without named definitions:
- `1e6` as DENOMINATOR in LibFees
- 32 byte offset calculations in GenericCrossChainFacet

**Recommendation:** Define named constants for all magic numbers.

---

### [I-04] Commented-Out Code

**Location:** `src/Libraries/LibAsset.sol:185-190`

```solidity
//            getERC20proxy().transferFrom(
//                assetId,
//                msg.sender,
//                address(this),
//                amount
//            );
```

Remove commented-out code to improve readability.

---

## Security Best Practices Observed

1. **Reentrancy Protection**: Proper use of `nonReentrant` modifier on external functions
2. **Access Control**: Owner-only functions properly restricted
3. **Input Validation**: Zero address checks present in critical functions
4. **Safe Transfers**: Consistent use of OpenZeppelin's SafeERC20
5. **Whitelist Pattern**: DEX and selector whitelisting prevents arbitrary calls
6. **Custom Errors**: Gas-efficient custom error definitions
7. **Diamond Storage**: Proper namespaced storage pattern preventing collisions

---

## Recommendations Summary

### Immediate Actions (Critical/High)
1. Implement target whitelist in StargateV2Receiver
2. Replace unlimited approvals with exact-amount approvals
3. Remove or restrict arbitrary call capability in WithdrawFacet
4. Fix infinite loop bug in batchAddDex

### Short-term Improvements (Medium)
1. Add refundee validation in bridge functions
2. Improve fee calculation precision
3. Consider making ERC20Proxy diamond address immutable

### Long-term Enhancements (Low/Informational)
1. Standardize access control patterns
2. Add comprehensive event logging
3. Update to latest Solidity version
4. Add NatSpec documentation
5. Remove dead code

---

## Conclusion

The Rubic Multi-Proxy demonstrates a well-architected modular system following industry best practices. However, the identified critical vulnerability in StargateV2Receiver and high-severity issues with unlimited approvals and arbitrary calls require immediate attention before production deployment. The diamond pattern is correctly implemented, and the whitelist-based security model provides good protection against unauthorized DEX interactions.

**Disclaimer:** This is an AI-assisted security review and should not be considered a replacement for a comprehensive professional audit. Some vulnerabilities may require dynamic analysis, formal verification, or manual review to identify.
