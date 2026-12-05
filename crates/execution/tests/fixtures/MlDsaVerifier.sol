// SPDX-License-Identifier: MIT
//
// Test fixture for artex-execution: calls the ML-DSA-65 verification
// precompile at 0x…5052 from a contract.

pragma solidity ^0.8.20;

contract MlDsaVerifier {
    address constant ML_DSA_VERIFY = address(uint160(0x5052));

    bool public lastResult;

    event Verified(bool valid);

    /// `input` is `public_key (1952) || signature (3309) || message`.
    function check(bytes calldata input) public view returns (bool) {
        (bool ok, bytes memory out) = ML_DSA_VERIFY.staticcall(input);
        require(ok && out.length == 32, "MlDsaVerifier: precompile failed");
        return abi.decode(out, (uint256)) == 1;
    }

    function verify(bytes calldata input) external returns (bool valid) {
        valid = check(input);
        lastResult = valid;
        emit Verified(valid);
    }
}
