// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script, console} from "forge-std/Script.sol";
import {LandAuthority} from "../src/LandAuthority.sol";
import {LandPolicyRegistry} from "../src/LandPolicyRegistry.sol";
import {LandRegistry} from "../src/LandRegistry.sol";

/// @notice Deploys the three contracts and hands them to GOVERNOR. The deployer keeps no rights.
contract Deploy is Script {
    error GovernorMustBeAContract(address governor);

    function run()
        external
        returns (LandAuthority authority, LandPolicyRegistry policies, LandRegistry registry)
    {
        address governor = vm.envAddress("GOVERNOR");
        // A single key must never govern a real register. Local test networks can opt out.
        if (governor.code.length == 0 && !vm.envOr("ALLOW_SINGLE_KEY_GOVERNOR", false)) {
            revert GovernorMustBeAContract(governor);
        }
        vm.startBroadcast();
        authority = new LandAuthority(governor);
        policies = new LandPolicyRegistry(authority);
        registry = new LandRegistry(authority, policies);
        vm.stopBroadcast();
        console.log("LandAuthority     ", address(authority));
        console.log("LandPolicyRegistry", address(policies));
        console.log("LandRegistry      ", address(registry));
    }
}
