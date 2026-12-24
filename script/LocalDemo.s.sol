// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script, console} from "forge-std/Script.sol";
import {LandAuthority} from "../src/LandAuthority.sol";
import {LandPolicyRegistry} from "../src/LandPolicyRegistry.sol";
import {LandRegistry} from "../src/LandRegistry.sol";
import {EventClass, LandEvent, LandRecord, RecordStatus} from "../src/LandTypes.sol";

/// @notice Sets up roles and takes one synthetic record through its whole life. Local test networks only.
/// @dev Needs the deployed LAND_REGISTRY and four different test keys: GOVERNOR_KEY, EDITOR_KEY, SUBMITTER_KEY
///      and ATTESTER_KEY. Every run uses new references, so it can be repeated.
contract LocalDemo is Script {
    bytes32 private constant REGISTER = keccak256("synthetic register");

    LandRegistry private _registry;
    bytes32 private _policyId;
    bytes32 private _seed;
    uint256 private _nonce;

    function run() external {
        _registry = LandRegistry(vm.envAddress("LAND_REGISTRY"));
        _seed = keccak256(abi.encode(vm.unixTime()));
        _setUpRoles();

        bytes32 ref = _reference();
        _send(ref, EventClass.Register, 0, false);
        _send(ref, EventClass.Change, 0, false);
        bytes32 restriction = _reference();
        _send(ref, EventClass.Encumber, restriction, true);
        _send(ref, EventClass.Amend, 0, false);
        _send(ref, EventClass.Release, restriction, false);
        _send(ref, EventClass.Retire, 0, false);

        LandRecord memory r = _registry.getRecord(ref);
        require(r.version == 6 && r.status == RecordStatus.Retired, "unexpected final state");
        console.log("Record retired at version", r.version);
    }

    function _setUpRoles() private {
        LandAuthority authority = _registry.authority();
        LandPolicyRegistry policies = _registry.policies();
        vm.startBroadcast(vm.envUint("GOVERNOR_KEY"));
        authority.setRegister(REGISTER, true);
        authority.setPolicyEditor(vm.addr(vm.envUint("EDITOR_KEY")), true);
        authority.setSubmitter(REGISTER, vm.addr(vm.envUint("SUBMITTER_KEY")), true);
        authority.setAttester(REGISTER, vm.addr(vm.envUint("ATTESTER_KEY")), true);
        vm.stopBroadcast();

        vm.broadcast(vm.envUint("EDITOR_KEY"));
        _policyId = policies.draft(REGISTER, _reference(), 1, 0xFE);
        vm.broadcast(vm.envUint("GOVERNOR_KEY"));
        policies.approve(_policyId);
    }

    function _send(bytes32 ref, EventClass class, bytes32 encumbranceRef, bool blocking) private {
        LandRecord memory r = _registry.getRecord(ref);
        LandEvent memory e = LandEvent({
            operationId: _reference(),
            registerId: REGISTER,
            recordRef: ref,
            class: class,
            expectedVersion: r.version,
            previousCommitment: r.commitment,
            commitment: _reference(),
            policyId: _policyId,
            decisionRef: _reference(),
            encumbranceRef: encumbranceRef,
            blocking: blocking,
            deadline: uint64(block.timestamp + 1 hours)
        });
        uint256 attesterKey = vm.envUint("ATTESTER_KEY");
        (uint8 v, bytes32 rs, bytes32 s) = vm.sign(attesterKey, _registry.hashLandEvent(e));
        vm.broadcast(vm.envUint("SUBMITTER_KEY"));
        _registry.record(e, vm.addr(attesterKey), abi.encodePacked(rs, s, v));
    }

    /// @dev Predictable, so fit for a demo only.
    function _reference() private returns (bytes32) {
        return keccak256(abi.encode(_seed, ++_nonce));
    }
}
