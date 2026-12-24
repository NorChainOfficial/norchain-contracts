// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {LandAuthority} from "../src/LandAuthority.sol";
import {LandPolicyRegistry} from "../src/LandPolicyRegistry.sol";
import {LandRegistry} from "../src/LandRegistry.sol";
import {EventClass, LandEvent, LandRecord, Reorganisation} from "../src/LandTypes.sol";

/// @dev Synthetic data only.
abstract contract LandFixture is Test {
    bytes32 internal constant REGISTER = keccak256("synthetic register A");
    bytes32 internal constant OTHER_REGISTER = keccak256("synthetic register B");
    uint16 internal constant ALL_CLASSES = 0xFE;

    address internal governor = makeAddr("governor");
    address internal guardian = makeAddr("guardian");
    address internal editor = makeAddr("policy editor");
    address internal submitter = makeAddr("submitter");
    address internal attester;
    uint256 internal attesterKey;

    LandAuthority internal authority;
    LandPolicyRegistry internal policies;
    LandRegistry internal registry;
    bytes32 internal policyId;
    uint256 private _nonce;

    function setUp() public virtual {
        vm.warp(1_800_000_000);
        (attester, attesterKey) = makeAddrAndKey("attester");
        authority = new LandAuthority(governor);
        policies = new LandPolicyRegistry(authority);
        registry = new LandRegistry(authority, policies);

        vm.startPrank(governor);
        authority.setGuardian(guardian, true);
        authority.setPolicyEditor(editor, true);
        authority.setRegister(REGISTER, true);
        authority.setSubmitter(REGISTER, submitter, true);
        authority.setAttester(REGISTER, attester, true);
        vm.stopPrank();
        policyId = _approvedPolicy(REGISTER, ALL_CLASSES);
    }

    function _approvedPolicy(bytes32 registerId, uint16 classes) internal returns (bytes32 id) {
        vm.prank(editor);
        id = policies.draft(registerId, _random("rules"), uint64(block.timestamp), classes);
        vm.prank(governor);
        policies.approve(id);
    }

    /// @dev Stands in for values that the platform draws from a secure random source.
    function _random(string memory label) internal returns (bytes32) {
        return keccak256(abi.encode(label, ++_nonce));
    }

    /// @dev Next event on a record, based on its current state.
    function _next(bytes32 recordRef, EventClass class) internal returns (LandEvent memory e) {
        LandRecord memory r = registry.getRecord(recordRef);
        e.operationId = _random("operation");
        e.registerId = REGISTER;
        e.recordRef = recordRef;
        e.class = class;
        e.expectedVersion = r.version;
        e.previousCommitment = r.commitment;
        e.commitment = _random("commitment");
        e.policyId = policyId;
        e.decisionRef = _random("decision");
        e.deadline = uint64(block.timestamp + 1 hours);
    }

    function _sign(bytes32 digest) internal view returns (bytes memory) {
        return _signWith(attesterKey, digest);
    }

    function _signWith(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _record(LandEvent memory e) internal {
        bytes memory signature = _sign(registry.hashLandEvent(e));
        vm.prank(submitter);
        registry.record(e, attester, signature);
    }

    function _expectRecordRevert(LandEvent memory e, bytes memory reason) internal {
        bytes memory signature = _sign(registry.hashLandEvent(e));
        vm.expectRevert(reason);
        vm.prank(submitter);
        registry.record(e, attester, signature);
    }

    function _reorganise(Reorganisation memory o) internal {
        bytes memory signature = _sign(registry.hashReorganisation(o));
        vm.prank(submitter);
        registry.reorganise(o, attester, signature);
    }

    function _expectReorganiseRevert(Reorganisation memory o, bytes memory reason) internal {
        bytes memory signature = _sign(registry.hashReorganisation(o));
        vm.expectRevert(reason);
        vm.prank(submitter);
        registry.reorganise(o, attester, signature);
    }

    function _registered() internal returns (bytes32 recordRef) {
        recordRef = _random("record");
        _record(_next(recordRef, EventClass.Register));
    }

    function _encumbered(bytes32 recordRef, bool blocking) internal returns (bytes32 encumbranceRef) {
        LandEvent memory e = _next(recordRef, EventClass.Encumber);
        encumbranceRef = _random("encumbrance");
        e.encumbranceRef = encumbranceRef;
        e.blocking = blocking;
        _record(e);
    }

    function _release(bytes32 recordRef, bytes32 encumbranceRef) internal {
        LandEvent memory e = _next(recordRef, EventClass.Release);
        e.encumbranceRef = encumbranceRef;
        _record(e);
    }
}
