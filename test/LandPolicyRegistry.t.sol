// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {LandAuthority} from "../src/LandAuthority.sol";
import {LandPolicyRegistry} from "../src/LandPolicyRegistry.sol";
import {EventClass} from "../src/LandTypes.sol";
import {LandFixture} from "./LandFixture.sol";

contract LandPolicyRegistryTest is LandFixture {
    bytes32 private constant RULES = keccak256("rules v2");

    function _draft() private returns (bytes32 id) {
        vm.prank(editor);
        id = policies.draft(REGISTER, RULES, uint64(block.timestamp), ALL_CLASSES);
    }

    function _unexpected(bytes32 id, LandPolicyRegistry.Status status) private pure returns (bytes memory) {
        return abi.encodeWithSelector(LandPolicyRegistry.UnexpectedStatus.selector, id, status);
    }

    function test_draftStoresContent() public {
        bytes32 id = _draft();
        LandPolicyRegistry.Policy memory p = policies.getPolicy(id);
        assertEq(id, policies.policyIdOf(REGISTER, RULES, uint64(block.timestamp), ALL_CLASSES));
        assertEq(p.registerId, REGISTER);
        assertEq(p.rulesDigest, RULES);
        assertEq(p.effectiveFrom, block.timestamp);
        assertEq(p.allowedClasses, ALL_CLASSES);
        assertEq(p.editor, editor);
        assertEq(uint8(p.status), uint8(LandPolicyRegistry.Status.Draft));
    }

    function test_draftIsNotUsableUntilApproved() public {
        bytes32 id = _draft();
        vm.expectRevert(_unexpected(id, LandPolicyRegistry.Status.Draft));
        policies.requireAllowed(id, REGISTER, EventClass.Change);
        vm.prank(governor);
        policies.approve(id);
        policies.requireAllowed(id, REGISTER, EventClass.Change);
    }

    function test_unknownPolicyIsRefused() public {
        vm.expectRevert(_unexpected(RULES, LandPolicyRegistry.Status.None));
        policies.requireAllowed(RULES, REGISTER, EventClass.Change);
    }

    function testFuzz_onlyEditorDraftsAndOnlyGovernorDecides(address caller) public {
        vm.assume(caller != editor && caller != governor);
        vm.expectRevert(abi.encodeWithSelector(LandPolicyRegistry.NotPolicyEditor.selector, caller));
        vm.prank(caller);
        policies.draft(REGISTER, RULES, 1, ALL_CLASSES);

        bytes32 id = _draft();
        bytes memory denied = abi.encodeWithSelector(LandPolicyRegistry.NotGovernor.selector, caller);
        vm.expectRevert(denied);
        vm.prank(caller);
        policies.approve(id);
        vm.expectRevert(denied);
        vm.prank(caller);
        policies.revoke(id);
    }

    function test_editorCannotApproveOwnDraft() public {
        vm.startPrank(governor);
        authority.setPolicyEditor(governor, true);
        bytes32 id = policies.draft(REGISTER, RULES, 1, ALL_CLASSES);
        vm.expectRevert(abi.encodeWithSelector(LandPolicyRegistry.EditorCannotApprove.selector, governor));
        policies.approve(id);
        vm.stopPrank();
    }

    function test_invalidDraftsAreRefused() public {
        vm.startPrank(editor);
        vm.expectRevert(LandPolicyRegistry.InvalidPolicy.selector);
        policies.draft(0, RULES, 1, ALL_CLASSES);
        vm.expectRevert(LandPolicyRegistry.InvalidPolicy.selector);
        policies.draft(REGISTER, 0, 1, ALL_CLASSES);
        vm.expectRevert(LandPolicyRegistry.InvalidPolicy.selector);
        policies.draft(REGISTER, RULES, 0, ALL_CLASSES);
        vm.expectRevert(LandPolicyRegistry.InvalidPolicy.selector);
        policies.draft(REGISTER, RULES, 1, 0);
        vm.expectRevert(LandPolicyRegistry.InvalidPolicy.selector);
        policies.draft(REGISTER, RULES, 1, 1);
        vm.expectRevert(LandPolicyRegistry.InvalidPolicy.selector);
        policies.draft(REGISTER, RULES, 1, 0x100);
        vm.stopPrank();
    }

    function test_revocationIsFinal() public {
        bytes32 id = _draft();
        vm.startPrank(governor);
        policies.approve(id);
        vm.expectRevert(_unexpected(id, LandPolicyRegistry.Status.Approved));
        policies.approve(id);
        policies.revoke(id);
        vm.expectRevert(_unexpected(id, LandPolicyRegistry.Status.Revoked));
        policies.approve(id);
        vm.expectRevert(_unexpected(id, LandPolicyRegistry.Status.Revoked));
        policies.revoke(id);
        vm.stopPrank();
        vm.expectRevert(_unexpected(id, LandPolicyRegistry.Status.Revoked));
        policies.requireAllowed(id, REGISTER, EventClass.Change);
        vm.expectRevert(_unexpected(id, LandPolicyRegistry.Status.Revoked));
        vm.prank(editor);
        policies.draft(REGISTER, RULES, uint64(block.timestamp), ALL_CLASSES);
    }

    function test_policyIsLimitedToItsRegister() public {
        vm.expectRevert(
            abi.encodeWithSelector(LandPolicyRegistry.PolicyNotForRegister.selector, policyId, OTHER_REGISTER)
        );
        policies.requireAllowed(policyId, OTHER_REGISTER, EventClass.Change);
    }

    function test_futurePolicyWaitsForItsDate() public {
        uint64 start = uint64(block.timestamp + 1 days);
        vm.prank(editor);
        bytes32 id = policies.draft(REGISTER, RULES, start, ALL_CLASSES);
        vm.prank(governor);
        policies.approve(id);
        vm.expectRevert(abi.encodeWithSelector(LandPolicyRegistry.PolicyNotEffective.selector, id, start));
        policies.requireAllowed(id, REGISTER, EventClass.Change);
        vm.warp(start);
        policies.requireAllowed(id, REGISTER, EventClass.Change);
    }

    function testFuzz_onlyListedClassesAreAllowed(uint8 mask, uint8 classSeed) public {
        uint16 classes = uint16(mask) & ALL_CLASSES;
        vm.assume(classes != 0);
        EventClass class = EventClass(bound(classSeed, 0, 7));
        bytes32 id = _approvedPolicy(REGISTER, classes);
        if (classes & (uint256(1) << uint256(class)) == 0) {
            vm.expectRevert(abi.encodeWithSelector(LandPolicyRegistry.ClassNotAllowed.selector, id, class));
        }
        policies.requireAllowed(id, REGISTER, class);
    }

    function test_authorityMustBeAContract() public {
        vm.expectRevert(LandPolicyRegistry.InvalidPolicy.selector);
        new LandPolicyRegistry(LandAuthority(address(1)));
    }
}
