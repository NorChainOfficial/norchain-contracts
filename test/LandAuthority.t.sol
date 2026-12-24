// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {LandAuthority} from "../src/LandAuthority.sol";
import {LandFixture} from "./LandFixture.sol";

contract LandAuthorityTest is LandFixture {
    function testFuzz_onlyGovernorManagesRoles(address caller) public {
        vm.assume(caller != governor);
        bytes memory denied = abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, caller);
        vm.startPrank(caller);
        vm.expectRevert(denied);
        authority.setRegister(REGISTER, false);
        vm.expectRevert(denied);
        authority.setSubmitter(REGISTER, caller, true);
        vm.expectRevert(denied);
        authority.setAttester(REGISTER, caller, true);
        vm.expectRevert(denied);
        authority.setGuardian(caller, true);
        vm.expectRevert(denied);
        authority.setPolicyEditor(caller, true);
        vm.expectRevert(denied);
        authority.unpause();
        vm.expectRevert(denied);
        authority.transferOwnership(caller);
        vm.stopPrank();
    }

    function test_oneAccountCannotSubmitAndAttest() public {
        vm.startPrank(governor);
        vm.expectRevert(
            abi.encodeWithSelector(LandAuthority.RolesMustBeSeparate.selector, REGISTER, submitter)
        );
        authority.setAttester(REGISTER, submitter, true);
        vm.expectRevert(
            abi.encodeWithSelector(LandAuthority.RolesMustBeSeparate.selector, REGISTER, attester)
        );
        authority.setSubmitter(REGISTER, attester, true);

        authority.setSubmitter(REGISTER, submitter, false);
        authority.setAttester(REGISTER, submitter, true);
        vm.stopPrank();
        assertTrue(authority.isAttester(REGISTER, submitter));
    }

    function test_zeroValuesAreRefused() public {
        vm.startPrank(governor);
        vm.expectRevert(LandAuthority.ZeroValue.selector);
        authority.setRegister(0, true);
        vm.expectRevert(LandAuthority.ZeroValue.selector);
        authority.setSubmitter(REGISTER, address(0), true);
        vm.expectRevert(LandAuthority.ZeroValue.selector);
        authority.setAttester(0, attester, true);
        vm.expectRevert(LandAuthority.ZeroValue.selector);
        authority.setGuardian(address(0), true);
        vm.expectRevert(LandAuthority.ZeroValue.selector);
        authority.setPolicyEditor(address(0), true);
        vm.stopPrank();
    }

    function test_guardianStopsAndOnlyGovernorRestarts() public {
        vm.expectRevert(abi.encodeWithSelector(LandAuthority.NotGuardian.selector, governor));
        vm.prank(governor);
        authority.pause();

        vm.prank(guardian);
        authority.pause();
        vm.expectRevert(Pausable.EnforcedPause.selector);
        authority.requireWritable(REGISTER);

        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, guardian));
        vm.prank(guardian);
        authority.unpause();

        vm.prank(governor);
        authority.unpause();
        authority.requireWritable(REGISTER);
    }

    function test_governanceMovesInTwoStepsAndCannotBeDropped() public {
        address next = makeAddr("next governor");
        vm.startPrank(governor);
        vm.expectRevert(LandAuthority.GovernanceCannotBeRenounced.selector);
        authority.renounceOwnership();
        authority.transferOwnership(next);
        vm.stopPrank();
        assertEq(authority.owner(), governor);
        vm.prank(next);
        authority.acceptOwnership();
        assertEq(authority.owner(), next);
    }
}
