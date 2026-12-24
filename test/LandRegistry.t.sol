// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {LandAuthority} from "../src/LandAuthority.sol";
import {LandPolicyRegistry} from "../src/LandPolicyRegistry.sol";
import {LandRegistry} from "../src/LandRegistry.sol";
import {
    ChildRecord,
    Encumbrance,
    EventClass,
    LandEvent,
    LandRecord,
    ParentRecord,
    RecordStatus,
    Reorganisation
} from "../src/LandTypes.sol";
import {LandFixture} from "./LandFixture.sol";

contract ContractAttester is IERC1271 {
    address private immutable _signer;

    constructor(address signer) {
        _signer = signer;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return ECDSA.recover(hash, signature) == _signer ? IERC1271.isValidSignature.selector : bytes4(0);
    }
}

contract LandRegistryTest is LandFixture {
    function _reorganisation(bytes32[] memory parents, uint256 childCount)
        private
        returns (Reorganisation memory o)
    {
        o.operationId = _random("operation");
        o.registerId = REGISTER;
        o.policyId = policyId;
        o.decisionRef = _random("decision");
        o.deadline = uint64(block.timestamp + 1 hours);
        o.parents = new ParentRecord[](parents.length);
        for (uint256 i = 0; i < parents.length; ++i) {
            LandRecord memory r = registry.getRecord(parents[i]);
            o.parents[i] = ParentRecord(parents[i], r.version, r.commitment, _random("closing"));
        }
        o.children = new ChildRecord[](childCount);
        for (uint256 i = 0; i < childCount; ++i) {
            o.children[i] = ChildRecord(_random("child"), _random("commitment"));
        }
    }

    function _one(bytes32 ref) private pure returns (bytes32[] memory refs) {
        refs = new bytes32[](1);
        refs[0] = ref;
    }

    // ---- Sequence ----

    function test_registerThenChange() public {
        bytes32 ref = _random("record");
        LandEvent memory first = _next(ref, EventClass.Register);
        _record(first);
        LandEvent memory second = _next(ref, EventClass.Change);
        bytes32 digest = registry.hashLandEvent(second);

        vm.expectEmit(address(registry));
        emit LandRegistry.OperationRecorded(
            second.operationId, policyId, second.decisionRef, attester, submitter, digest
        );
        vm.expectEmit(address(registry));
        emit LandRegistry.RecordVersioned(
            second.operationId, ref, REGISTER, EventClass.Change, 2, first.commitment, second.commitment
        );
        _record(second);

        LandRecord memory r = registry.getRecord(ref);
        assertEq(r.version, 2);
        assertEq(r.commitment, second.commitment);
        assertEq(r.registerId, REGISTER);
        assertEq(uint8(r.status), uint8(RecordStatus.Active));
        assertEq(registry.operationDigest(second.operationId), digest);
    }

    function test_operationIsRecordedOnce() public {
        bytes32 ref = _random("record");
        LandEvent memory e = _next(ref, EventClass.Register);
        _record(e);
        bytes memory repeated =
            abi.encodeWithSelector(LandRegistry.OperationAlreadyRecorded.selector, e.operationId);
        _expectRecordRevert(e, repeated);

        LandEvent memory other = _next(ref, EventClass.Change);
        other.operationId = e.operationId;
        _expectRecordRevert(other, repeated);
    }

    function testFuzz_wrongVersionIsRefused(uint64 version) public {
        bytes32 ref = _registered();
        vm.assume(version != 1);
        LandEvent memory e = _next(ref, EventClass.Change);
        e.expectedVersion = version;
        _expectRecordRevert(
            e, abi.encodeWithSelector(LandRegistry.StaleVersion.selector, ref, version, uint64(1))
        );
    }

    function test_wrongPreviousCommitmentIsRefused() public {
        bytes32 ref = _registered();
        LandEvent memory e = _next(ref, EventClass.Change);
        bytes32 actual = e.previousCommitment;
        e.previousCommitment = bytes32(uint256(1));
        _expectRecordRevert(
            e, abi.encodeWithSelector(LandRegistry.StaleCommitment.selector, ref, bytes32(uint256(1)), actual)
        );
        e.previousCommitment = actual;
        e.commitment = actual;
        _expectRecordRevert(e, abi.encodeWithSelector(LandRegistry.CommitmentUnchanged.selector, ref));
    }

    function test_firstRegistrationRules() public {
        bytes32 ref = _registered();
        LandEvent memory e = _next(ref, EventClass.Register);
        _expectRecordRevert(e, abi.encodeWithSelector(LandRegistry.InvalidEvent.selector));
        e.expectedVersion = 0;
        e.previousCommitment = 0;
        _expectRecordRevert(e, abi.encodeWithSelector(LandRegistry.RecordAlreadyExists.selector, ref));

        bytes32 unknown = _random("record");
        _expectRecordRevert(
            _next(unknown, EventClass.Change),
            abi.encodeWithSelector(LandRegistry.RecordNotActive.selector, unknown)
        );
    }

    function test_malformedEventsAreRefused() public {
        bytes32 ref = _registered();
        bytes memory invalid = abi.encodeWithSelector(LandRegistry.InvalidEvent.selector);
        LandEvent memory e = _next(ref, EventClass.None);
        _expectRecordRevert(e, invalid);
        e = _next(ref, EventClass.Reorganise);
        _expectRecordRevert(e, invalid);
        e = _next(0, EventClass.Register);
        _expectRecordRevert(e, invalid);
        e = _next(ref, EventClass.Change);
        e.commitment = 0;
        _expectRecordRevert(e, invalid);
        e = _next(ref, EventClass.Change);
        e.operationId = 0;
        _expectRecordRevert(e, invalid);
        e = _next(ref, EventClass.Change);
        e.decisionRef = 0;
        _expectRecordRevert(e, invalid);
        e = _next(ref, EventClass.Change);
        e.encumbranceRef = _random("encumbrance");
        _expectRecordRevert(e, invalid);
        e = _next(ref, EventClass.Change);
        e.blocking = true;
        _expectRecordRevert(e, invalid);
        e = _next(ref, EventClass.Encumber);
        _expectRecordRevert(e, invalid);
        e = _next(ref, EventClass.Release);
        e.encumbranceRef = _random("encumbrance");
        e.blocking = true;
        _expectRecordRevert(e, invalid);
    }

    // ---- Authorisation ----

    function testFuzz_onlySubmitterSends(address caller) public {
        vm.assume(caller != submitter);
        LandEvent memory e = _next(_random("record"), EventClass.Register);
        bytes memory signature = _sign(registry.hashLandEvent(e));
        vm.expectRevert(abi.encodeWithSelector(LandRegistry.NotSubmitter.selector, REGISTER, caller));
        vm.prank(caller);
        registry.record(e, attester, signature);
    }

    function test_attesterMustHoldTheRoleAndSign() public {
        LandEvent memory e = _next(_random("record"), EventClass.Register);
        bytes32 digest = registry.hashLandEvent(e);
        (address stranger, uint256 strangerKey) = makeAddrAndKey("stranger");
        bytes memory signature = _signWith(strangerKey, digest);
        vm.startPrank(submitter);
        vm.expectRevert(abi.encodeWithSelector(LandRegistry.NotAttester.selector, REGISTER, stranger));
        registry.record(e, stranger, signature);
        vm.expectRevert(LandRegistry.InvalidAttestation.selector);
        registry.record(e, attester, signature);
        vm.expectRevert(LandRegistry.InvalidAttestation.selector);
        registry.record(e, attester, "");
        vm.stopPrank();
    }

    /// @dev Changing any one signed field must break the attestation.
    function testFuzz_everyFieldIsSigned(uint8 fieldSeed) public {
        bytes32 ref = _registered();
        LandEvent memory e = _next(ref, EventClass.Encumber);
        e.encumbranceRef = _random("encumbrance");
        bytes memory signature = _sign(registry.hashLandEvent(e));

        uint256 field = bound(fieldSeed, 0, 10);
        if (field == 0) e.operationId = _random("other");
        if (field == 1) e.recordRef = _random("other");
        if (field == 2) (e.class, e.encumbranceRef) = (EventClass.Change, bytes32(0));
        if (field == 3) ++e.expectedVersion;
        if (field == 4) e.previousCommitment = _random("other");
        if (field == 5) e.commitment = _random("other");
        if (field == 6) e.policyId = _random("other");
        if (field == 7) e.decisionRef = _random("other");
        if (field == 8) e.encumbranceRef = _random("other");
        if (field == 9) e.blocking = true;
        if (field == 10) ++e.deadline;
        vm.expectRevert(LandRegistry.InvalidAttestation.selector);
        vm.prank(submitter);
        registry.record(e, attester, signature);
    }

    function test_attestationIsBoundToContractAndChain() public {
        LandEvent memory e = _next(_random("record"), EventClass.Register);
        bytes memory signature = _sign(registry.hashLandEvent(e));

        LandRegistry other = new LandRegistry(authority, policies);
        vm.expectRevert(LandRegistry.InvalidAttestation.selector);
        vm.prank(submitter);
        other.record(e, attester, signature);

        vm.chainId(999);
        vm.expectRevert(LandRegistry.InvalidAttestation.selector);
        vm.prank(submitter);
        registry.record(e, attester, signature);
    }

    /// @dev Checks our struct hashes against an independent EIP-712 implementation.
    function test_digestsMatchStandardTypedData() public {
        LandEvent memory e = _next(_registered(), EventClass.Encumber);
        e.encumbranceRef = _random("encumbrance");
        e.blocking = true;
        string memory eventType =
            "LandEvent(bytes32 operationId,bytes32 registerId,bytes32 recordRef,uint8 class,uint64 expectedVersion,bytes32 previousCommitment,bytes32 commitment,bytes32 policyId,bytes32 decisionRef,bytes32 encumbranceRef,bool blocking,uint64 deadline)";
        assertEq(registry.hashLandEvent(e), _typedData(vm.eip712HashStruct(eventType, abi.encode(e))));

        Reorganisation memory o = _reorganisation(_one(e.recordRef), 2);
        string memory reorganisationType =
            "Reorganisation(bytes32 operationId,bytes32 registerId,ParentRecord[] parents,ChildRecord[] children,bytes32 policyId,bytes32 decisionRef,uint64 deadline)ChildRecord(bytes32 recordRef,bytes32 commitment)ParentRecord(bytes32 recordRef,uint64 expectedVersion,bytes32 previousCommitment,bytes32 commitment)";
        assertEq(
            registry.hashReorganisation(o), _typedData(vm.eip712HashStruct(reorganisationType, abi.encode(o)))
        );
    }

    function _typedData(bytes32 structHash) private view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256(
                    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
                ),
                keccak256("NorChain LandRegistry"),
                keccak256("1"),
                block.chainid,
                address(registry)
            )
        );
        return keccak256(abi.encodePacked(hex"1901", domain, structHash));
    }

    function test_attestationExpires() public {
        LandEvent memory e = _next(_random("record"), EventClass.Register);
        vm.warp(e.deadline + 1);
        _expectRecordRevert(e, abi.encodeWithSelector(LandRegistry.AttestationExpired.selector, e.deadline));
        vm.warp(e.deadline);
        _record(e);
    }

    function test_contractCanAttest() public {
        address wallet = address(new ContractAttester(attester));
        vm.prank(governor);
        authority.setAttester(REGISTER, wallet, true);
        LandEvent memory e = _next(_random("record"), EventClass.Register);
        bytes memory signature = _sign(registry.hashLandEvent(e));
        vm.prank(submitter);
        registry.record(e, wallet, signature);
        assertEq(registry.getRecord(e.recordRef).version, 1);
    }

    function test_removedAccountsStopWorking() public {
        LandEvent memory e = _next(_random("record"), EventClass.Register);
        vm.prank(governor);
        authority.setAttester(REGISTER, attester, false);
        _expectRecordRevert(e, abi.encodeWithSelector(LandRegistry.NotAttester.selector, REGISTER, attester));
        vm.prank(governor);
        authority.setSubmitter(REGISTER, submitter, false);
        _expectRecordRevert(
            e, abi.encodeWithSelector(LandRegistry.NotSubmitter.selector, REGISTER, submitter)
        );
    }

    function test_pauseAndInactiveRegisterStopWrites() public {
        LandEvent memory e = _next(_random("record"), EventClass.Register);
        vm.prank(guardian);
        authority.pause();
        _expectRecordRevert(e, abi.encodeWithSelector(Pausable.EnforcedPause.selector));
        vm.startPrank(governor);
        authority.unpause();
        authority.setRegister(REGISTER, false);
        vm.stopPrank();
        _expectRecordRevert(e, abi.encodeWithSelector(LandAuthority.RegisterNotActive.selector, REGISTER));
    }

    function test_registersAreSeparate() public {
        bytes32 ref = _registered();
        vm.startPrank(governor);
        authority.setRegister(OTHER_REGISTER, true);
        authority.setSubmitter(OTHER_REGISTER, submitter, true);
        authority.setAttester(OTHER_REGISTER, attester, true);
        vm.stopPrank();
        LandEvent memory e = _next(ref, EventClass.Change);
        e.registerId = OTHER_REGISTER;
        e.policyId = _approvedPolicy(OTHER_REGISTER, ALL_CLASSES);
        _expectRecordRevert(
            e, abi.encodeWithSelector(LandRegistry.WrongRegister.selector, ref, OTHER_REGISTER)
        );
    }

    function test_policyMustPermitTheClass() public {
        bytes32 ref = _registered();
        LandEvent memory e = _next(ref, EventClass.Change);
        e.policyId = _approvedPolicy(REGISTER, uint16(1) << uint16(EventClass.Register));
        _expectRecordRevert(
            e,
            abi.encodeWithSelector(LandPolicyRegistry.ClassNotAllowed.selector, e.policyId, EventClass.Change)
        );
    }

    // ---- Encumbrances ----

    function test_securityDoesNotBlockButStopsRetirement() public {
        bytes32 ref = _registered();
        bytes32 security = _encumbered(ref, false);
        _record(_next(ref, EventClass.Change));
        _expectRecordRevert(
            _next(ref, EventClass.Retire), abi.encodeWithSelector(LandRegistry.RecordEncumbered.selector, ref)
        );
        _release(ref, security);
        _record(_next(ref, EventClass.Retire));
        assertEq(uint8(registry.getRecord(ref).status), uint8(RecordStatus.Retired));
        _expectRecordRevert(
            _next(ref, EventClass.Amend), abi.encodeWithSelector(LandRegistry.RecordNotActive.selector, ref)
        );
    }

    function test_blockStopsChangesUntilEveryBlockIsReleased() public {
        bytes32 ref = _registered();
        bytes32 dispute = _encumbered(ref, true);
        bytes32 courtOrder = _encumbered(ref, true);
        bytes memory blocked = abi.encodeWithSelector(LandRegistry.RecordBlocked.selector, ref);

        LandEvent memory security = _next(ref, EventClass.Encumber);
        security.encumbranceRef = _random("encumbrance");
        _expectRecordRevert(security, blocked);
        _expectRecordRevert(_next(ref, EventClass.Change), blocked);

        _record(_next(ref, EventClass.Amend));
        _release(ref, dispute);
        _expectRecordRevert(_next(ref, EventClass.Change), blocked);
        _release(ref, courtOrder);
        _record(_next(ref, EventClass.Change));
    }

    function test_encumbranceLifecycle() public {
        bytes32 ref = _registered();
        bytes32 other = _registered();
        bytes32 security = _encumbered(ref, false);
        Encumbrance memory n = registry.getEncumbrance(security);
        assertEq(n.recordRef, ref);
        assertTrue(n.open);
        assertFalse(n.blocking);

        LandEvent memory e = _next(other, EventClass.Release);
        e.encumbranceRef = security;
        _expectRecordRevert(
            e, abi.encodeWithSelector(LandRegistry.EncumbranceNotOpen.selector, security, other)
        );
        _release(ref, security);
        assertFalse(registry.getEncumbrance(security).open);

        e = _next(ref, EventClass.Release);
        e.encumbranceRef = security;
        _expectRecordRevert(
            e, abi.encodeWithSelector(LandRegistry.EncumbranceNotOpen.selector, security, ref)
        );
        e = _next(ref, EventClass.Encumber);
        e.encumbranceRef = security;
        _expectRecordRevert(
            e, abi.encodeWithSelector(LandRegistry.EncumbranceAlreadyExists.selector, security)
        );
    }

    // ---- Split, merge, reallocation ----

    function test_split() public {
        bytes32 parent = _registered();
        Reorganisation memory o = _reorganisation(_one(parent), 2);
        _reorganise(o);
        LandRecord memory p = registry.getRecord(parent);
        assertEq(uint8(p.status), uint8(RecordStatus.Retired));
        assertEq(p.version, 2);
        for (uint256 i = 0; i < 2; ++i) {
            LandRecord memory c = registry.getRecord(o.children[i].recordRef);
            assertEq(uint8(c.status), uint8(RecordStatus.Active));
            assertEq(c.version, 1);
            assertEq(c.commitment, o.children[i].commitment);
            assertEq(c.registerId, REGISTER);
        }
        _expectReorganiseRevert(
            o, abi.encodeWithSelector(LandRegistry.OperationAlreadyRecorded.selector, o.operationId)
        );
    }

    function test_mergeOfTheLargestSizeFitsInABlock() public {
        uint256 size = registry.MAX_REORGANISATION_SIZE();
        bytes32[] memory parents = new bytes32[](size);
        for (uint256 i = 0; i < size; ++i) {
            parents[i] = _registered();
        }
        Reorganisation memory o = _reorganisation(parents, size);
        uint256 before = gasleft();
        _reorganise(o);
        assertLt(before - gasleft(), 15_000_000);
    }

    function test_reorganisationIsAllOrNothing() public {
        bytes32[] memory parents = new bytes32[](2);
        parents[0] = _registered();
        parents[1] = _registered();
        _encumbered(parents[1], false);
        _expectReorganiseRevert(
            _reorganisation(parents, 1),
            abi.encodeWithSelector(LandRegistry.RecordEncumbered.selector, parents[1])
        );
        assertEq(uint8(registry.getRecord(parents[0]).status), uint8(RecordStatus.Active));
        assertEq(registry.getRecord(parents[0]).version, 1);

        parents[1] = parents[0];
        _expectReorganiseRevert(
            _reorganisation(parents, 1),
            abi.encodeWithSelector(LandRegistry.RecordNotActive.selector, parents[0])
        );
    }

    function test_malformedReorganisationsAreRefused() public {
        bytes32[] memory parent = _one(_registered());
        bytes memory invalid = abi.encodeWithSelector(LandRegistry.InvalidEvent.selector);
        _expectReorganiseRevert(_reorganisation(parent, 0), invalid);
        _expectReorganiseRevert(_reorganisation(parent, 1), invalid);
        _expectReorganiseRevert(_reorganisation(parent, 51), invalid);
        _expectReorganiseRevert(_reorganisation(new bytes32[](0), 2), invalid);
        _expectReorganiseRevert(_reorganisation(new bytes32[](51), 1), invalid);

        Reorganisation memory o = _reorganisation(parent, 2);
        o.parents[0].commitment = 0;
        _expectReorganiseRevert(o, invalid);
        o = _reorganisation(parent, 2);
        o.children[1].commitment = 0;
        _expectReorganiseRevert(o, invalid);
        o = _reorganisation(parent, 2);
        o.children[1].recordRef = o.children[0].recordRef;
        _expectReorganiseRevert(
            o, abi.encodeWithSelector(LandRegistry.RecordAlreadyExists.selector, o.children[0].recordRef)
        );
    }

    function test_reorganisationContentIsSigned() public {
        Reorganisation memory o = _reorganisation(_one(_registered()), 2);
        bytes memory signature = _sign(registry.hashReorganisation(o));
        o.children[1].commitment = _random("other");
        vm.expectRevert(LandRegistry.InvalidAttestation.selector);
        vm.prank(submitter);
        registry.reorganise(o, attester, signature);
    }

    function test_contractsMustShareOneAuthority() public {
        LandAuthority other = new LandAuthority(governor);
        vm.expectRevert(LandRegistry.AuthorityMismatch.selector);
        new LandRegistry(other, policies);
    }
}
