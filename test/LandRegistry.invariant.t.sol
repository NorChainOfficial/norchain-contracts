// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {LandRegistry} from "../src/LandRegistry.sol";
import {
    ChildRecord,
    EventClass,
    LandEvent,
    LandRecord,
    ParentRecord,
    RecordStatus,
    Reorganisation
} from "../src/LandTypes.sol";
import {LandFixture} from "./LandFixture.sol";

/// @dev Sends random valid, stale and repeated events, and keeps its own model of what should have happened.
contract LandHandler is LandFixture {
    bytes32[] public records;
    bytes32[] public encumbrances;
    LandEvent[] private _accepted;
    mapping(bytes32 recordRef => uint64) public modelVersion;
    mapping(bytes32 recordRef => bytes32) public modelCommitment;
    mapping(bytes32 recordRef => bool) public modelRetired;
    mapping(bytes32 encumbranceRef => bytes32) public modelEncumbered;
    mapping(bytes32 encumbranceRef => bool) public modelOpen;
    mapping(bytes32 encumbranceRef => bool) public modelBlocking;
    mapping(EventClass class => uint256) public accepted;
    uint256 public refused;
    bool public ruleBroken;

    constructor() {
        LandFixture.setUp();
    }

    function setUp() public override {}

    function land() external view returns (LandRegistry) {
        return registry;
    }

    function recordCount() external view returns (uint256) {
        return records.length;
    }

    function encumbranceCount() external view returns (uint256) {
        return encumbrances.length;
    }

    function register() external {
        LandEvent memory e = _next(_random("record"), EventClass.Register);
        _submit(e, true);
        records.push(e.recordRef);
    }

    function change(uint256 seed) external {
        _onRecord(seed, EventClass.Change);
    }

    function amend(uint256 seed) external {
        _onRecord(seed, EventClass.Amend);
    }

    function retire(uint256 seed) external {
        // Rare, so that most records live long enough to build up history.
        if (seed % 8 == 0) _onRecord(seed / 8, EventClass.Retire);
    }

    function encumber(uint256 seed, bool blocking) external {
        if (records.length == 0) return;
        bytes32 ref = records[seed % records.length];
        LandEvent memory e = _next(ref, EventClass.Encumber);
        e.encumbranceRef = _random("encumbrance");
        e.blocking = blocking;
        (, uint256 blocks) = openCounts(ref);
        if (_submit(e, !modelRetired[ref] && (blocking || blocks == 0))) {
            encumbrances.push(e.encumbranceRef);
            modelEncumbered[e.encumbranceRef] = ref;
            modelOpen[e.encumbranceRef] = true;
            modelBlocking[e.encumbranceRef] = blocking;
        }
    }

    function release(uint256 seed) external {
        if (encumbrances.length == 0) return;
        bytes32 encumbranceRef = encumbrances[seed % encumbrances.length];
        LandEvent memory e = _next(modelEncumbered[encumbranceRef], EventClass.Release);
        e.encumbranceRef = encumbranceRef;
        if (_submit(e, modelOpen[encumbranceRef])) modelOpen[encumbranceRef] = false;
    }

    function split(uint256 seed) external {
        if (records.length == 0) return;
        bytes32 ref = records[seed % records.length];
        Reorganisation memory o;
        o.operationId = _random("operation");
        o.registerId = REGISTER;
        o.policyId = policyId;
        o.decisionRef = _random("decision");
        o.deadline = uint64(block.timestamp + 1 hours);
        o.parents = new ParentRecord[](1);
        o.parents[0] = ParentRecord(ref, modelVersion[ref], modelCommitment[ref], _random("closing"));
        o.children = new ChildRecord[](2);
        o.children[0] = ChildRecord(_random("record"), _random("commitment"));
        o.children[1] = ChildRecord(_random("record"), _random("commitment"));
        (uint256 open,) = openCounts(ref);
        bool expected = !modelRetired[ref] && open == 0;

        bytes memory signature = _sign(registry.hashReorganisation(o));
        vm.prank(submitter);
        try registry.reorganise(o, attester, signature) {
            if (!expected) ruleBroken = true;
            ++accepted[EventClass.Reorganise];
            modelRetired[ref] = true;
            ++modelVersion[ref];
            modelCommitment[ref] = o.parents[0].commitment;
            for (uint256 i = 0; i < 2; ++i) {
                records.push(o.children[i].recordRef);
                modelVersion[o.children[i].recordRef] = 1;
                modelCommitment[o.children[i].recordRef] = o.children[i].commitment;
            }
        } catch {
            if (expected) ruleBroken = true;
            ++refused;
        }
    }

    /// @dev Sends an accepted event again, either unchanged or re-signed against the latest version.
    function repeat(uint256 seed, bool refresh) external {
        if (_accepted.length == 0) return;
        LandEvent memory e = _accepted[seed % _accepted.length];
        if (refresh) {
            e.expectedVersion = modelVersion[e.recordRef];
            e.previousCommitment = modelCommitment[e.recordRef];
            e.commitment = _random("commitment");
        }
        _submit(e, false);
    }

    function stale(uint256 seed, uint64 version) external {
        if (records.length == 0) return;
        bytes32 ref = records[seed % records.length];
        if (version == modelVersion[ref]) return;
        LandEvent memory e = _next(ref, EventClass.Amend);
        e.expectedVersion = version;
        _submit(e, false);
    }

    function openCounts(bytes32 ref) public view returns (uint256 open, uint256 blocks) {
        for (uint256 i = 0; i < encumbrances.length; ++i) {
            if (modelEncumbered[encumbrances[i]] != ref || !modelOpen[encumbrances[i]]) continue;
            ++open;
            if (modelBlocking[encumbrances[i]]) ++blocks;
        }
    }

    function _onRecord(uint256 seed, EventClass class) private {
        if (records.length == 0) return;
        bytes32 ref = records[seed % records.length];
        (uint256 open, uint256 blocks) = openCounts(ref);
        bool expected = !modelRetired[ref] && (class != EventClass.Change || blocks == 0)
            && (class != EventClass.Retire || open == 0);
        if (_submit(_next(ref, class), expected) && class == EventClass.Retire) modelRetired[ref] = true;
    }

    function _submit(LandEvent memory e, bool expected) private returns (bool ok) {
        bytes memory signature = _sign(registry.hashLandEvent(e));
        vm.prank(submitter);
        try registry.record(e, attester, signature) {
            ok = true;
            ++accepted[e.class];
            ++modelVersion[e.recordRef];
            modelCommitment[e.recordRef] = e.commitment;
            _accepted.push(e);
        } catch {
            ++refused;
        }
        if (ok != expected) ruleBroken = true;
    }
}

contract LandRegistryInvariantTest is LandFixture {
    LandHandler private _handler;

    function setUp() public override {
        _handler = new LandHandler();
        targetContract(address(_handler));
        bytes4[] memory selectors = new bytes4[](9);
        selectors[0] = LandHandler.register.selector;
        selectors[1] = LandHandler.change.selector;
        selectors[2] = LandHandler.amend.selector;
        selectors[3] = LandHandler.retire.selector;
        selectors[4] = LandHandler.encumber.selector;
        selectors[5] = LandHandler.release.selector;
        selectors[6] = LandHandler.split.selector;
        selectors[7] = LandHandler.repeat.selector;
        selectors[8] = LandHandler.stale.selector;
        targetSelector(FuzzSelector(address(_handler), selectors));
    }

    /// @notice Every event is accepted or refused exactly as the model predicts. This includes repeated operation
    ///         IDs and stale versions, which must always be refused.
    function invariant_onlyExpectedEventsAreAccepted() public view {
        assertFalse(_handler.ruleBroken());
    }

    /// @notice Each accepted event raises a version by exactly one, and nothing else changes a record.
    function invariant_recordsMatchTheModel() public view {
        LandRegistry land = _handler.land();
        for (uint256 i = 0; i < _handler.recordCount(); ++i) {
            bytes32 ref = _handler.records(i);
            LandRecord memory r = land.getRecord(ref);
            (uint256 open, uint256 blocks) = _handler.openCounts(ref);
            assertEq(r.version, _handler.modelVersion(ref));
            assertEq(r.commitment, _handler.modelCommitment(ref));
            assertEq(r.status == RecordStatus.Retired, _handler.modelRetired(ref));
            assertEq(r.openEncumbrances, open);
            assertEq(r.blockingEncumbrances, blocks);
            if (r.status == RecordStatus.Retired) assertEq(r.openEncumbrances, 0);
        }
    }

    function invariant_encumbrancesMatchTheModel() public view {
        LandRegistry land = _handler.land();
        for (uint256 i = 0; i < _handler.encumbranceCount(); ++i) {
            bytes32 ref = _handler.encumbrances(i);
            assertEq(land.getEncumbrance(ref).open, _handler.modelOpen(ref));
            assertEq(land.getEncumbrance(ref).recordRef, _handler.modelEncumbered(ref));
        }
    }

    /// @dev Guards against a handler that quietly stops exercising the contract.
    function test_handlerReachesEveryClass() public {
        _handler.register();
        _handler.change(0);
        _handler.amend(0);
        _handler.encumber(0, true);
        _handler.change(0);
        _handler.release(0);
        _handler.repeat(1, true);
        _handler.split(0);
        _handler.retire(8);
        for (uint8 class = 1; class <= uint8(type(EventClass).max); ++class) {
            assertGt(_handler.accepted(EventClass(class)), 0);
        }
        assertEq(_handler.refused(), 2);
        assertFalse(_handler.ruleBroken());
    }
}
