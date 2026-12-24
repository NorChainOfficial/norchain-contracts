// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {LandAuthority} from "./LandAuthority.sol";
import {LandPolicyRegistry} from "./LandPolicyRegistry.sol";
import {
    ChildRecord,
    Encumbrance,
    EventClass,
    LandEvent,
    LandRecord,
    ParentRecord,
    RecordStatus,
    Reorganisation
} from "./LandTypes.sol";

/// @title LandRegistry
/// @notice Append-only sequence of commitments to land records that the competent authority has already decided
///         and registered.
/// @dev A record is not a token. It has no holder on-chain, no balance and no transfer function, and nobody can
///      move a right by signing a transaction. A valid entry shows that a record version has not changed since it
///      was recorded. It does not show who holds a right, or that the decision was lawful.
///
///      Every write needs two accounts: a submitter that sends it and an attester that signs its exact content.
contract LandRegistry is EIP712 {
    bytes32 public constant LAND_EVENT_TYPEHASH = keccak256(
        "LandEvent(bytes32 operationId,bytes32 registerId,bytes32 recordRef,uint8 class,uint64 expectedVersion,bytes32 previousCommitment,bytes32 commitment,bytes32 policyId,bytes32 decisionRef,bytes32 encumbranceRef,bool blocking,uint64 deadline)"
    );
    bytes32 public constant PARENT_TYPEHASH = keccak256(
        "ParentRecord(bytes32 recordRef,uint64 expectedVersion,bytes32 previousCommitment,bytes32 commitment)"
    );
    bytes32 public constant CHILD_TYPEHASH = keccak256("ChildRecord(bytes32 recordRef,bytes32 commitment)");
    bytes32 public constant REORGANISATION_TYPEHASH = keccak256(
        "Reorganisation(bytes32 operationId,bytes32 registerId,ParentRecord[] parents,ChildRecord[] children,bytes32 policyId,bytes32 decisionRef,uint64 deadline)ChildRecord(bytes32 recordRef,bytes32 commitment)ParentRecord(bytes32 recordRef,uint64 expectedVersion,bytes32 previousCommitment,bytes32 commitment)"
    );

    /// @notice Limit on parents and on children in one reorganisation, so it always fits in a block.
    uint256 public constant MAX_REORGANISATION_SIZE = 50;

    LandAuthority public immutable authority;
    LandPolicyRegistry public immutable policies;

    mapping(bytes32 recordRef => LandRecord) private _records;
    mapping(bytes32 encumbranceRef => Encumbrance) private _encumbrances;

    /// @notice Signed digest of a completed operation, or zero. After a timeout, a client compares this with its
    ///         own digest to learn whether its event was recorded or its operation ID was used for something else.
    mapping(bytes32 operationId => bytes32 digest) public operationDigest;

    /// @notice One new version of one record. A reorganisation emits one of these for each record involved.
    event RecordVersioned(
        bytes32 indexed operationId,
        bytes32 indexed recordRef,
        bytes32 indexed registerId,
        EventClass class,
        uint64 version,
        bytes32 previousCommitment,
        bytes32 commitment
    );
    /// @notice Who recorded an operation, and on what basis. Emitted once for each operation.
    event OperationRecorded(
        bytes32 indexed operationId,
        bytes32 indexed policyId,
        bytes32 decisionRef,
        address indexed attester,
        address submitter,
        bytes32 digest
    );
    event EncumbranceOpened(bytes32 indexed encumbranceRef, bytes32 indexed recordRef, bool blocking);
    event EncumbranceReleased(bytes32 indexed encumbranceRef, bytes32 indexed recordRef);

    error InvalidEvent();
    error AuthorityMismatch();
    error NotSubmitter(bytes32 registerId, address account);
    error NotAttester(bytes32 registerId, address account);
    error InvalidAttestation();
    error AttestationExpired(uint64 deadline);
    error OperationAlreadyRecorded(bytes32 operationId);
    error RecordAlreadyExists(bytes32 recordRef);
    error RecordNotActive(bytes32 recordRef);
    error WrongRegister(bytes32 recordRef, bytes32 registerId);
    error StaleVersion(bytes32 recordRef, uint64 expected, uint64 actual);
    error StaleCommitment(bytes32 recordRef, bytes32 expected, bytes32 actual);
    error CommitmentUnchanged(bytes32 recordRef);
    error RecordBlocked(bytes32 recordRef);
    error RecordEncumbered(bytes32 recordRef);
    error EncumbranceAlreadyExists(bytes32 encumbranceRef);
    error EncumbranceNotOpen(bytes32 encumbranceRef, bytes32 recordRef);

    constructor(LandAuthority authority_, LandPolicyRegistry policies_) EIP712("NorChain LandRegistry", "1") {
        if (address(policies_.authority()) != address(authority_)) revert AuthorityMismatch();
        authority = authority_;
        policies = policies_;
    }

    /// @notice Records one event on one record.
    /// @param attester Account that signed `hashLandEvent(e)`. It may be a contract that implements ERC-1271.
    function record(LandEvent calldata e, address attester, bytes calldata signature) external {
        if (
            e.class == EventClass.None || e.class == EventClass.Reorganise || e.recordRef == 0
                || e.commitment == 0
        ) revert InvalidEvent();
        bool usesEncumbrance = e.class == EventClass.Encumber || e.class == EventClass.Release;
        if (usesEncumbrance != (e.encumbranceRef != 0)) revert InvalidEvent();
        if (e.blocking && e.class != EventClass.Encumber) revert InvalidEvent();

        bytes32 digest = hashLandEvent(e);
        _authorise(e.registerId, attester, digest, signature, e.deadline);
        _complete(e.operationId, e.policyId, e.registerId, e.class, e.decisionRef, attester, digest);

        if (e.class == EventClass.Register) {
            if (e.expectedVersion != 0 || e.previousCommitment != 0) revert InvalidEvent();
            _create(e.operationId, e.registerId, e.recordRef, e.commitment, EventClass.Register);
            return;
        }

        LandRecord storage r =
            _loadCurrent(e.recordRef, e.registerId, e.expectedVersion, e.previousCommitment);
        if (e.class == EventClass.Change) {
            if (r.blockingEncumbrances != 0) revert RecordBlocked(e.recordRef);
        } else if (e.class == EventClass.Encumber) {
            _openEncumbrance(r, e.recordRef, e.encumbranceRef, e.blocking);
        } else if (e.class == EventClass.Release) {
            _releaseEncumbrance(r, e.recordRef, e.encumbranceRef);
        } else if (e.class == EventClass.Retire) {
            _retire(r, e.recordRef);
        }
        _advance(r, e.operationId, e.recordRef, e.class, e.commitment);
    }

    /// @notice Records a split, merge or reallocation. Every parent ends and every child starts, or nothing happens.
    /// @dev Parents must be free of encumbrances. How a mortgage or restriction carries over to new parcels is a
    ///      legal question, so the authority has to settle it first.
    function reorganise(Reorganisation calldata o, address attester, bytes calldata signature) external {
        uint256 parentCount = o.parents.length;
        uint256 childCount = o.children.length;
        if (
            parentCount == 0 || childCount == 0 || (parentCount == 1 && childCount == 1)
                || parentCount > MAX_REORGANISATION_SIZE || childCount > MAX_REORGANISATION_SIZE
        ) revert InvalidEvent();

        bytes32 digest = hashReorganisation(o);
        _authorise(o.registerId, attester, digest, signature, o.deadline);
        _complete(
            o.operationId, o.policyId, o.registerId, EventClass.Reorganise, o.decisionRef, attester, digest
        );

        for (uint256 i = 0; i < parentCount; ++i) {
            ParentRecord calldata p = o.parents[i];
            if (p.commitment == 0) revert InvalidEvent();
            LandRecord storage r =
                _loadCurrent(p.recordRef, o.registerId, p.expectedVersion, p.previousCommitment);
            _retire(r, p.recordRef);
            _advance(r, o.operationId, p.recordRef, EventClass.Reorganise, p.commitment);
        }
        for (uint256 i = 0; i < childCount; ++i) {
            ChildRecord calldata c = o.children[i];
            if (c.recordRef == 0 || c.commitment == 0) revert InvalidEvent();
            _create(o.operationId, o.registerId, c.recordRef, c.commitment, EventClass.Reorganise);
        }
    }

    function getRecord(bytes32 recordRef) external view returns (LandRecord memory) {
        return _records[recordRef];
    }

    function getEncumbrance(bytes32 encumbranceRef) external view returns (Encumbrance memory) {
        return _encumbrances[encumbranceRef];
    }

    /// @notice EIP-712 digest that the attester signs. It is bound to this contract and this chain.
    function hashLandEvent(LandEvent calldata e) public view returns (bytes32) {
        // Every member is a static type, so abi.encode of the struct equals the EIP-712 encoding of its members.
        return _hashTypedDataV4(keccak256(abi.encode(LAND_EVENT_TYPEHASH, e)));
    }

    /// @notice EIP-712 digest that the attester signs. It is bound to this contract and this chain.
    function hashReorganisation(Reorganisation calldata o) public view returns (bytes32) {
        bytes32[] memory parents = new bytes32[](o.parents.length);
        for (uint256 i = 0; i < parents.length; ++i) {
            parents[i] = keccak256(abi.encode(PARENT_TYPEHASH, o.parents[i]));
        }
        bytes32[] memory children = new bytes32[](o.children.length);
        for (uint256 i = 0; i < children.length; ++i) {
            children[i] = keccak256(abi.encode(CHILD_TYPEHASH, o.children[i]));
        }
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    REORGANISATION_TYPEHASH,
                    o.operationId,
                    o.registerId,
                    keccak256(abi.encodePacked(parents)),
                    keccak256(abi.encodePacked(children)),
                    o.policyId,
                    o.decisionRef,
                    o.deadline
                )
            )
        );
    }

    function _authorise(
        bytes32 registerId,
        address attester,
        bytes32 digest,
        bytes calldata signature,
        uint64 deadline
    ) private view {
        authority.requireWritable(registerId);
        if (!authority.isSubmitter(registerId, msg.sender)) revert NotSubmitter(registerId, msg.sender);
        if (!authority.isAttester(registerId, attester)) revert NotAttester(registerId, attester);
        // Validators can shift the time by seconds, which does not matter here.
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > deadline) revert AttestationExpired(deadline);
        if (!SignatureChecker.isValidSignatureNowCalldata(attester, digest, signature)) {
            revert InvalidAttestation();
        }
    }

    function _complete(
        bytes32 operationId,
        bytes32 policyId,
        bytes32 registerId,
        EventClass class,
        bytes32 decisionRef,
        address attester,
        bytes32 digest
    ) private {
        if (operationId == 0 || decisionRef == 0) revert InvalidEvent();
        if (operationDigest[operationId] != 0) revert OperationAlreadyRecorded(operationId);
        policies.requireAllowed(policyId, registerId, class);
        operationDigest[operationId] = digest;
        emit OperationRecorded(operationId, policyId, decisionRef, attester, msg.sender, digest);
    }

    function _create(
        bytes32 operationId,
        bytes32 registerId,
        bytes32 recordRef,
        bytes32 commitment,
        EventClass class
    ) private {
        LandRecord storage r = _records[recordRef];
        if (r.status != RecordStatus.None) revert RecordAlreadyExists(recordRef);
        r.registerId = registerId;
        r.status = RecordStatus.Active;
        _advance(r, operationId, recordRef, class, commitment);
    }

    function _loadCurrent(
        bytes32 recordRef,
        bytes32 registerId,
        uint64 expectedVersion,
        bytes32 previousCommitment
    ) private view returns (LandRecord storage r) {
        r = _records[recordRef];
        if (r.status != RecordStatus.Active) revert RecordNotActive(recordRef);
        if (r.registerId != registerId) revert WrongRegister(recordRef, registerId);
        if (r.version != expectedVersion) revert StaleVersion(recordRef, expectedVersion, r.version);
        if (r.commitment != previousCommitment) {
            revert StaleCommitment(recordRef, previousCommitment, r.commitment);
        }
    }

    function _advance(
        LandRecord storage r,
        bytes32 operationId,
        bytes32 recordRef,
        EventClass class,
        bytes32 commitment
    ) private {
        bytes32 previous = r.commitment;
        // Each version uses a fresh secret, so an equal commitment means the caller made a mistake.
        if (commitment == previous) revert CommitmentUnchanged(recordRef);
        uint64 version = r.version + 1;
        r.version = version;
        r.commitment = commitment;
        emit RecordVersioned(operationId, recordRef, r.registerId, class, version, previous, commitment);
    }

    function _openEncumbrance(LandRecord storage r, bytes32 recordRef, bytes32 encumbranceRef, bool blocking)
        private
    {
        if (_encumbrances[encumbranceRef].recordRef != 0) revert EncumbranceAlreadyExists(encumbranceRef);
        // New security waits while the record is blocked. A further court order or dispute does not.
        if (!blocking && r.blockingEncumbrances != 0) revert RecordBlocked(recordRef);
        _encumbrances[encumbranceRef] = Encumbrance(recordRef, true, blocking);
        ++r.openEncumbrances;
        if (blocking) ++r.blockingEncumbrances;
        emit EncumbranceOpened(encumbranceRef, recordRef, blocking);
    }

    function _releaseEncumbrance(LandRecord storage r, bytes32 recordRef, bytes32 encumbranceRef) private {
        Encumbrance storage n = _encumbrances[encumbranceRef];
        if (!n.open || n.recordRef != recordRef) revert EncumbranceNotOpen(encumbranceRef, recordRef);
        n.open = false;
        --r.openEncumbrances;
        if (n.blocking) --r.blockingEncumbrances;
        emit EncumbranceReleased(encumbranceRef, recordRef);
    }

    function _retire(LandRecord storage r, bytes32 recordRef) private {
        if (r.openEncumbrances != 0) revert RecordEncumbered(recordRef);
        r.status = RecordStatus.Retired;
    }
}
