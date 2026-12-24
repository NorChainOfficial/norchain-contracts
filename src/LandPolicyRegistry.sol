// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {LandAuthority} from "./LandAuthority.sol";
import {EventClass} from "./LandTypes.sol";

/// @title LandPolicyRegistry
/// @notice Pins the approved versions of the legal rule tables. A new law means a new policy, not new code.
/// @dev The tables and their legal citations live off-chain and are evaluated there. This contract stores their
///      digest and the event classes each one permits. Anything that no approved policy permits is refused.
contract LandPolicyRegistry {
    enum Status {
        None,
        Draft,
        Approved,
        Revoked
    }

    struct Policy {
        bytes32 registerId;
        /// SHA-256 of the published rule table.
        bytes32 rulesDigest;
        uint64 effectiveFrom;
        /// Bit n is set when EventClass(n) is permitted.
        uint16 allowedClasses;
        Status status;
        address editor;
    }

    uint16 private constant VALID_CLASSES =
        uint16(((uint256(1) << (uint256(type(EventClass).max) + 1)) - 1) & ~uint256(1));

    LandAuthority public immutable authority;
    mapping(bytes32 policyId => Policy) private _policies;

    event PolicyDrafted(
        bytes32 indexed policyId,
        bytes32 indexed registerId,
        bytes32 rulesDigest,
        uint64 effectiveFrom,
        uint16 allowedClasses,
        address indexed editor
    );
    event PolicyApproved(bytes32 indexed policyId, address indexed approver);
    event PolicyRevoked(bytes32 indexed policyId, address indexed revoker);

    error InvalidPolicy();
    error NotPolicyEditor(address account);
    error NotGovernor(address account);
    error EditorCannotApprove(address account);
    error UnexpectedStatus(bytes32 policyId, Status status);
    error PolicyNotForRegister(bytes32 policyId, bytes32 registerId);
    error PolicyNotEffective(bytes32 policyId, uint64 effectiveFrom);
    error ClassNotAllowed(bytes32 policyId, EventClass class);

    modifier onlyGovernor() {
        if (msg.sender != authority.owner()) revert NotGovernor(msg.sender);
        _;
    }

    constructor(LandAuthority authority_) {
        if (address(authority_).code.length == 0) revert InvalidPolicy();
        authority = authority_;
    }

    /// @notice Proposes a policy. Its identifier is derived from its content, so the content cannot change later.
    function draft(bytes32 registerId, bytes32 rulesDigest, uint64 effectiveFrom, uint16 allowedClasses)
        external
        returns (bytes32 policyId)
    {
        if (!authority.isPolicyEditor(msg.sender)) revert NotPolicyEditor(msg.sender);
        if (
            registerId == 0 || rulesDigest == 0 || effectiveFrom == 0 || allowedClasses == 0
                || allowedClasses & ~VALID_CLASSES != 0
        ) revert InvalidPolicy();
        policyId = policyIdOf(registerId, rulesDigest, effectiveFrom, allowedClasses);
        Status status = _policies[policyId].status;
        if (status != Status.None) revert UnexpectedStatus(policyId, status);
        _policies[policyId] =
            Policy(registerId, rulesDigest, effectiveFrom, allowedClasses, Status.Draft, msg.sender);
        emit PolicyDrafted(policyId, registerId, rulesDigest, effectiveFrom, allowedClasses, msg.sender);
    }

    function approve(bytes32 policyId) external onlyGovernor {
        Policy storage policy = _policies[policyId];
        if (policy.status != Status.Draft) revert UnexpectedStatus(policyId, policy.status);
        if (policy.editor == msg.sender) revert EditorCannotApprove(msg.sender);
        policy.status = Status.Approved;
        emit PolicyApproved(policyId, msg.sender);
    }

    /// @notice Permanently stops new events under a draft or approved policy. Recorded events are unaffected.
    /// @dev Approving a successor does not revoke its predecessor, because an older decision may still have to be
    ///      recorded under the rules that applied when it was made.
    function revoke(bytes32 policyId) external onlyGovernor {
        Policy storage policy = _policies[policyId];
        if (policy.status != Status.Draft && policy.status != Status.Approved) {
            revert UnexpectedStatus(policyId, policy.status);
        }
        policy.status = Status.Revoked;
        emit PolicyRevoked(policyId, msg.sender);
    }

    /// @notice Reverts unless the policy permits this class of event in this register now.
    function requireAllowed(bytes32 policyId, bytes32 registerId, EventClass class) external view {
        Policy storage policy = _policies[policyId];
        if (policy.status != Status.Approved) revert UnexpectedStatus(policyId, policy.status);
        if (policy.registerId != registerId) revert PolicyNotForRegister(policyId, registerId);
        // Validators can shift the time by seconds, which does not matter here.
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < policy.effectiveFrom) {
            revert PolicyNotEffective(policyId, policy.effectiveFrom);
        }
        if (policy.allowedClasses & (uint256(1) << uint256(class)) == 0) {
            revert ClassNotAllowed(policyId, class);
        }
    }

    function getPolicy(bytes32 policyId) external view returns (Policy memory) {
        return _policies[policyId];
    }

    function policyIdOf(bytes32 registerId, bytes32 rulesDigest, uint64 effectiveFrom, uint16 allowedClasses)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(registerId, rulesDigest, effectiveFrom, allowedClasses));
    }
}
