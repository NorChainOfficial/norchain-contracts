// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

/// @title LandAuthority
/// @notice Says who may write to the land contracts, for which land register, and whether writing is allowed.
/// @dev Four powers are kept apart:
///      - the owner (governor) manages registers and roles and lifts a pause. Use a multisig of institutions.
///      - guardians can only stop writes. Use a multisig with a lower threshold than the governor.
///      - submitters send events for one register.
///      - attesters sign, separately, that the competent authority made and registered the decision.
contract LandAuthority is Ownable2Step, Pausable {
    /// @dev Register => account => allowed.
    mapping(bytes32 registerId => mapping(address account => bool)) public isSubmitter;
    mapping(bytes32 registerId => mapping(address account => bool)) public isAttester;
    mapping(address account => bool) public isGuardian;
    mapping(address account => bool) public isPolicyEditor;
    mapping(bytes32 registerId => bool) public isRegisterActive;

    event RegisterSet(bytes32 indexed registerId, bool active);
    event SubmitterSet(bytes32 indexed registerId, address indexed account, bool allowed);
    event AttesterSet(bytes32 indexed registerId, address indexed account, bool allowed);
    event GuardianSet(address indexed account, bool allowed);
    event PolicyEditorSet(address indexed account, bool allowed);

    error ZeroValue();
    error NotGuardian(address account);
    error RegisterNotActive(bytes32 registerId);
    /// @notice One account may not both submit and attest for the same register.
    error RolesMustBeSeparate(bytes32 registerId, address account);
    error GovernanceCannotBeRenounced();

    constructor(address governor) Ownable(governor) {}

    function setRegister(bytes32 registerId, bool active) external onlyOwner {
        if (registerId == 0) revert ZeroValue();
        isRegisterActive[registerId] = active;
        emit RegisterSet(registerId, active);
    }

    function setSubmitter(bytes32 registerId, address account, bool allowed) external onlyOwner {
        _requireNonZero(registerId, account);
        if (allowed && isAttester[registerId][account]) revert RolesMustBeSeparate(registerId, account);
        isSubmitter[registerId][account] = allowed;
        emit SubmitterSet(registerId, account, allowed);
    }

    function setAttester(bytes32 registerId, address account, bool allowed) external onlyOwner {
        _requireNonZero(registerId, account);
        if (allowed && isSubmitter[registerId][account]) revert RolesMustBeSeparate(registerId, account);
        isAttester[registerId][account] = allowed;
        emit AttesterSet(registerId, account, allowed);
    }

    function setGuardian(address account, bool allowed) external onlyOwner {
        if (account == address(0)) revert ZeroValue();
        isGuardian[account] = allowed;
        emit GuardianSet(account, allowed);
    }

    function setPolicyEditor(address account, bool allowed) external onlyOwner {
        if (account == address(0)) revert ZeroValue();
        isPolicyEditor[account] = allowed;
        emit PolicyEditorSet(account, allowed);
    }

    /// @notice Stops all writes to every register. Reads keep working.
    function pause() external {
        if (!isGuardian[msg.sender]) revert NotGuardian(msg.sender);
        _pause();
    }

    /// @notice Restarting takes the governor, so the group that can stop writes cannot restart them alone.
    function unpause() external onlyOwner {
        _unpause();
    }

    /// @notice Reverts unless events for this register may be written now.
    function requireWritable(bytes32 registerId) external view {
        _requireNotPaused();
        if (!isRegisterActive[registerId]) revert RegisterNotActive(registerId);
    }

    /// @dev Without a governor, a paused registry could never restart and a stolen key could never be removed.
    function renounceOwnership() public view override onlyOwner {
        revert GovernanceCannotBeRenounced();
    }

    function _requireNonZero(bytes32 registerId, address account) private pure {
        if (registerId == 0 || account == address(0)) revert ZeroValue();
    }
}
