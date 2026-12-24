// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @notice Coarse event classes. They are visible to every node, so the precise legal event (inheritance,
///         donation, rental, court order and so on) belongs inside the commitment and not here.
enum EventClass {
    None,
    /// First version of a record.
    Register,
    /// Any change that the authority approved in the normal way. Refused while a blocking encumbrance is open.
    Change,
    /// Correction by the authority or effect of a court order. Allowed while a blocking encumbrance is open.
    Amend,
    /// Opens an encumbrance: security, restriction, dispute or freeze.
    Encumber,
    /// Closes an encumbrance.
    Release,
    /// Ends a record. Refused while any encumbrance is open.
    Retire,
    /// Ends one or more records and registers their successors: split, merge or reallocation.
    Reorganise
}

enum RecordStatus {
    None,
    Active,
    Retired
}

/// @notice One event on one record.
struct LandEvent {
    /// Unique per operation. Every retry of the same operation uses the same value.
    bytes32 operationId;
    bytes32 registerId;
    /// Random reference. Never a parcel code or a hash of one.
    bytes32 recordRef;
    EventClass class;
    /// Version the caller read. Zero for a first registration.
    uint64 expectedVersion;
    /// Commitment the caller read. Zero for a first registration.
    bytes32 previousCommitment;
    /// Commitment to the new record version, made with a secret random value of at least 256 bits.
    bytes32 commitment;
    bytes32 policyId;
    /// Opaque reference to the authority's signed decision, held off-chain.
    bytes32 decisionRef;
    /// Random reference. Only for Encumber and Release, otherwise zero.
    bytes32 encumbranceRef;
    /// Only for Encumber: whether ordinary changes stop until release.
    bool blocking;
    /// Last time, in Unix seconds, at which the attestation can be used.
    uint64 deadline;
}

/// @notice A record that a reorganisation ends.
struct ParentRecord {
    bytes32 recordRef;
    uint64 expectedVersion;
    bytes32 previousCommitment;
    /// Commitment to the closing version.
    bytes32 commitment;
}

/// @notice A record that a reorganisation creates.
struct ChildRecord {
    bytes32 recordRef;
    bytes32 commitment;
}

/// @notice Split, merge or reallocation, applied completely or not at all.
struct Reorganisation {
    bytes32 operationId;
    bytes32 registerId;
    ParentRecord[] parents;
    ChildRecord[] children;
    bytes32 policyId;
    bytes32 decisionRef;
    uint64 deadline;
}

struct LandRecord {
    bytes32 registerId;
    bytes32 commitment;
    uint64 version;
    RecordStatus status;
    uint32 openEncumbrances;
    uint32 blockingEncumbrances;
}

struct Encumbrance {
    bytes32 recordRef;
    bool open;
    bool blocking;
}
