# NorChain contracts

Smart contracts for land administration on a permissioned EVM network.

> **First version, for test networks and synthetic data only.** It has had no independent security review, and the
> design still needs approval from the responsible land, legal, security and privacy authorities.

## What it does

The contracts keep an append-only, tamper-evident sequence of commitments to land record versions. The competent
authority decides first and updates its own register. Only then is the event recorded here.

- **Land records are not tokens.** There is no holder, balance, marketplace or transfer function on-chain.
- **A valid entry proves that a record version has not changed.** It does not prove who holds a right, or that the
  decision was lawful.
- **No personal data goes on-chain.** That includes names, identity numbers, parcel codes, coordinates, amounts and
  documents, even when hashed.

| Contract | Purpose |
|---|---|
| `LandAuthority` | Registers, roles, and the emergency stop |
| `LandPolicyRegistry` | Approved versions of the legal rule tables, stored as digests |
| `LandRegistry` | Records, versions, encumbrances, splits and merges |

## Rules the contracts enforce

- Each operation ID is recorded once. `operationDigest` tells a client whether its own event got through.
- Each event names the version and commitment it was based on. Stale events are refused.
- Each event needs two accounts: a submitter sends it, and an attester signs its exact content (EIP-712). One
  account cannot hold both roles for the same register.
- Attestations expire and work only on one chain and one contract.
- An approved policy for that register must permit the event class. Otherwise the event is refused.
- A blocking encumbrance, such as a dispute, stops ordinary changes and new security. Corrections and court orders
  still go through.
- A record cannot end while an encumbrance is open. A split or merge happens completely or not at all.
- Guardians can stop all writes. Only the governor can restart them.

| Event class | Use |
|---|---|
| `Register` | First version of a record |
| `Change` | Any change approved in the normal way, such as an inheritance |
| `Amend` | Correction by the authority, or the effect of a court order |
| `Encumber`, `Release` | Open and close a mortgage, restriction, dispute or freeze |
| `Retire` | End a record |
| `Reorganise` | Split, merge or reallocate |

## What callers must do

The contracts cannot check these points. The services in front of them must.

- **Evaluate the legal rules.** The chain sees only a coarse event class, for privacy. It cannot tell an inheritance
  from a prohibited sale, so the off-chain rule engine and the attester must refuse the sale.
- **Make each commitment with a new secret random value** of at least 256 bits, kept off-chain. A plain hash can be
  reversed by guessing.
- **Use random values for `recordRef`, `encumbranceRef` and `operationId`.** Never derive them from a parcel code.
- **Keep the submitter and attester keys with different people and systems.** The contracts see accounts, not people.
- **Restrict who can read the network.** Timing, version counts and open encumbrances are visible to every node.

## Open questions

1. May the coarse event class and encumbrance status be visible to all nodes? Hiding them means that the contracts can
   no longer block changes on disputed land.
2. How do a mortgage and its priority carry over when a parcel is split or merged? Until this is settled, land with an
   open encumbrance cannot be reorganised.
3. Which institutions form the governor and guardian groups, and how many must agree?

## Build and test

Install [Foundry](https://getfoundry.sh) 1.7.1, then:

```bash
git clone --recurse-submodules https://github.com/NorChainOfficial/norchain-contracts
cd norchain-contracts
forge build
forge test
script/local-demo.sh                      # on a temporary local chain
script/local-demo.sh http://HOST:8545     # on an existing test network with free gas
```

## Deploy

```bash
GOVERNOR=0x... forge script script/Deploy.s.sol --rpc-url "$RPC_URL" --broadcast --account deployer
```

`GOVERNOR` must be a contract, such as a [Safe](https://github.com/safe-global/safe-smart-account) multisig, so that
no single key governs the registers. For a local test network, `ALLOW_SINGLE_KEY_GOVERNOR=true` lifts this check. The
deployer keeps no rights. The governor then adds registers, roles and policies.

The contracts cannot be upgraded. A new version is a new deployment, approved and announced by the governor.

## Technical choices

- **Solidity 0.8.39**, pinned. Version 0.9.0 was released on 8 December 2026 and is too new for this use. The Yul
  optimizer is off because of an open [compiler bug](https://github.com/argotorg/solidity/blob/develop/docs/bugs.json)
  (SOL-2026-10).
- **EVM version `cancun`.** Raise it only after the target network has enabled a newer fork.
- **OpenZeppelin Contracts 5.7.0** and forge-std 1.18.0, pinned as submodules.
- **Attesters can be contracts** (ERC-1271), which leaves room for government keys on other signature curves.

## Licence

[MIT](LICENSE)
