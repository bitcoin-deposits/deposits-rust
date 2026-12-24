# Receive-witness wire format

Authorization shape for inbound credits to a deposit whose
`receive_requires_sig = true`. Two call sites consume this format:

- `make_invoice` and `make_offer` (invoice / on-chain offer creation against
  a deposit that gates receives)
- transfer-release (destination side, when the receiving deposit gates
  receives)

This is what wallets MUST produce in the `receive_witness` request
parameter. The matching node-side verification lives in
`deposits_core::dep16::Dep16Authorizer::authorize_receive`.

## JSON shape

```json
{
  "nonce":   <u64>,
  "expiry":  <u32>,
  "signatures": {
    "<33-byte compressed pubkey, hex>": "<64-byte ECDSA compact sig, hex>",
    ...
  }
}
```

- **`nonce`** — the wallet chooses a fresh one per witness; the node binds
  it into the signed preimage. An operator takes a nonce once per ledger and
  deposit: it keeps a spent nonce, on disk, until the witness's expiry, and
  refuses it again, after a restart too. One witness, one request.
- **`expiry`** — absolute block height after which the signature is no
  longer accepted. The node refuses one below its tip, and one past its tip
  plus the quorum's `max_op_expiry_blocks` (1008 when none is recorded): a
  wallet signs its tip + 144. Nothing signs `0xFFFFFFFF`.
- **`signatures`** — one entry per signing key the descriptor needs.
  Single-key descriptors carry one; threshold descriptors carry one
  per signing participant. Keys not present in the descriptor are
  ignored. Order is irrelevant (the node treats it as a set).

The hex values are lowercase, no `0x` prefix, no length prefix beyond
hex's implicit one. Signatures are the 64-byte compact ECDSA encoding
(libsecp256k1's `serialize_compact`), low-s normalized as libsecp256k1
produces by default. Schnorr signatures are NOT accepted at this site;
the dep-16 receive path is ECDSA-only as of phase 5.

## What gets signed

The signature is over the DEP-17 sighash (`tagged_hash("dep17/operation",
preimage)`) of the operation `receive` of the deposit's id, zero-padded to 32
bytes, with these arguments (sorted by name in the preimage, as every DEP-17
operation's are):

| argument | value | for |
|---|---|---|
| `ledger_id` | bytes (32) | every request |
| `network` | symbol: `mainnet`, `testnet`, `testnet4`, `signet` or `regtest` | every request |
| `kind` | symbol: `invoice`, `offer` or `transfer` | every request |
| `amount_msats` | int | `make_invoice` (`amount_msats`, or `amount_sats` × 1000) |
| `max_sats`, `min_sats`, `blocks_valid` | int | `make_offer`, as asked |
| `descriptor` | bytes (the request's `descriptor`, ASCII) | `make_offer` |
| `transfer_id` | bytes | the destination of a `TransferLock` |

The witness cannot bind what the operator chooses after the request (an
invoice's payment hash, an offer's id, address and deadline); the spent nonce
keeps it to one request. `deposits_core::dep16::operations::receive_op` builds
the operation; `deposits-web/wallet/vendor/dep17.js` `buildReceiveOp` and
cl-deposits `cf:receive-preimage` build the same bytes, pinned by
`dep17_receive_op_sighash_pinned` and the shared vector
`deposits-protocol/tests/vectors/receive_witness.json`.

## Multi-signer descriptors

`pk_threshold(k, [K1, K2, ..., Kn])` and `pk_any([K1, ..., Kn])` need
multiple signatures. The wallet collects them out-of-band (signers each
produce a sig over the same preimage), then assembles `signatures` with
one entry per signing participant. The node accepts iff the descriptor's
threshold can be satisfied by the entries' keys.

A signature whose key isn't referenced by the descriptor is silently
ignored (not a failure mode). A `signatures` value with malformed key or
sig hex causes the entire witness to be rejected.

## Failure modes (node-side)

The node returns a request error in these cases. The error string is
indicative — wallets should NOT parse the string for control flow; treat
any non-empty error from the request handler as "receive witness was
rejected" and surface to the user.

- `receive_witness` parameter missing
- JSON shape doesn't match (missing field, wrong type)
- `expiry < current_chain_tip` (signature has aged out)
- `expiry` past the tip + `max_op_expiry_blocks`
- its nonce was spent already on this ledger and deposit
- signed for another ledger, network, kind or request
- A signature hex is not 64 bytes after decode
- A key hex is not 33 bytes after decode
- No combination of provided signatures satisfies the descriptor's
  threshold (ECDSA verify failed against the preimage, or the descriptor
  needed more signers than were provided)
