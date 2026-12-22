**English** · [Français](JOURNAL.fr.md)

# Traceability journal

The journal answers one question later, with evidence: **who spoke to whom, for what, when, and with which verdict.** It is a function of the library for the systems that use it; it records the proofs those systems exchange, nothing else.

## What a line holds

Every verification of a signed proof writes one line, in the same database transaction as the verdict. A verdict that cannot be journaled is not returned; an operation that throws writes nothing.

| Field | Meaning |
| --- | --- |
| `seq` | Order number, starting at 1, without gaps. |
| `at` | Decision time in milliseconds, from the store clock, which never goes back. |
| `direction` | `received` (a proof was verified) or `issued` (a proof was signed here). |
| `kind` | Which verification: `packet`, `managed`, `agile`, `media`, `artifact`, `enrollment-endorsement`, `enrollment-possession`, `device-binding`; `quorum-document` for a signature on a document signed by a quorum; `proof` for an issued line. |
| `subject`, `role` | Who was expected to have signed. |
| `purpose`, `audience` | For what, and for whom, exactly as signed (a managed audience keeps its `managed-v1:` form). |
| `profile` | 1 (Ed25519), 2 (ML-DSA-65) or 3 (ML-DSA-65 and Ed25519 together), as named by the proof. |
| `kid` | Fingerprint of the signing key: the verified key when accepted, the key named by the proof otherwise. |
| `status`, `reason` | `accepted`, `refused` or `not_established` with the reason code; `issued` / `signed` for an issued line. |
| `proof` | SHA-256 of the signed proof, in base64url. |
| `prev`, `hash` | Hash of the previous line, and hash of this line. |

**The content of the exchange is never stored.** Whoever holds the original proof can show that it matches a line; whoever only holds the journal cannot read what was said.

For a verdict other than `accepted`, `subject`, `role`, `purpose` and `audience` say what the verifier expected and `kid` what the proof claimed: they describe an attempt, not a proven fact.

A document signed by a quorum (trust state, switch-over to the post-quantum profile, emergency suspension, recovery) writes **one line per signature presented**, of kind `quorum-document`. Each line names the key that signed (`kid`) and carries the verdict of the whole document, so a refused document shows every key that tried, the unapproved ones included. `subject` and `audience` are the realm, `role` is `service`, `purpose` is the label the authorities signed. At most 16 signatures are journaled per document; a document the library cannot even read throws and writes nothing, like any other operation that throws.

Input that is not a complete proof, strictly formed for its profile (not a string, not three canonical base64url segments, unknown or non-canonical header, malformed payload, signature of the wrong length), carries nothing to trace. It is counted per hour in `unreadable` and never becomes a line, so that garbage cannot fill the journal. These counters are outside the chain.

A well-formed proof with a signature that verifies nothing can be produced by anyone, with no key at all. Lines whose verdict is not `accepted` therefore have an **hourly budget** (1000 by default, option `journalRefusalsPerHour`): beyond it, the attempt is added to the same `unreadable` counter instead of being written. Accepted proofs are always written. A counter that rises is itself the sign of a flood.

## Using it

```js
import {IdentityStore, verifyJournalExport} from 'hua-proof';

const store = new IdentityStore('/private/folder/identities.db');   // the journal is on by default
// new IdentityStore(path, {journal: false}) switches it off
// new IdentityStore(path, {journalRefusalsPerHour: 5000}) changes the hourly budget of refused lines (1000 by default)

store.journal.recordIssued(token);                 // sender side: one "issued" line per signed proof
store.journal.entries({subject: 'control-centre', from: start, to: end});

const checkpoint = store.journal.checkpoint(holder);              // sign the current end of the journal
const anchor = {checkpoint, publicKey: holder.publicKey};         // hand both to someone else

store.journal.verify(anchor);                      // {status: 'intact' | 'broken' | 'not_evaluated', ...}
verifyJournalExport(store.journal.export(), anchor);              // the same check, anywhere, without the store

// A large journal is exported in slices; the slices are verified together, in order
const slices = [];
for (let after;;) {
  const slice = store.journal.export({afterSeq: after, limit: 100_000});
  slices.push(slice);
  if (slice.complete) break;
  after = slice.head.seq;
}
verifyJournalExport(slices, anchor);
store.journal.prune(anchor);                       // delete the lines up to the checkpoint
```

Through the bridge (any other language), `journalOf(store)` returns the same journal as a reference whose methods are called like those of a store; `verifyJournalExport` and `readCheckpoint` are called directly.

Signing does not need a store, so an issued line is written by an explicit call to `recordIssued`. An exchange is traced on both sides when the sender holds the `issued` line and the receiver the `received` line with the same `proof` value.

## Three states

| State | Meaning |
| --- | --- |
| `intact` | The chain is consistent and matches the signed checkpoint up to `sealedThrough`. Lines after it are consistent but not sealed yet. |
| `broken` | An alteration is proven. `reason` names it and `seq` gives the line. |
| `not_evaluated` | Nothing to compare with: no checkpoint (`no_checkpoint`), a checkpoint whose signature does not verify with the given key (`checkpoint_signature_invalid`), or a checkpoint older than the retained lines (`checkpoint_before_retained_history`). |

Reasons of a broken journal: `line_altered`, `sequence_gap`, `chain_link_mismatch`, `time_reversed`, `line_malformed`, `head_mismatch`, `genesis_mismatch`, `checkpoint_mismatch`, `truncated_after_checkpoint`, `checkpoint_for_another_journal`, `slice_link_mismatch` (a slice that does not start where the previous one ended).

A consistent chain without a checkpoint is **not** reported as intact: see the limits below.

## What the journal does not prove

- **It does not protect against its own holder as long as nothing has left.** Whoever holds the database can rewrite everything, chain included. The protection comes from checkpoints handed to someone else: once a checkpoint is out, any rewrite of the lines it covers is detected.
- **The last lines can be cut** without the chain showing it; only a more recent checkpoint reveals it.
- **"Who spoke to whom" is really proven by two parties**: the sender's `issued` line and the receiver's `received` line carry the same proof digest. The cross-check of the two journals is what counts.
- The journal says which **key** signed, not which person stood behind it.
- The `unreadable` counters are not chained. They also count the refusals beyond the hourly budget: during a flood, a refused attempt may be counted without having its own line.
- A checkpoint is signed with Ed25519, not with ML-DSA-65.

## Privacy and retention

Identifiers can designate people. The retention period is a decision of the integrator, never a hidden default: nothing is deleted until `prune` is called. Lines are deleted **only up to a signed checkpoint**, which becomes the new start of the chain; the remaining chain still verifies, and that checkpoint still matches it.

Each line has a bounded size (identifiers of at most 128 characters). Every accepted proof adds one line; refused ones add at most the hourly budget, about 0.3 MB per hour with the default. An entry point exposed to untrusted callers should still be rate-limited.

Reading the journal (`entries`, `verify`, `export`, and the verification that precedes `prune`) never takes the write lock of the store: other processes keep verifying meanwhile. A single export holds at most 1,000,000 lines; beyond that, `export()` throws and the journal is exported in slices.

## Exact format, for an independent implementation

The hash of a line is the SHA-256, in base64url without padding, of the UTF-8 bytes of a JSON array written without spaces, in this order:

```text
["hua-proof-journal-v1",seq,at,direction,kind,subject,role,purpose,audience,profile,kid,status,reason,proof,prev]
```

`seq`, `at` and `profile` are JSON numbers; every other value is a JSON string made of characters that JSON never escapes. `prev` of the first line of a journal is the genesis value, where `id` is the journal identifier (24 random bytes in base64url):

```text
SHA-256( ["hua-proof-journal-v1","genesis",id] )
```

An export is a JSON object:

```text
{"format":"hua-proof-journal-v1","id":…,"base":{"seq":…,"hash":…},"head":{"seq":…,"hash":…},"entries":[…],"unreadable":[{"period":…,"count":…}]}
```

`base` is the point the retained lines start from (sequence 0 and the genesis value until lines are pruned); `head` is the last line. The library also writes `"complete":true|false`, which a verifier ignores. A **slice** is an export of the same shape whose `base` is the line it starts after and whose `head` is its own last line: a verifier checks each slice like any export and checks that each slice's `base` equals the `head` of the previous one; the checkpoint is compared with the slice that contains its line. A verifier walks the entries from `base`: each `seq` is the previous one plus one, each `prev` is the previous `hash`, `at` never decreases, every field has its expected shape, each recomputed hash equals `hash`, and the last line equals `head`.

A checkpoint is a compact signature of three base64url segments, `header.payload.signature`, with the canonical-encoding rules of [FORMAT.md](FORMAT.md):

```text
header   {"alg":"Ed25519","typ":"hua-proof-checkpoint-v1","kid":<fingerprint of the signer's public key>}
payload  [1,id,seq,hash,at,signer]
```

The signature is Ed25519 over the ASCII bytes of `header.payload`. A verifier receives the signer's public key through an independent channel, checks that its fingerprint equals `kid`, verifies the signature, checks that `id` is the journal's, and that the line numbered `seq` (or `base`, when `seq` equals `base.seq`) has the hash `hash`.
