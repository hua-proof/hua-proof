**English** · [Français](OPERATIONS.fr.md)

# Operating the library: health check, alerts, watch, start-up control and explained reasons

The library answers when it is asked. These functions make it speak before a failure does: whether the installation is sound, what will stop working soon, whether the journal shows an attack in progress, whether the settings are fit for production, and what a verdict means and what to do about it. None uses a network, none changes a verdict.

## Health check

```js
import {IdentityStore, checkHealth} from 'hua-proof';

const store = new IdentityStore('/var/lib/my-service/identity/state.sqlite');
const health = checkHealth(store, {checkpoint: {checkpoint, publicKey}, hardware: true});
if (health.status !== 'healthy')
  for (const point of health.points.filter(p => p.status !== 'healthy'))
    console.error(point.name, point.status, point.reason, '-', point.meaning, point.action);
```

Run it when the service starts, then every day. It only reads: it writes no journal line, repairs nothing and takes no write lock.

**Three states, never two.** Each point is `healthy`, `to_correct` or `not_evaluated`. The whole is `to_correct` as soon as one point is, and `healthy` only when every point is proven sound. A point that could not be judged is never counted as sound.

| Point | Sound when | `to_correct` | `not_evaluated` |
| --- | --- | --- | --- |
| `clock` | the clock of the machine is not behind the last time the store recorded, beyond the 30 second tolerance | `clock_behind_recorded_time`: every verification throws until the clock is corrected | never |
| `storage` | the folder and the files of the store are still private to the application | `storage_not_private` | `memory_store` |
| `journal` | the chain is intact up to the checkpoint given (`matches_checkpoint`) | any reason of a broken journal (`line_altered`, `sequence_gap`…), with the line | `no_checkpoint`, `checkpoint_signature_invalid`, `checkpoint_before_retained_history`, `journal_disabled`, `journal_too_long_for_health_check` |
| `journal_budget` | the refusals written this hour are within the budget | `refusal_budget_exhausted`: someone sends many invalid proofs | never (absent when the journal is off) |
| `trust` (one per trust domain) | the trust state in force is present and inside its validity (`trust_fresh`) | `trust_state_missing_or_stale`, `migration_emergency_suspension` | never (absent when no domain is configured) |
| `openssl` (on request) | OpenSSL 3 or later is found by its full path and answers | `openssl_not_found`, `openssl_not_working`, `openssl_unsupported_version` | never (absent unless `hardware: true` or `opensslPath` is given) |

Options:

- `now`: decision time, by default the clock of the machine.
- `checkpoint`: `{checkpoint, publicKey}`, a journal checkpoint kept **outside this machine**. Without it the journal is `not_evaluated`: nothing proves it was not rewritten (see [JOURNAL.md](JOURNAL.md)).
- `hardware`, `opensslPath`: check OpenSSL too, which the hardware profiles need (see [HARDWARE.md](HARDWARE.md)).
- `maxJournalLines`: above this size (200,000 lines at most, the default) the journal is not verified here; verify it apart with `store.journal.verify`.
- `language`: `'en'` (default) or `'fr'`, for the two sentences of each point.

Each point carries facts for the operator: `lastRecordedTime` and `proofsRefusedBefore` (clock); `lines`, `lastLine`, `line`, `sealedThrough`, `checkpointAt` (journal; the date of the checkpoint, once verified); `refusalsThisHour`, `refusalsPerHour`, `notWrittenThisHour` (budget); `realm`, `profile`, `sequence`, `expiresAt`, `switchOver`, `stopsWaitingForAPlan` (trust); `version` (OpenSSL).

**Limits.** The result names trust domains and times, never a key, a secret or a folder; it is still meant for the operator, not for a public page. A trust state lives a few minutes by design: a `trust` point that is stale means the refresh from the source stopped. The `storage` point repeats the control made when the store was opened; on Windows it takes about a second. The check says what is wrong, it never repairs: `repairClock` and the pruning of the journal stay deliberate actions of an administrator.

## Explained reasons

```js
import {explainReason, verifyPacket} from 'hua-proof';

const verdict = verifyPacket(store, token, expected);
if (verdict.status !== 'accepted') {
  const told = explainReason(verdict, {language: 'en'});
  log.warn(told.reason, told.attention, told.meaning, told.action);
}
```

A verdict carries a short reason made for programs. `explainReason(reason)` — or `explainReason(verdict)` — turns it into two sentences: what happened, and what to do. Every reason the library can give is explained, in English and in French; `REASONS` lists them all. A test compares the table with the source in both directions: no reason without an explanation, no explanation of a reason the library no longer gives.

`attention` says how much the operator should care:

| `attention` | Meaning |
| --- | --- |
| `none` | the operation succeeded |
| `action` | something is missing or must be corrected, with no sign of an attack |
| `refusal` | an input was rejected as designed; worth a look when it repeats |
| `alarm` | something was altered, or two signed states contradict each other: look into it now |

An unknown reason is answered, never thrown and never echoed back: `{reason: null, known: false, attention: 'unknown', …}`.

**For the operator only.** Never send these sentences to whoever presented the proof: they would learn why the attempt failed. To the outside, answer the same thing for every refusal.

## Alerts before expiry

```js
import {upcomingExpirations} from 'hua-proof';

const ending = upcomingExpirations(store, {within: 30 * 86_400_000, roots: pinnedRoots});
for (const item of ending.items)
  console.warn(item.kind, new Date(item.at).toISOString(), item.reason, '-', item.meaning, item.action);
```

Run it every day. It says what ends inside the delay (30 days by default) and what has already ended, soonest first. It only reads.

| `kind` | What ends | From that date | Facts |
| --- | --- | --- | --- |
| `pinned_root` | a root certificate given in `roots` | every hardware evidence that leads to it is refused | `subject`, `fingerprint` |
| `attested_key` | the certificates that attest the key of a device | this device is refused until it enrols again | `account`, `device`, `level` |
| `switch_over` | the first profile, at a scheduled switch-over | the first profile and its authorities are refused in this trust domain | `realm` |

Each item carries `at` (the date from which it no longer works), `remainingMs`, `expired`, a `reason` and its two sentences. `status` is `to_correct` when the list is not empty, `healthy` when what was examined holds beyond the delay, `not_evaluated` when there was nothing to examine. `examined` says what was looked at: `pinnedRoots` is `null` when no root was given.

Options: `now`, `within` (milliseconds, at most ten years), `roots` (the pinned roots in PEM), `limit` (at most this many attested keys, 1,000 by default; `truncated` says when more exist), `language`.

**Limits.** The store does not hold the pinned roots: they are examined only when you give them, the same ones you give to the hardware profile. A trust state is not listed: it lives a few minutes by design and the health check watches it. A switch-over that was stopped is not announced as coming: the health check says it is stopped.

## Start-up control

```js
import {assertConfiguration} from 'hua-proof';

// Throws before the service opens if a setting is dangerous.
assertConfiguration(store, {hardware: true, roots: pinnedRoots});
```

`checkConfiguration(store, options)` returns a report with the same three states as the health check; `assertConfiguration` is the same control as a gate: it returns the report, or throws an error that names the reasons and carries the report (`error.report`).

| Point | Sound when | `to_correct` | `not_evaluated` |
| --- | --- | --- | --- |
| `store` | the store is kept on a file | `memory_store_in_production`: a restart forgets every enrolment and every proof already received | when allowed by name |
| `journal` | the traceability journal is on | `journal_off_in_production` | when allowed by name |
| `identities` | the store knows an identity or a trust domain | never | `nothing_enrolled_yet` |
| `pinned_roots` (when `roots` or `hardware` is given) | every root is a self-signed authority, valid now | `pinned_roots_invalid`, `pinned_root_expired`, `pinned_root_not_yet_valid` | `pinned_roots_not_given` |
| `openssl` (when `hardware` or `opensslPath` is given) | OpenSSL 3 or later answers | `openssl_not_found`, `openssl_not_working`, `openssl_unsupported_version` | never |

**A danger opens only by its name.** `allow: ['memory_store_in_production']` or `allow: ['journal_off_in_production']` lets the gate open, for tests. The point then says `allowed: true` and is `not_evaluated`, never `healthy`: the whole cannot be called sound. No other reason can be allowed.

**Limits.** What the constructors already refuse is not repeated here: an empty audience, an origin that is not HTTPS, a hardware profile without a revocation source never get this far. `roots` is the list of one hardware profile (one to eight roots); call the control once per profile. This control judges settings, not the state of the installation: run the health check after it.

## Watch of the journal

```js
import {watchJournal} from 'hua-proof';

const watch = watchJournal(store, {window: 10 * 60_000});
for (const sign of watch.findings)
  console.warn(sign.kind, sign.reason, sign.subject ?? '', sign.count ?? '', '-', sign.meaning, sign.action);
```

Run it every few minutes. It reads the journal that already exists and tells the signs of an attack in progress inside the window. It signals, it never blocks: blocking stays your decision.

| `kind` | Sign | Told when | Facts |
| --- | --- | --- | --- |
| `alarm` | a reason that means something was altered or contradicted (`trust_rollback`, `conflicting_trust_sequence`…) | at its first line | `count`, `firstAt`, `lastAt` |
| `identity` | proofs not accepted in the name of one identity | `refusalsPerIdentity` lines (20 by default) | `subject`, `count`, `mainReason`, `firstAt`, `lastAt` |
| `replay` | one proof presented again after it was received | `replaysPerProof` refused replays (3 by default) | `proof` (its digest), `subject`, `count`, `firstAt`, `lastAt` |
| `budget` | the hourly budget of refusals nearly used up, or used up | `budgetShare` of the budget (0.8 by default) | `refusalsThisHour`, `refusalsPerHour` |
| `not_written` | attempts counted without being written (unreadable input, refusals beyond the budget) | from the first one | `count` |

`status` is `to_correct` when a sign is seen, `not_evaluated` when the journal is off or when attempts were not written (the watch could not see whom they aimed at), `healthy` otherwise. `examined` gives the lines of the window and how many were not accepted.

Options: `now`, `window` (milliseconds, from one second to 24 hours, 10 minutes by default), the three thresholds, `limit` (at most this many identities and this many proofs, 100 by default; `truncated` says when more exist), `language`.

**The thresholds are yours.** The defaults are starting values chosen by reasoning, not measured on the traffic of a real service: a sender that repeats a request twice after a timeout stays below the replay threshold; a device whose clock is wrong and that tries every thirty seconds reaches the identity threshold in ten minutes, and is then told with its main reason. Set them on your own traffic: a threshold too low cries wolf.

**Cost, measured.** On a journal of 204,000 lines, one call takes under 2 milliseconds for a 10 minute window (about 1,500 lines) and about 180 milliseconds for 24 hours (the whole journal).

**Limits.** An identity named in a proof that was not accepted is only claimed: anyone can write a name. An attacker who changes the name at every attempt is not told as one identity; it shows in the budget. The lines removed by pruning or by a clock repair are no longer seen: watch before you prune. The count of attempts not written is kept by the hour, so it covers the hours the window touches. The watch says what the journal shows; a signature cannot be guessed, so these signs speak of pressure and of mistakes, not of a break-in.

## From another language

All of these functions are reachable through the bridge (see [BRIDGE.md](BRIDGE.md)): `checkHealth`, `upcomingExpirations`, `watchJournal`, `checkConfiguration` and `assertConfiguration` with a store reference, `explainReason` with a reason or a verdict.
