# Rekey — requirements / spec

Status: draft, pre-implementation. Scope: the rekey mechanism for a live
Marevo session. This is the ТЗ to implement against; it fixes the contract
and the edge cases before code.

## 1. Goal and non-goals

**Goal.** Give a long-lived session forward secrecy and post-compromise
security over time: periodically establish fresh session keys from **new
ephemeral keys**, so that compromise of a key exposes only a bounded window
of traffic, not the whole session.

**Non-goals.**
- Nonce-exhaustion safety. The counter is 64-bit and `rejectAfterMessages`
  is `1<<60` (~1.15e18 msgs) — unreachable in practice. Rekey is **not**
  motivated by nonce exhaustion.
- Noise §4.2 `CipherState.Rekey()`. It keeps the same handshake secrets
  (ratchets the symmetric key only), so it adds **no** new forward secrecy.
  It is explicitly **not** the mechanism here. It may stay available for a
  future volume-hygiene use, but it does not satisfy this goal.
- Changing the handshake pattern. Rekey reuses the existing
  `Noise_IK_25519_ChaChaPoly_SHA256` handshake with fresh ephemerals.

## 2. Current state (what exists)

- `crypto.HandshakeState` (Noise IK) → `Split()` → a `(send, recv)` pair of
  `CipherState` per session.
- `crypto.CipherState.Rekey()` implements Noise §4.2 (unused by the session).
- `frame.Rekey` is defined but the session **rejects** it
  (`"unexpected rekey"`).
- `rejectAfterMessages = 1<<60`; past it `Send`/`Recv` return
  `ErrRekeyRequired`.
- Data packets carry a **receiver index** (`putDataHeader(dst, receiver,
  counter)`, masked on the wire — see `internal/session/README.md`); the
  node maps index → session and allocates/frees a local index per session.
  A rekey init and its response are padded and masked like any handshake.
- On connection loss the client **tears down and re-handshakes** (new
  session), which leaves a visible gap ("connection lost, reconnecting";
  the old session closes). There is **no** seamless key handover today.

## 3. Decision

Add a **seamless periodic re-handshake with an overlap window**, modelled on
WireGuard's rekey:

1. The current session keeps running on its keys.
2. A fresh `Noise_IK` handshake runs **in parallel** (new ephemerals), on a
   new receiver index, while the old session still carries data.
3. Once the new keys are confirmed (first authenticated data packet seen on
   them), the sender switches sending to the new keys.
4. The old keys linger briefly to drain in-flight packets, then are dropped
   (the only reference released; GC reclaims — see §5.2).

No data gap: the new session is live **before** the old one is retired.

`frame.Rekey` is repurposed as the optional in-band signal (see §5); the
default mechanism is an out-of-band new handshake on the same transport
link, so it works for UDP and stream/h2 alike.

## 4. Triggers

A rekey is initiated by the **client** (the IK initiator), when the current
session's primary keys reach any soft limit:

- **Age**: `rekey_after` since the keys were established. Default **120 s**,
  plus uniform jitter in `[0, rekey_jitter]` (default 20 s) to avoid all
  sessions rekeying in lockstep.
- **Volume**: `rekey_after_bytes` on the larger-traffic direction (default
  e.g. 8 GiB — tune later; well under the hard cap). Bytes, not messages,
  for v1 (maps to the user's intuition and WireGuard's model).

Volume and age triggers are **client-only** — the node never initiates, so
it ignores `after_bytes` (see §8).

Hard cap: `rejectAfterMessages` (`1<<60`) stays as the absolute backstop. If
a session somehow reaches it without a completed rekey, it fails
(`ErrRekeyRequired`) and the client falls back to the full
tear-down-and-reconnect path — the safety net, not the normal path.

**Node side (v1):** the node never initiates and sends no nudge in v1. If
its primary keys age past a **reject ceiling** (`after` × 3, from the node's
own config) without the client having rekeyed, the node closes the session;
the client then reconnects (non-seamless — the safety net). A node-initiated
`frame.Rekey` nudge is **planned, not in v1** (§5.3). Because the ceiling is
the node's own `after` × 3, the node's `after` must be **≥ the client's
`after`**, or the node can close a session before the client rekeys — a
misconfiguration, documented in §8.

## 5. Protocol / mechanics

### 5.1 Handover

- Client allocates a new local index, runs `NewHandshake` (initiator) and
  sends the init over the **same** link used by the live session.
- Node authorizes it exactly like a first handshake (`Authorize`), allocates
  a new local index, and on success holds **both** sessions for this peer:
  `current` and `next`.
- Node replies with the handshake response on the new index.
- Client, on a valid response, `Split()`s to the new `(send, recv)` pair and
  marks them `next`.
- **Switch rule is asymmetric** (a symmetric "switch only after receiving on
  `next`" deadlocks an idle session — neither side ever sends on `next`, so
  neither ever switches):
  - **Initiator (client)** switches its *sending* to `next` **immediately**
    after a valid handshake response. The response is generated under the
    node's new keys, so it proves the node has already derived `next` — it
    is safe to send under a key the node can open.
  - **Responder (node)** switches its *sending* to `next` on the **first
    authenticated packet received on `next`**. Until then it keeps sending
    on `current`, which the client still accepts.
  - Timeline: client sends on `next` right after the handshake → node
    receives on `next` → node switches its send to `next` → client receives
    on `next`. No deadlock, no confirm frame required.
  - On a fully idle session (keepalive traffic only), promotion takes up to
    **two keepalive cycles** (~30 s at the default 15 s): one for the
    client's packet to reach the node, one for the node's to reach the
    client. Well under `after` (120 s), so it never delays the next rekey —
    but the idle-session test drives a fake clock and expects this, not
    instant promotion.
- **Promotion `next` → `current`** (each side decides independently, from
  observable events): a side promotes `next` to `current` once it has
  **both sent and received** at least one packet on `next`. "Sent" proves
  this side is on `next`; "received" proves the peer is on `next`. On
  promotion the old `current` enters **linger**.

### 5.2 Linger and retirement

- The old keys stay able to **receive** (not send) for `rekey_linger`
  (default 5 s) to drain reordered/in-flight packets.
- After linger: drop the old key pair by **releasing the only pointer to it**
  (`current`/`next`/`linger` are `atomic.Pointer[keypair]`), and free the old
  receiver index. **Both sides** allocate a receive index (the client for
  traffic from the node, the node for traffic from the client), so **both**
  free their old index after linger — not only the node.
- **Why reference-drop, not an explicit wipe.** `CipherState` is `{aead
  cipher.AEAD; n uint64}`: there is **no** exported key field to overwrite —
  the key lives inside the `chacha20poly1305` AEAD, and `cipher.AEAD` exposes
  no way to clear it (a known crypto/cipher limitation, same as crypto/tls
  and crypto/ssh). An explicit `Zero()` could only null the `aead` pointer,
  which is exactly what dropping the `*keypair` does for the GC — but calling
  it from the retiring goroutine would **race** the receive path, which may
  still hold the pair for a packet already in a decrypt batch. So retirement
  only releases the reference: once no goroutine holds the pair, the GC
  reclaims it, and the key bytes are overwritten whenever that memory is next
  reused. **There is no guaranteed synchronous erasure of key material** — Go
  does not provide one for `cipher.AEAD`, and reaching past it with `unsafe` +
  chacha20poly1305 internals (fragile, breaks on library bumps) is out of
  scope. The retire/decrypt race is covered by `TestRekeyRetireNoRaceWithDecrypt`.
- Replay window is **per key pair**; the new pair starts with a fresh
  window. Counters do **not** carry across a rekey.
- During overlap the receive path tries `current` then `next` — two AEAD
  opens for a packet that belongs to `next`. Bounded by `rekey_linger`
  (default 5 s); note it when reading rekey-window benchmarks (§5.4).

### 5.3 frame.Rekey

Carries a single `reason` byte (no epoch/counter — there is no cross-packet
state to version, so an epoch would only add a wraparound question). Two
uses, **both deferred past v1**; the asymmetric switch rule (§5.1) needs
neither:
- **Nudge** (node→client), *planned, not v1*: node asks the client to rekey
  (node keys too old). Advisory. v1 instead closes the session at the reject
  ceiling (§4).
- **Confirm** (node or client), *optional, not v1*: a side with nothing else
  to send puts the first packet on `next` as `frame.Rekey{confirm}` so a
  truly silent session still switches. Not needed in v1 because the client
  switches to `next` right after the handshake and the keepalive loop always
  produces traffic; add only if a silent-session stall is observed.

A `frame.Rekey` with an unknown `reason` is ignored (not an error), so an
old-version or confused peer cannot break the session with it.

### 5.4 Session state

Per session, during overlap:
```
current: {send, recv *CipherState, index uint32, window replay, counters}
next:    {send, recv *CipherState, index uint32, window replay, counters}  // nil when not rekeying
```
Receive path tries `current` first, then `next` (both indices are routed to
the same peer on the node). Send path uses `current.send` until the switch,
then `next` is promoted.

## 6. Edge cases (must be handled)

- **Rekey handshake fails / times out**: keep `current`, discard the partial
  `next`, retry with **exponential backoff** (1 s, 2 s, 4 s, …, capped at
  `after`). A failed rekey never drops a working session.
- **No concurrent rekey from the client**: a `rekeying` flag (guarded by the
  session mutex) is set at init and cleared on promotion or on abort. While
  set, the `after` timer firing again does **not** start a second init. This
  is essential given the asymmetric rule: the client switches its send to
  `next` right after the handshake, so a second init whose `next` the node
  would keep (and the first discard) could strand the client sending under a
  key the node has dropped. One rekey in flight at a time.
- **Node holds at most one pending `next` per peer.** If a second valid init
  arrives from the same peer while a `next` is still pending (buggy or
  malicious client), the node keeps the **latest**: it drops the earlier
  pending handshake state, returns its receive index to the pool, and adopts
  the new `next`. A correct client never triggers this (its `rekeying` flag),
  and the handshake rate-limit still throttles a flood — this rule just
  bounds a misbehaving peer.
- **Timer discipline**: the `after` timer (re)starts on **promotion**
  (`next`→`current`), not on init. A failed rekey therefore retries on the
  backoff schedule above, not after a full `after`.
- **Reordering across the switch**: packets under the old key still open
  during linger; packets under the new key open once `next` exists. **No
  loss within `rekey_linger`**; a packet delayed in the network past linger
  is dropped after the old key is retired, as with any key retirement.
- **Roaming at the same time** (address change): rekey is keyed by index,
  not address, so a roam during rekey just updates the peer address; the two
  are independent.
- **Replay across rekey**: separate windows per key pair; a packet replayed
  from before the rekey fails under the new window — fine.
- **DoS / rekey storm**: node rate-limits handshakes per peer (reuse the
  existing handshake/authorize path and its limits); a peer forcing constant
  rekeys is throttled like any handshake flood.
- **Obfs/stream transports**: rekey runs over the existing link, so padding
  and the shaper still apply; no transport-specific handling. Linger must not
  outlive the link.

## 7. Security properties

- **Forward secrecy**: new ephemerals each rekey ⇒ compromise of one key set
  exposes at most one `rekey_after` (+linger) window.
- **Post-compromise security**: a passive key compromise is healed at the
  next rekey (new ephemerals the attacker didn't see).
- Old keys zeroized after linger; no long-lived key material beyond the
  current window + the static identity keys.
- Rekey reuses `Authorize`, so a rekey cannot bypass peer authorization.

## 8. Config

Node and client, under a new `[rekey]` section (all optional, defaults
applied):
```toml
[rekey]
after        = "120s"   # age trigger (client-driven); 0 disables age-based rekey
jitter       = "20s"    # uniform [0,jitter] added to `after` (client only)
after_bytes  = "8GiB"   # volume trigger; CLIENT ONLY, ignored on the node; 0 disables
linger       = "5s"     # how long old keys still receive
```
Semantics by side:
- **Client**: `after`, `jitter`, `after_bytes` drive when it initiates;
  `linger` applies to its retiring keys.
- **Node**: ignores `after_bytes` and `jitter` (it never initiates); uses
  `after` only for the reject ceiling (`after` × 3) and `linger`. The
  node's `after` must be **≥ the client's `after`**, else the node may close
  a session before the client rekeys. Not machine-checkable across hosts —
  documented here and defaulted equal.

`after=0` on the **node** disables the reject ceiling too (the node never
force-closes an over-age session), so a stuck/broken client is no longer
closed — keep the node default unless you have a reason.

Disabled (`after=0 after_bytes=0`) ⇒ behaviour is exactly today's (no
rekey; reconnect still works). Default path must stay byte-identical when
rekey is off, so `testbed/netns-e2e.sh` passes unchanged.

## 9. Metrics

- `marevo_rekeys_total` (client) / `marevo_peer_rekeys_total` (node, per peer)
  — completed rotations (promotions). `marevo_rekey_failures_total` — failed
  attempts (handshake build/send/timeout and aborted handovers). Node-side
  `marevo_rekey_handshakes_total` counts rekey handshakes answered (response
  sent), which is not the same as a completed rotation.
- `marevo_session_key_age_seconds` (gauge, **per peer**) — age of current
  keys. Cardinality note: one series per connected peer (≈N series at N
  peers); fine at this project's scale (≤~tens), keep in mind if it ever
  grows to thousands.
- `marevo_session_bytes_current` (counter, per peer) — bytes under the
  current keys; pairs with the volume trigger for monitoring. Optional.
- Optional: handover duration (switch latency) for tuning.

## 10. Tests

- **crypto**: a fresh `Split` differs from the old (new keys).
- **session (unit, fake clock/link)**:
  - seamless handover: force a rekey mid-stream, assert **zero** dropped or
    mis-decrypted packets across the switch;
  - **idle-session rekey (deadlock regression)**: an idle session (keepalive
    only, no data) must still complete the switch and retire the old keys —
    the test that would have caught the symmetric-rule deadlock;
  - asymmetric rule: initiator switches send to `next` right after the
    handshake; responder switches only after receiving on `next`;
  - promotion: a side promotes only after it has both sent and received on
    `next`;
  - no concurrent rekey: the `after` timer firing during an in-flight rekey
    does not start a second init;
  - linger: old key still opens an in-flight packet during linger, fails
    after;
  - retire/decrypt race: retiring a linger pair never races a concurrent
    decrypt under it (`TestRekeyRetireNoRaceWithDecrypt`, run with `-race`);
  - failed rekey: `current` survives, session keeps working, retry backs off.
- **e2e (`netns-e2e.sh`)**: a long transfer (e.g. 50 MB) with
  `after` small (e.g. 2 s) must complete with correct checksum and show ≥N
  rekeys in the node log/metrics — proves no gap under real traffic. Gated,
  like `OBFS=1`; default run (rekey off) byte-identical.

## 11. Acceptance criteria

1. With `[rekey] after="2s"`, a 50 MB transfer completes, checksum matches,
   and `marevo_rekey_handshakes_total >= 1` with zero `peer timed out` /
   reconnect events in the client log.
2. With rekey disabled, `netns-e2e.sh` (default) is unchanged and all
   existing tests pass.
3. `-race` clean on the session package with rekey exercised.
4. A failed/aborted rekey never drops a working session (unit test).

## 12. Resolved decisions (post-review)

The forks below were settled in review; recorded so the implementation and
future readers know the "why".

- **Switch rule — asymmetric** (§5.1). The symmetric "switch only after
  receiving on `next`" deadlocks an idle session, so the initiator switches
  right after the handshake and the responder on first receive. This is the
  one change that made `frame.Rekey{confirm}` unnecessary in v1.
- **Promotion is an observable condition** (§5.1): both sent and received on
  `next`, decided per side — not an implicit "once both are on `next`".
- **Volume trigger — bytes, client-only** (§4, §8). Node ignores
  `after_bytes`.
- **Node-initiated nudge — deferred** (§5.3). v1: client timer only; node
  closes at the `after`×3 reject ceiling. Node `after` ≥ client `after`
  (documented, not machine-checkable).
- **`frame.Rekey` carries a `reason` byte, no epoch** (§5.3): no cross-packet
  state to version, so no wraparound question.
- **Failed rekey — exponential backoff** 1/2/4/… capped at `after` (§6);
  the `after` timer restarts on promotion, not on init.
- **One concurrent rekey** enforced by a `rekeying` flag (§6).
- **Retirement = release the key pair's pointer** (§5.2), never a concurrent
  wipe: the key lives inside the `chacha20poly1305` AEAD and is not directly
  clearable through `cipher.AEAD` (the practical boundary in Go, same as
  crypto/tls), and wiping from the retiring goroutine would race the receive
  path. No guaranteed synchronous key erasure; GC reclaims after the last
  reference drops.
- **Both sides free their receive index** after linger (§5.2).

Still genuinely open (revisit if observed, not blocking):
- A `frame.Rekey{confirm}` for pathologically silent sessions where even
  keepalive is suppressed — add only if such a stall shows up.
