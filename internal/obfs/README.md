# internal/obfs

The **sockets** where obfuscation plugs into marevo, plus the no-op defaults
and a name registry. This package holds **no obfuscation logic** — a concrete
obfuscator (lyrebird's `transports/obfs4` for stream transports, a
profile-driven padding/shaper for datagrams) is written against these
interfaces and selected by config. With nothing selected, every default here
is an exact no-op, so the wire is byte-identical to a build without obfs and
`testbed/netns-e2e.sh` passes unchanged.

## Three insertion points

| Point | Where | What plugs in | Status |
|-------|-------|---------------|--------|
| **Per-datagram size padding** | `session.SendBatch` / `sendFrames`, before sealing | a `profile`-driven pad target | **wired** (see below) |
| **`ObfsModule`** | wraps a `transport.Link` | timing shaper with cover packets (`builtin`) | **wired**: `obfs.Chain` over every link (UDP, h2, stream), fresh per dial |
| **`StreamObfuscator`** | wraps the `net.Conn` under `NewStreamLink` | lyrebird obfs4 | **wired** for `transport = "stream"`; the obfs4 adapter itself is not written yet |

Padding sits *inside* encryption (PADDING frames, pre-seal) so sizes are
hidden from a passive observer; the shaper is a `Link` wrapper that only sees
sealed packets, so it reshapes timing/cover without touching plaintext.

## Files

| File | What |
|------|------|
| `obfs.go` | `StreamObfuscator`, `ObfsModule` interfaces; `PassStream`/`PassModule` no-ops; `Chain`; `ClientHandshake`/`ServerHandshake` (deadline-bounded obfuscator handshake); the name registry (`Register*`, `Module`/`Modules`/`Stream`, `Options`). |
| `obfs_test.go` | passthrough identity, empty `Chain`, registry resolve/unknown/reserved. |
| `stream_seam_test.go` | the stream seam with a toy non-passthrough obfuscator; handshake deadline and cancel. |
| `profile/` | the traffic-shape profile loader + distiller (its own README). |

## Padding (wired end to end)

`config` gained an `[obfs]` section:

```toml
[obfs]
profile_file = "nextcloud.toml"   # a profile/ file; required when pad = true
pad          = true               # per-datagram size padding
modules      = []                 # datagram ObfsModule names, in order (shaper, cover)
stream       = "none"             # StreamObfuscator name; "none"/"" = passthrough
[obfs.stream_params]              # free-form params for the stream obfuscator
# node_key = "..."
```

When `pad = true`, the binaries load the profile and set a pad function on
the session (`Profile.PadFunc`): the **client** pads its `c2s` direction,
the **node** pads `s2c`. A packet's plaintext is extended with a PADDING
frame up to a profile bucket — the nearest one under `mode = "nearest"`, a
weighted draw among the eligible ones under `mode = "sample"` — and PADDING
is skipped on receive, so only the wire size changes.

**Units.** The session calls the pad function with the plaintext length and
the overhead between plaintext and the IP packet: `DataOverhead` (header +
AEAD tag) plus the link's `LinkProps.HeaderOverhead` (UDP+IPv4 = 28,
UDP+IPv6 = 48; 0 for stream/h2 links, where TCP segmentation decides the
packet sizes anyway). A profile with `unit = "ip"` — what
`research/profile.py` emits — is matched in IP bytes, so a bucket of 1500
means a 1500-byte IP packet in a capture, which is what `analyze.py`
compares. `unit = "plaintext"` (the default, for old hand-written profiles)
ignores the overhead. Both send paths are covered
(`SendBatch` and single `sendFrames`), so keepalives and control frames are
shaped too. With `pad = false` the pad function is nil and the path is
byte-identical.

Two clamps apply, in order: bucket bounds never exceed the **profile
MTU**, then `padTo` clamps the target to the session's **`MaxFramesSize()`**,
so the wire packet always fits one datagram even if the profile was captured
at a different MTU than the session runs at.

Padding is **best-effort toward the target**: if the gap to the chosen
bucket is smaller than a frame header (`frame.HeaderSize`), it cannot be
expressed as a PADDING frame and the packet stays at its current size. And
since padding never shrinks, a target below the packet's real size leaves it
unchanged. In an ablation, expect most but not necessarily every packet to
land exactly on a bucket.

## Plugging in an obfuscator by name

An obfuscator registers a factory, usually in its adapter's `init()`:

```go
func init() {
    obfs.RegisterStream("obfs4", func(o obfs.Options) (obfs.StreamObfuscator, error) {
        return newObfs4(o.Params) // reads node key, cert, iat-mode from params
    })
    obfs.RegisterModule("shaper", func(o obfs.Options) (obfs.ObfsModule, error) {
        return newShaper(o.Profile) // profile-driven timing
    })
}
```

`config` names them (`stream = "obfs4"`, `modules = ["shaper"]`); the binary
resolves them via `obfs.Stream` / `obfs.Modules`, passing `Options{Profile,
Params}`. `"none"`/`""` resolve to the passthrough without any registration,
and an unknown name is an error that says the adapter is not registered. This
is what lets a ready-made obfuscator and a self-written one plug in the same
way — the division of labour: these sockets are the framework's, the
obfuscators are yours.

## Timing shaper (`builtin`, module name `"shaper"`)

Off unless listed in `modules`. After every packet it draws the gap to the
next one from the profile's IAT quantiles (inverse piecewise-linear CDF at
the profile's `levels`), capped by `max_delay_ms` (≤ 500). A real write that
comes earlier is held until then.

**Cover (`cover_ms`, default 0 = off).** If no real packet is ready when the
gap runs out, a cover packet goes out instead: an ordinary sealed data
packet holding one PADDING frame, built by the session (the shaper sits
below encryption and hands the job up through `transport.CoverSink`). The
receiver skips it. Cover runs for `cover_ms` after the last real packet,
then the link goes quiet until the next one; gaps before cover are at least
200 µs, so near-zero profile quantiles cannot turn it into a flood. With
`pad = true` and `mode = "sample"` cover sizes follow the profile too. While
cover runs, gaps on the wire follow the profile; without it the shaper can
only stretch gaps and the observer sees `max(natural, sampled)`. Measured
(profile 2–10 ms, median 6 ms; real traffic every 40 ms): median wire gap
40 ms delay-only, 6.4–7.3 ms with cover. Cost: one packet per mean profile
gap while cover runs (here ~150 pkt/s).

**Pacing (`pacing`).** `burst` (default) treats a batched write as one
packet: the batch waits for one gap and leaves together, keeping
sendmmsg/GSO. `paced` gives every packet its own gap: closest to the
profile, slowest.

**Throughput is bounded by the profile — on purpose.** Reproducing a cover
service's timing means not sending faster than it does. Loopback, profile
above, batches of 64 × 1300 B:

| mode | throughput |
|---|---|
| no shaper | 459 MiB/s |
| `burst` | 11.4 MiB/s (≈ batch / mean gap) |
| `paced` | 0.19 MiB/s (≈ packet / mean gap) |

So pick the cover to match the load: a profile captured during a bulk
download has sub-millisecond gaps and leaves room for speed; one captured
from an interactive service does not.

Seeding: with `seed` unset every link draws a random seed, on the client and
per client link on the node, so no two connections share a timing sequence.
A fixed `seed` is deterministic (node links get `seed+1, seed+2, …`) and is
for tests and ablations only — a repeated sequence is itself a fingerprint.

## obfs4 adapter: what is ready and what the adapter must do

The seam is done and tested with a non-passthrough obfuscator
(`stream_seam_test.go`: a toy XOR obfuscator with its own handshake carries
the full path TCP → obfuscator → framing → Noise → data, both ways; a
silent server and a cancelled ctx cannot hang the handshake). Use that test
as the template for the real one.

**Already in place (do not redo):**
- `transport = "stream"` on the client and `[stream] listen` on the node:
  plain TCP, `obfs.StreamObfuscator` on the raw conn, then marevo framing.
- Both binaries call the obfuscator through `obfs.ClientHandshake` /
  `obfs.ServerHandshake`, which bound the obfuscator's handshake (10 s, or
  what the obfuscator declares via `HandshakeTimeouter`, or ctx, whichever
  is earliest) with a timer on the raw conn, clear the deadline after, and
  close the conn on failure. The adapter's `Client`/`Server`
  just do the handshake on `conn`.
- Selection by name: `[obfs] stream = "obfs4"`, parameters in
  `[obfs.stream_params]` (free-form strings), passed as `Options.Params`.
  `Options.Dir` is `C2S` on the client, `S2C` on the node.
- Failures count as reason `obfs` in `marevo_handshake_rejected_total`.

**The adapter has to:**
1. Live in its own package (e.g. `internal/obfs/obfs4`) and register itself:
   `func init() { obfs.RegisterStream("obfs4", newObfs4) }`. Add a blank
   import of that package next to `internal/obfs/builtin` in both
   `cmd/marevo-client` and `cmd/marevo-node`.
2. Node side: obfs4 needs a persistent identity (node ID, private key, DRBG
   seed). Generate it on first start into a state file named by a param
   (e.g. `state_dir`) and reuse it after; the client needs the matching
   `cert` (and `iat_mode`) — print it once in the log or via `marevo-ctl`.
3. Client side: build the client factory from `cert` and `iat_mode` params;
   validate them in the factory (`newObfs4` returns an error), so a bad
   config fails at start, not on the first dial.
4. Deadlines: lyrebird sets its own conn deadlines (60 s client, 30 s
   server) — that is fine, `ClientHandshake`/`ServerHandshake` enforce
   their bound with a timer, so a deadline set by the obfuscator cannot
   extend it; do not hide `SetDeadline` from lyrebird. On the server,
   implement `obfs.HandshakeTimeouter` and return at least 90 s (lyrebird's
   30 s handshake timeout + up to 60 s random close delay): a failed
   handshake must keep obfs4's randomised close, or every probe sees the
   node close at the same fixed time. The client may keep the 10 s default.
   After the handshake, `obfs4Conn.SetDeadline`/`SetWriteDeadline` return
   `ENOTSUP`, and marevo's stream link uses `SetWriteDeadline` to unblock a
   write on cancel: return a wrapper whose deadline methods go to the raw
   conn.
5. Add `lyrebird` to `go.mod` with `go get` + `go mod tidy` locally and
   commit `go.mod`/`go.sum` with the adapter; keep `go 1.24` building.

**Overlaps to decide, not to stack blindly:** obfs4 pads and (with
`iat_mode` 1/2) shapes timing on its own. marevo's `pad` and `shaper`
work on the stream path too. Running both pads twice and fights over
timing; start with `iat_mode = 0` and marevo's shaping off on the stream
transport, then measure combinations with `research/analyze.py`.

## Not yet written

- **obfs4 adapter**: see the section above.
- **Joint size×timing and burst structure**: sizes and gaps are shaped
  independently, from marginal distributions; a classifier on their joint
  distribution or on burst lengths can still tell them apart (plan C:
  measure it in `analyze.py` first).

## Tests

```sh
go test ./internal/obfs/...
```
