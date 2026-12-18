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
| **`ObfsModule`** | wraps a `transport.Link` | timing shaper (`builtin`), later cover packets | **wired**: `obfs.Chain` over every link (UDP, h2, stream), fresh per dial |
| **`StreamObfuscator`** | wraps the `net.Conn` under `NewStreamLink` | lyrebird obfs4 | **wired** for `transport = "stream"`; the obfs4 adapter itself is not written yet |

Padding sits *inside* encryption (PADDING frames, pre-seal) so sizes are
hidden from a passive observer; the shaper is a `Link` wrapper that only sees
sealed packets, so it reshapes timing/cover without touching plaintext.

## Files

| File | What |
|------|------|
| `obfs.go` | `StreamObfuscator`, `ObfsModule` interfaces; `PassStream`/`PassModule` no-ops; `Chain`; the name registry (`Register*`, `Module`/`Modules`/`Stream`, `Options`). |
| `obfs_test.go` | passthrough identity, empty `Chain`, registry resolve/unknown/reserved. |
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

A delay-only `Link` wrapper: before each write it samples a target gap from
the profile's IAT quantiles (inverse piecewise-linear CDF at the profile's
`levels`) and waits until at least that long after the previous write,
capped by `max_delay_ms` (≤ 500). A batch is delayed as a whole. Being
delay-only, it can stretch gaps but never shorten them: the gaps it emits
are `max(natural, sampled)`, so it imitates the cover exactly only when the
tunnel is busier than the cover. Filling in the missing packets (cover
traffic) is the next step.

Seeding: with `seed` unset every link draws a random seed, on the client and
per client link on the node, so no two connections share a timing sequence.
A fixed `seed` is deterministic (node links get `seed+1, seed+2, …`) and is
for tests and ablations only — a repeated sequence is itself a fingerprint.

## Not yet written

- **obfs4 adapter** (`RegisterStream("obfs4", …)` wrapping lyrebird): the
  stream transport and the `StreamObfuscator` seam are in place.
- **Cover packets**: a module that injects sealed PADDING-only packets to
  fill gaps the delay-only shaper cannot create.

## Tests

```sh
go test ./internal/obfs/...
```
