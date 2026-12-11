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
| **`ObfsModule`** | wraps a `transport.Link` | timing shaper, cover packets (sealed stream) | interface + registry; chain-wiring is the user's next step |
| **`StreamObfuscator`** | wraps the `net.Conn` under `NewStreamLink` | lyrebird obfs4 | interface + registry; needs the obfs4 adapter + a TCP stream transport |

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
the session: the **client** pads its `c2s` direction, the **node** pads
`s2c`. A packet's plaintext is extended with a PADDING frame up to the
nearest profile bucket (`SizeDist.PadTarget`), and PADDING is skipped on
receive, so only the wire size changes. Both send paths are covered
(`SendBatch` and single `sendFrames`), so keepalives and control frames are
shaped too. With `pad = false` the pad function is nil and the path is
byte-identical.

Two clamps apply, in order: `PadTarget` clamps the target to the **profile
MTU**, then `padTo` clamps it again to the session's **`MaxFramesSize()`**,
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

## Not yet wired (next step, needs the obfuscators)

- **`ObfsModule` chain** on the datagram `Link`: resolve `cfg.Obfs.Modules`
  fresh per dial (so a reconnect gets clean per-link state) and
  `obfs.Chain(link, mods...)`. Left out until there is a stateful module, to
  avoid shipping a half-tested integration.
- **`StreamObfuscator`** on the stream path: obfs4 wraps the raw TCP conn,
  but the current h2 transport manages TLS internally with no clean `net.Conn`
  seam, so obfs4 wants its own `dial TCP → StreamObfuscator.Client → NewStreamLink`
  transport — that is part of the adapter.

## Tests

```sh
go test ./internal/obfs/...
```
