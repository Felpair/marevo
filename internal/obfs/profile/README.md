# internal/obfs/profile

Loads a **traffic-shape profile** — a compact, data-only description of what
a cover service's traffic looks like on the wire. Obfuscation modules
(padding, timing shaper) read a profile as their target: *"make traffic look
like this."* The profile itself holds **no obfuscation logic**, so imitating
a different service is a new file, not new code.

This is the first piece of the obfs work and deliberately a **leaf**: it
depends only on `github.com/BurntSushi/toml` and the standard library, and
touches no other package. The plumbing that consumes it (the
`StreamObfuscator` / `ObfsModule` interfaces, the per-datagram padding hook
in `session.SendBatch`, the timing-shaper wrapper around `Link`, and the
config selection) is intentionally **not** here yet — that part edits
existing files and is wired in a later step.

## Files

| File | What it is |
|------|------------|
| `profile.go` | `Profile` type, strict `Load`/`Decode`, `Validate`, deterministic `PadTarget`. |
| `profile_test.go` | Decoding, defaults, strict-key rejection, `PadTarget` edges, validation. |
| `example.toml` | A worked example with comments. |

## Format

```toml
name = "nextcloud-webdav"   # label, shown in logs
mtu  = 1360                 # matches tunnel MTU; bucket bounds <= this
mode = "nearest"            # "nearest" (default) or "sample"

[[size.c2s.bucket]]         # client -> node size histogram
upto = 80                   # upper bound in bytes
weight = 0.4                # relative weight (used only by "sample")
# ... more buckets ...
[[size.s2c.bucket]]         # node -> client
# ...

[iat.c2s]                   # client -> node inter-arrival, ms, ascending
quantiles_ms = [0.2, 1.0, 4.0, 12.0, 40.0]
[iat.s2c]
quantiles_ms = [0.1, 0.5, 2.0, 8.0]
```

Buckets are typed tables (`upto` / `weight`), not `[80, 0.4]` pairs, because
a mixed int/float array does not decode cleanly under BurntSushi. Decoding is
**strict**, exactly like `internal/config`: any unknown key is an error.

## Size targeting

`SizeDist.PadTarget(n)` is the padding path's core, and under the v1 default
`mode = "nearest"` it is fully deterministic:

- returns the **smallest** `upto >= n` (pad the packet up to the next bucket);
- never shrinks a packet — if `n` exceeds every bucket, `n` is returned;
- an empty distribution is a no-op (that direction is not shaped).

Determinism is on purpose: it keeps the ablation study (Г6) and
`testbed/netns-e2e.sh` reproducible — any measured delta is attributable to
the padding rule, not to RNG variance. `mode = "sample"` (draw a target from
the weights) is reserved for later experiments: it is a valid value but
`Load`/`Decode` **reject it** until the logic exists, so an ablation can
never silently run as nearest while labelled "sample".

**Manual profiles:** the top bucket should be `upto = mtu` to act as a
catch-all. `research/profile.py` always emits one. A hand-written profile
without it still loads, but any packet larger than its biggest bucket is
left unpadded (`PadTarget` never shrinks) — so the size tail is not shaped.

Inter-arrival quantiles are consumed by a timing shaper; the padding path
ignores them. Omit a direction to leave it untouched.

## Generating a profile

`research/profile.py` distills a profile out of a capture CSV from
`research/extract.py` (columns `ts, dir, proto, ip_len, payload_len,
wire_len`):

```sh
python3 research/profile.py cover.csv -o nextcloud.toml --name nextcloud-webdav
```

Size buckets are the upper edges of a few quantile bins of `wire_len` per
direction; inter-arrival quantiles come from the gaps between consecutive
packets. The output is a starting point to hand-tune. This closes the loop
with the harness: capture cover → distill → point a module at it → measure
closeness back against the same cover with `analyze.py`.

## Tests

```sh
go test ./internal/obfs/profile/
```
