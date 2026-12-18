# internal/obfs/profile

Loads a **traffic-shape profile** — a compact, data-only description of what
a cover service's traffic looks like on the wire. Obfuscation modules
(padding, timing shaper) read a profile as their target: *"make traffic look
like this."* The profile itself holds **no obfuscation logic**, so imitating
a different service is a new file, not new code.

The package is deliberately a **leaf**: it depends only on
`github.com/BurntSushi/toml` and the standard library. Its consumers are the
session padding hook (`Profile.PadFunc`) and the timing shaper in
`internal/obfs/builtin` (see `internal/obfs/README.md`).

## Files

| File | What it is |
|------|------------|
| `profile.go` | `Profile` type, strict `Load`/`Decode`, `Validate`, `PadTarget` / `PadTargetSample`, `PadFunc`. |
| `profile_test.go` | Decoding, defaults, strict-key rejection, size targeting in both modes and units, IAT level validation. |
| `example.toml` | A worked example with comments. |

## Format

```toml
name = "nextcloud-webdav"   # label, shown in logs
unit = "ip"                 # "ip" (sizes are IP packet lengths) or "plaintext" (default)
mtu  = 1500                 # largest bucket bound, in unit (default 1500 for ip, 1360 for plaintext)
mode = "nearest"            # "nearest" (default) or "sample"

[[size.c2s.bucket]]         # client -> node size histogram
upto = 80                   # upper bound, in unit
weight = 0.4                # relative weight (used only by "sample")
# ... more buckets ...
[[size.s2c.bucket]]         # node -> client
# ...

[iat.c2s]                   # client -> node inter-arrival, ms, ascending
quantiles_ms = [0.1, 0.5, 2.0, 8.0, 40.0]
levels       = [0.1, 0.25, 0.5, 0.75, 0.99]   # probability of each quantile
[iat.s2c]
quantiles_ms = [0.1, 0.5, 2.0, 8.0]         # no levels: uniform grid 0, 1/3, 2/3, 1
```

Buckets are typed tables (`upto` / `weight`), not `[80, 0.4]` pairs, because
a mixed int/float array does not decode cleanly under BurntSushi. Decoding is
**strict**, exactly like `internal/config`: any unknown key is an error.

## Size targeting

`mode = "nearest"` (default) uses `SizeDist.PadTarget(n)`:

- returns the **smallest** `upto >= n` (pad the packet up to the next bucket);
- never shrinks a packet — if `n` exceeds every bucket, `n` is returned;
- an empty distribution is a no-op (that direction is not shaped).

It is deterministic, which keeps ablations and `testbed/netns-e2e.sh`
reproducible, but it piles everything onto the bucket edges just above the
natural sizes, so the result is not the cover's histogram.

`mode = "sample"` uses `SizeDist.PadTargetSample(n)`: among buckets with
`upto >= n` it draws one with probability proportional to `weight`
(falling back to nearest when no eligible bucket has weight). It costs more
bandwidth and follows the profile's weights more closely; it is the mode to
measure with `analyze.py`.

`unit` says what `n` and `upto` measure. `Profile.PadFunc(dir)` adapts
either unit to the session, which works in plaintext bytes: for `unit =
"ip"` it adds the link's plaintext→IP overhead before choosing a bucket and
subtracts it after.

**Manual profiles:** the top bucket should be `upto = mtu` to act as a
catch-all. `research/profile.py` always emits one. A hand-written profile
without it still loads, but any packet larger than its biggest bucket is
left unpadded (`PadTarget` never shrinks) — so the size tail is not shaped.

Inter-arrival quantiles are consumed by the timing shaper; the padding path
ignores them. `levels` gives the probability of each quantile (strictly
ascending, in [0, 1], same length as `quantiles_ms`); without it the values
are taken as a uniform grid from 0 to 1, which is only right for profiles
written that way. Omit a direction to leave it untouched.

## Generating a profile

`research/profile.py` distills a profile out of a capture CSV from
`research/extract.py` (columns `ts, dir, proto, ip_len, payload_len,
wire_len`):

```sh
python3 research/profile.py cover.csv -o nextcloud.toml --name nextcloud-webdav
```

It emits `unit = "ip"`: size buckets are the upper edges of a few quantile
bins of `ip_len` per direction (not `wire_len`, which includes the capture
link's L2 header). Inter-arrival quantiles come from the gaps between
consecutive packets and are emitted together with their `levels`. The output is a starting point to hand-tune. This closes the loop
with the harness: capture cover → distill → point a module at it → measure
closeness back against the same cover with `analyze.py`.

## Tests

```sh
go test ./internal/obfs/profile/
```
