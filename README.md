# Marevo

Marevo is a modular encrypted tunneling system written from scratch in Go.

It implements its own protocol on top of standard cryptography
(Noise_IK_25519_ChaChaPoly_SHA256) with independent layers:
a crypto engine, session manager, frame engine and multiplexer,
running over pluggable datagram (UDP) and stream (HTTP/2) transports.

Key ideas:
- **Layered core** — crypto, sessions, framing and multiplexing are separate
  and independently testable; the core does not depend on the transport.
- **Obfuscation pipeline** — pluggable modules (polymorphism, traffic shaping,
  cover traffic, packet-level techniques) that change how traffic looks
  without touching the core's security guarantees.
- **Real cover services** — tunnel traffic is carried inside genuine
  TLS/HTTP traffic of self-hosted services.
- **Multi-node routing** — cascades and a mesh with link-state routing
  and automatic failover.
- **Reproducible evaluation** — a testbed with network emulation,
  Prometheus metrics and comparison against WireGuard and OpenVPN.

> ⚠️ Research project, under active development. The protocol and its
> implementation have not been independently audited — do not rely on it
> to protect sensitive data.
