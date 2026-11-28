# ADR-0018: A verified VPN tunnel gates runner start, not `vpn up`

- Status: Accepted; implemented and unit-verified 2026-11-28
- Date: 2026-11-28
- Related: ADR-0007 (VPN management is in scope), ADR-0012 (scoped network
  enforcement), ADR-0016 (egress proxy)

## Context

M5 stores VPN profiles host-only and can create a separate gateway container
with `NET_ADMIN` and `/dev/net/tun`. What it could not do is tell the truth
about the result. `vpn up` created the container, started it, printed
"started", and warned that routing was unimplemented. `vpn status` read the
container's Docker state and called that the VPN state.

A started container is not a working tunnel. `wg-quick up` can fail and leave
`sleep infinity` running; OpenVPN can exit and the container can restart into
a failed state; the tunnel interface can exist while the default route still
goes out `eth0`; the tunnel can be up but IPv6 can still leave the host
untouched. Any of those states reads as "running" to Docker, and an operator
or script that trusted it would believe traffic was tunnelled when it was not.

There was also no binding between an engagement and a VPN. `Engagement` had a
`vpn_provider` field defaulting to `"local"` that nothing consumed, so an
engagement that was supposed to use a tunnel would start regardless.

The tempting fix — attach runners to the gateway network and rewrite their
default route — is not implementable honestly today. It changes the runner's
network shape, needs a real provider endpoint and credentials, and the
roadmap's exit criteria (kill switch on drop, DNS and IPv6 leak tests) require
packet-level evidence against a live tunnel. None of that exists in this
repository.

## Decision

Ship the part that can be proven and refuse the part that cannot.

1. **`haibox/vpn_gate.py` computes a verdict, not a state string.** From the
   gateway's own namespace, through the existing runtime seam, it checks:
   the container is managed by HAIBOX, is `haibox.kind=vpn-gateway`, carries
   `haibox.vpn=<profile>`, and is running; the expected tunnel interface
   exists (`wg0` for WireGuard, `tun0` for OpenVPN); the IPv4 default route is
   via that interface; an exit-IP request succeeds and returns an address; and
   IPv6 has no default route outside the tunnel. Any failed check fails the
   verdict. A runtime error during probing is a failed gate, never a pass.

2. **`vpn up` verifies before it claims success.** If the probes fail it
   records `vpn.gateway.failed` and raises, leaving the container in place for
   diagnosis. It never reports a tunnel it did not observe.

3. **`vpn status` and `vpn verify` report the verdict**, with `--json` for
   machines. `vpn verify --host-public-ip` adds a leak check: if the tunnel's
   exit IP equals the host's public IP, the tunnel is reported as leaking.

4. **A named VPN is a hard gate on runner start.** `engagement init
   --require-vpn NAME` records `vpn_provider`. `container create|start|restart`
   and every path through `_ensure_running` (`run`, `shell`, `up`) call the
   gate first: a missing profile, a missing gateway, a stopped gateway, or a
   gateway that fails any probe refuses the start. `"local"` (the default)
   skips the gate and behaves exactly as before. `preflight` reports the same
   check.

5. **The runner is not rerouted, and the docs say so.** The gate proves the
   tunnel is healthy; it does not put runner traffic through it. Transparent
   routing and the kill switch remain unimplemented and are stated as such in
   the command output, the user guide, and `docs/verification-status.md`.

## Consequences

- An engagement that names a VPN cannot start on a stale, stopped, foreign, or
  half-up gateway. The failure is loud and names the failed checks.
- `vpn up` no longer reports success for a container whose tunnel failed.
- No new privilege reaches a runner: the gate only reads state.
- The gateway image is still not built, so in practice `vpn up` fails at the
  image check. That is an honest refusal, not a regression.
- Operators get a machine-readable verdict they can wire into their own
  checks instead of parsing a table.

## Limits

- **No routing, no kill switch.** The gate proves a tunnel exists in the
  gateway; runner traffic still uses the runner's own network. A runner
  started against a healthy gateway does not use it. This is the central
  limitation and it is not softened anywhere.
- **The probes are heuristic.** A tunnel that exists but blackholes traffic,
  or a `wg0` interface that is up with a stale peer, can pass. The exit-IP
  request is the only end-to-end signal and it depends on that URL being
  reachable through the tunnel.
- **The gateway image does not exist**, so none of this has run against a real
  WireGuard or OpenVPN endpoint. Every test uses `FakeRuntime` with scripted
  probe output.
- **IPv6 check is local.** It proves the gateway has no IPv6 default route off
  the tunnel; it does not prove the runner has none.
- **DNS is not checked.** DNS leak prevention is an M5 exit criterion and
  remains open.
- **`--host-public-ip` is caller-supplied.** A wrong value makes the leak check
  meaningless; it is evidence, not an independent measurement.
