# ADR-0020: The AI broker enforces a policy ceiling, never a Docker socket

- Status: Accepted; enforcement core and local socket transport implemented
  and unit-verified 2026-11-29; the model adapter and AI runner image are not
  implemented
- Date: 2026-11-29
- Related: ADR-0004 (defer AI and VPN), ADR-0012 (scoped enforcement),
  ADR-0013 (action classes and the command log), ADR-0016 (egress proxy)

## Context

M4 wants an AI lane that can drive a runner without ever holding the Docker
socket. ADR-0004 deferred the AI lane, and ADR-0013 gave every command an
`ActionClass` with the explicit rule that a future broker "may only run up to
a configured ceiling and never `exploit` without human approval". Until now
that rule lived only in a docstring: there was no object that could decide,
no test that could fail, and nothing for a client to be held to.

The tempting shortcut is to let the model call the same code the manual lane
calls. That is exactly the design the milestone forbids: the manual lane
hands a process the Docker socket, so a model wired through it inherits the
ability to create a privileged container, publish a port, mount a host path,
or read a secret. A prompt-injection in tool output would then be a
container-escape primitive, not a bug.

The second temptation is to make the broker "smart" — to let the model pick
the command and have the broker merely observe. Observation is not
enforcement. The M4 exit criterion is a *decision* that refuses, so the
decision has to be a small, testable predicate that runs before anything is
forwarded.

## Decision

Split the broker into a decision core that can be proven today and a
transport that comes later.

The enforcement core (`haibox.broker`) is a pure, socket-free predicate:

- `BrokerPolicy` carries a per-engagement `ceiling`. Constructing a policy
  with `ceiling=exploit` is a `ValidationError`, so the dangerous setting
  cannot even be expressed. Every request is checked, in a fixed order,
  against the engagement id, the operation allowlist, and the ceiling;
  `exploit` is refused with `exploit_requires_human` even if some future code
  tried to widen the ceiling.
- The allowlist (`ALLOWED_OPERATIONS`) is built only from read-only, manual
  behaviour: `engagement.status`, `scope.show`, `container.status`, `run`.
  Mutating operations (`engagement.create`, `engagement.destroy`,
  `container.create`, `container.rm`, `secret.read`, `audit.reveal`) are
  named in `_MUTATING_OPERATIONS` and refused at policy construction if a
  caller tries to approve them.
- A request carries a bearer token. The broker stores only a SHA-256 digest
  in a `0600` file, so a leaked broker file is not a leaked credential.
  Comparison is `hmac.compare_digest` (constant time). `load_token_digest`
  refuses a symlink, a loose mode, or content that is not a SHA-256 hex
  digest. `BrokerCredential.generate` refuses to overwrite, refuses to follow
  a symlink, and never prints the token in its `repr`.

The CLI (`haibox broker`) is the control surface: `init` mints a token and
writes the digest, `show` prints the policy, `verify` checks a presented
token, and `decide` evaluates one request and exits non-zero on refusal.
Every state-changing call appends an audit entry.

The transport (`haibox.broker_socket.BrokerServer`) is a local Unix-domain
socket, never a TCP port and never a Docker socket. The socket is mode 0600
in an owner-controlled 0700 directory, the peer is authenticated with
`SO_PEERCRED`, and each connection carries one bounded JSON request. The
server calls `require_broker_request` before it calls anything else, then
passes the validated request to a `BrokerDispatcher`. Handlers are registered
explicitly by name; there is no generic command passthrough, and an operation
without a handler is refused after the policy check. Only read-only host-state
handlers are registered today (`engagement.status`, `scope.show`,
`container.status`); `run` is deliberately absent until a separate AI runner
image exists. `haibox broker serve [--once]` starts the socket.

## Consequences

- The M4 ceiling rule is now an executable predicate with tests, not a
  docstring. `require_broker_request` is the single place a future socket
  handler must call, and `decide` lets the exit criterion be checked by hand.
- The broker needs no Docker access to make a decision, so when the socket
  arrives it can run as a separate process with a narrow surface.
- The bearer token is the whole credential. It grants only what the policy
  already allows, but it is still a bearer token: a client that leaks it
  leaks its own authority until `broker init --force` rotates it. There is
  no per-request signing or expiry yet.
- **Not implemented, and not claimed:** there is no model adapter, no AI
  runner image, and no `run` handler over the socket. Nothing in this change
  talks to a model or runs a command in a container. The manual lane is
  unchanged and stays fully functional with the broker unused.
- The action classes are recorded in the command log (ADR-0013); the broker's
  own decisions are recorded in the audit chain, so a refusal is auditable
  too.
- This ADR is unit-verified only. It has not been exercised against a real
  Docker endpoint because it does not touch Docker.
