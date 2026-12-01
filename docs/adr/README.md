# Architecture decision records

| ADR | Title | Status |
|---|---|---|
| [0001](0001-dedicated-vm-and-runtime-seam.md) | Dedicated VM and a narrow runtime seam | Superseded by 0006 |
| [0002](0002-host-only-data-and-vault-identity.md) | Host-only data and a separate vault identity | Accepted; identity implemented in 0013 |
| [0003](0003-scope-enforcement-layers.md) | Scope enforcement in layers | Accepted; network layer not implemented |
| [0004](0004-defer-ai-and-vpn.md) | Defer AI and VPN until the manual lane is proven | Partially superseded by 0007 |
| [0005](0005-temporary-codename.md) | Keep "HAIBOX" as a temporary codename | Accepted |
| [0006](0006-direct-docker-on-fedora.md) | Run directly on Fedora; KVM is optional | Accepted |
| [0007](0007-vpn-management-scope.md) | VPN management is in scope; AI remains deferred | Accepted |
| [0008](0008-engagement-network-isolation-profile.md) | Isolated gateway mode for engagement networks | Accepted; decision 3 superseded by 0009 |
| [0009](0009-remove-legacy-internal-profile.md) | Remove the legacy internal network profile | Accepted |
| [0010](0010-scoped-connectivity-profile.md) | Scoped connectivity profile for authorized external targets | Proposed; superseded by 0012 |
| [0011](0011-gui-session-in-existing-runner.md) | Optional GUI sessions in the existing engagement runner | Proposed; prototype only |
| [0012](0012-scoped-network-enforcement.md) | Scoped network enforcement: host boundary | Accepted; implemented in M2 |
| [0013](0013-scope-lifecycle-command-log-and-action-classes.md) | Scope lifecycle, command log, and action classes | Accepted; unit-verified |
| [0014](0014-transcripts-findings-and-retention.md) | Transcripts, findings, usage, and retention | Accepted; unit-verified |
| [0015](0015-image-inventory-and-delta-scan.md) | Image inventory and the scheduled delta scan gate | Accepted; unit-verified |
| [0016](0016-vault-identity-sink-and-scoped-egress.md) | Vault identity, off-VM sink, workspace quotas, scoped egress | Accepted; vault/sink/egress implemented in M2; workspace quota refused as a release blocker |
| [0017](0017-window-enforcement-in-the-matcher.md) | Enforce the scope window in the matcher, not only in runner gates | Accepted; implemented and unit-verified |
| [0018](0018-verified-vpn-gate.md) | A verified VPN tunnel gates runner start, not `vpn up` | Accepted; implemented and unit-verified |
| [0019](0019-host-custom-tools.md) | Host-managed custom tools for runners, scoped per profile | Accepted; real-Docker verified |
| [0020](0020-restricted-ai-broker.md) | The AI broker enforces a policy ceiling, never a Docker socket | Accepted; enforcement core and socket implemented |
| [0021](0021-collaborating-ai-worker-lane.md) | A collaborating AI worker lane inside one engagement | Proposed; design only |

An ADR is required for any change that weakens a security invariant listed in
`SECURITY.md`. Supersede an ADR with a new record; do not edit history.
