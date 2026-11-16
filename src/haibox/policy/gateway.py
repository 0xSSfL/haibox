"""The ruleset the scoped policy gateway applies in its own namespace.

The gateway is the only route a scoped runner has, so this ruleset is the
enforcement point of ADR-0003 layer 4: it forwards only the destinations,
protocols and ports that the engagement scope authorizes, and drops everything
else, including the egress subnet, the host's protected ranges and anything
the scope excludes.

The ruleset is generated on the host from the same scope data the advisory
matcher uses (``haibox.policy.scope_rules``) and handed to the gateway as a
read-only file.
"""

from __future__ import annotations

from dataclasses import dataclass

from haibox.models import Scope
from haibox.policy.scope_rules import AddressRule, ScopeNetworkRules, network_rules

__all__ = ["ScopedGatewayPolicy"]

# Addresses that are never forwarded, whatever the scope says.
_PROTECTED_V4 = ("127.0.0.0/8", "169.254.0.0/16")
_PROTECTED_V6 = ("::1/128", "fe80::/10")

_TABLE = "haibox-scope"


@dataclass(frozen=True)
class ScopedGatewayPolicy:
    """Generate the nftables ruleset for one scoped engagement gateway.

    Parameters
    ----------
    scope:
        The engagement scope.
    runner_subnet:
        The subnet of the runner network.  Traffic inside it is the
        engagement's own traffic and is never masqueraded or forwarded.
    egress_subnet:
        The subnet of the egress network.  The gateway must never forward to
        it: that network carries other tenants.
    engagement_id:
        The engagement identifier, used in the rule comments.
    """

    scope: Scope
    runner_subnet: str
    egress_subnet: str
    engagement_id: str

    def rules(self) -> ScopeNetworkRules:
        """Return the enforceable rules for this scope.

        Hostname entries are rejected: the gateway cannot enforce a name, and
        the runner would be able to reach whatever address it resolves to.
        """

        return network_rules(self.scope, reject_hostnames=True)

    # ---------------------------------------------------------------- public

    def generate_ruleset(self) -> str:
        """Return the complete ruleset for ``nft -f -`` inside the gateway."""

        rules = self.rules()
        lines: list[str] = []
        lines.append(f"# HAIBOX scoped gateway policy - {self.engagement_id}")
        lines.append(f"add table inet {_TABLE}")
        lines.append(f"flush table inet {_TABLE}")
        lines.append(f"table inet {_TABLE} {{")
        lines.append("")
        lines.append("    chain forward {")
        lines.append("        type filter hook forward priority 0; policy drop;")
        lines.append("")
        lines.append("        # Replies to the engagement's own connections.")
        lines.append(
            f"        ct state established,related ip daddr {self.runner_subnet}"
            ' accept comment "reply-to-runner"'
        )
        lines.append("        # There is no blanket established accept: a flow to a")
        lines.append("        # destination that was revoked stops matching an accept")
        lines.append("        # rule and is dropped.")
        lines.append("")
        lines.append("        # Never forward into the egress network itself.")
        if self.egress_subnet:
            lines.append(f'        ip daddr {self.egress_subnet} drop comment "egress-subnet"')
            lines.append(f'        ip6 daddr {self.egress_subnet} drop comment "egress-subnet"')
            lines.append("")
        lines.append("        # Protected ranges - always drop.")
        for cidr in _PROTECTED_V4:
            lines.append(f'        ip daddr {cidr} drop comment "protected"')
        for cidr in _PROTECTED_V6:
            lines.append(f'        ip6 daddr {cidr} drop comment "protected"')
        lines.append("")
        lines.append("        # Scope exclusions - drop before the allowlist.")
        for rule in rules.excluded:
            lines.extend(f"        {line}" for line in self._drop_lines(rule))
        if rules.excluded:
            lines.append("")
        lines.append("        # Scope allowlist - accept.")
        for line in self._accept_lines(rules):
            lines.append(f"        {line}")
        lines.append("")
        lines.append("        # Default: drop (chain policy).")
        lines.append("    }")
        lines.append("")
        lines.append("    chain input {")
        lines.append("        type filter hook input priority 0; policy drop;")
        lines.append("")
        lines.append("        # The gateway exposes no service to the runner.")
        lines.append("        ct state established,related accept")
        lines.append("    }")
        lines.append("}")
        lines.append("")
        return "\n".join(lines)

    # --------------------------------------------------------------- helpers

    @staticmethod
    def _drop_lines(rule: AddressRule) -> list[str]:
        family = "ip" if rule.family == "ip" else "ip6"
        if rule.port is not None:
            return [
                f'{family} daddr {rule.value} tcp dport {rule.port} drop comment "excluded"',
                f'{family} daddr {rule.value} udp dport {rule.port} drop comment "excluded"',
            ]
        return [f'{family} daddr {rule.value} drop comment "excluded"']

    @staticmethod
    def _accept_lines(rules: ScopeNetworkRules) -> list[str]:
        """Build the accept rules for the allowed destinations.

        A rule with an explicit port accepts that port only.  Otherwise the
        scope's port list applies; when the scope names no ports, any TCP or
        UDP port is accepted for that destination, plus ICMP echo.
        """

        lines: list[str] = []
        for rule in rules.allowed:
            family = "ip" if rule.family == "ip" else "ip6"
            if rule.port is not None:
                lines.append(
                    f"{family} daddr {rule.value} tcp dport {rule.port}"
                    f' accept comment "allowed:{rule.port}/tcp"'
                )
                lines.append(
                    f"{family} daddr {rule.value} udp dport {rule.port}"
                    f' accept comment "allowed:{rule.port}/udp"'
                )
                continue
            if rules.allowed_ports:
                for port in rules.allowed_ports:
                    lines.append(
                        f"{family} daddr {rule.value} tcp dport {port}"
                        f' accept comment "allowed:{port}/tcp"'
                    )
                    lines.append(
                        f"{family} daddr {rule.value} udp dport {port}"
                        f' accept comment "allowed:{port}/udp"'
                    )
                continue
            lines.append(f'{family} daddr {rule.value} tcp accept comment "allowed:tcp"')
            lines.append(f'{family} daddr {rule.value} udp accept comment "allowed:udp"')
            lines.append(
                f'{family} daddr {rule.value} icmp type echo-request accept comment "allowed:icmp"'
            )
        return lines
