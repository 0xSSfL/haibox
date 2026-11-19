"""The egress proxy container entrypoint.

The module is imported inside the proxy container, which runs the smallest
catalog image: it has Python and the standard library, nothing else.  So the
imports here stay inside the standard library, the platform error types, and
the dependency-free matcher.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import os
import sys
from pathlib import Path

from haibox.egress import (
    EgressPolicy,
    EgressProxy,
    blocked_networks_for_container,
    gateway_addresses,
    resolve_bind_address,
)
from haibox.errors import ScopeError

DEFAULT_PORT = 3129
DEFAULT_SCOPE = "/etc/haibox/scope.json"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="haibox-egress", description=__doc__)
    parser.add_argument(
        "--scope-file",
        default=os.environ.get("HAIBOX_EGRESS_SCOPE", DEFAULT_SCOPE),
        help="The scope file the proxy enforces.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("HAIBOX_EGRESS_PORT", DEFAULT_PORT)),
        help="The port the proxy listens on.",
    )
    parser.add_argument(
        "--bind",
        default=resolve_bind_address(),
        help="The address the proxy binds to.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Serve the proxy until the container is stopped."""

    args = _parser().parse_args(argv)
    try:
        # The Docker host is the default gateway of the egress segment.  It is
        # blocked as a single-host network even if the scope names it, so the
        # proxy is not a path to host services.
        policy = EgressPolicy.from_file(
            Path(args.scope_file),
            blocked_networks=blocked_networks_for_container(gateway_addresses()),
        )
    except ScopeError as exc:
        print(f"haibox-egress: {exc}", file=sys.stderr)
        return 1
    proxy = EgressProxy(policy, host=args.bind, port=args.port)
    with contextlib.suppress(KeyboardInterrupt):  # pragma: no cover
        asyncio.run(proxy.serve_forever())
    return 0


if __name__ == "__main__":  # pragma: no cover - container entrypoint
    raise SystemExit(main())
