"""Lifecycle helpers for the scope-enforcing egress proxy.

The proxy reads the scope file once, at container start.  The scope file is
mounted as a single file, and a scope edit replaces that file atomically, so
the running container keeps the *old* inode and therefore the old policy until
it is restarted.  A tightened scope would otherwise stay unenforced for as
long as the proxy ran, and connections opened under the old policy would stay
open.

The rule this module implements is therefore:

* after a scope change, a running proxy is restarted so it reloads the new
  scope file, and every proxied connection is dropped;
* after archiving or destroying an engagement, the proxy (and the runner) are
  stopped so the engagement cannot keep scanning;
* a restart that does not leave the proxy running is a failure, not a silent
  downgrade: the caller reports it and the runner has no egress.

A restarted container always re-resolves the bind mount from the host path,
so it can never regain an older file: the only scope it can load is the one
currently on disk.
"""

from __future__ import annotations

from haibox.errors import ContainerError
from haibox.models import Engagement
from haibox.paths import Paths
from haibox.runtime.base import ContainerRuntime
from haibox.runtime.egress_spec import EgressProxySpec


def egress_proxy_spec(engagement: Engagement, paths: Paths) -> EgressProxySpec | None:
    """The proxy specification of an engagement, when it has a proxy."""

    if not engagement.runtime.egress_proxy:
        return None
    return EgressProxySpec.from_engagement(engagement, paths)


def refresh_egress_proxy(
    engagement: Engagement,
    paths: Paths,
    runtime: ContainerRuntime,
) -> EgressProxySpec | None:
    """Restart a running proxy so it reloads the scope file.

    Returns the specification when a container was restarted, ``None`` when
    the engagement has no proxy or the proxy does not exist yet.  Raises when
    the restart leaves the container stopped: a proxy that cannot reload the
    new policy must not keep serving the old one, and the operator has to see
    the failure.
    """

    spec = egress_proxy_spec(engagement, paths)
    if spec is None:
        return None
    info = runtime.inspect_container_optional(spec.name)
    if info is None or not info.running:
        # A proxy that is not running has no stale policy to reload; a scope
        # edit must not silently start an egress path an operator stopped.
        return None
    runtime.restart_container(spec.name)
    info = runtime.inspect_container(spec.name)
    if not info.running:
        raise ContainerError(
            f"egress proxy {spec.name!r} did not come back after the scope change; "
            "the runner has no egress until it is fixed"
        )
    return spec


def stop_egress_proxy(
    engagement: Engagement,
    paths: Paths,
    runtime: ContainerRuntime,
) -> EgressProxySpec | None:
    """Stop the proxy without removing it, terminating its connections."""

    spec = egress_proxy_spec(engagement, paths)
    if spec is None:
        return None
    info = runtime.inspect_container_optional(spec.name)
    if info is None or not info.running:
        return None
    runtime.stop_container(spec.name)
    return spec


__all__ = ["egress_proxy_spec", "refresh_egress_proxy", "stop_egress_proxy"]
