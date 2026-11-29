# HAIBOX trusted VPN gateway image.
#
# Build from the repository root:
#   uv run haibox image build vpn-gateway
#
# This image is intentionally separate from the engagement runner images. It
# carries only the tunnel clients and the shell needed by the runtime command;
# it is never used as a pentest runner. The runtime starts the tunnel as uid 0
# with NET_ADMIN and /dev/net/tun through `--entrypoint /bin/sh -c`, so the
# image itself stays minimal and does not bake in a tunnel configuration.

ARG DEBIAN_IMAGE=debian:13-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
ARG DEBIAN_SNAPSHOT=20261108T000000Z

FROM ${DEBIAN_IMAGE}

ARG DEBIAN_SNAPSHOT

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin

# The slim base has no CA bundle yet, so the snapshot is fetched over HTTP.
# apt verifies the signed InRelease metadata before installing anything.
RUN set -eux; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*; \
    printf '%s\n' \
        "deb [check-valid-until=no] http://snapshot-cloudflare.debian.org/archive/debian/${DEBIAN_SNAPSHOT}/ trixie main" \
        "deb [check-valid-until=no] http://snapshot-cloudflare.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}/ trixie-security main" \
        > /etc/apt/sources.list; \
    apt-get -o Acquire::Retries=5 update; \
    apt-get -o Acquire::Retries=5 upgrade -y --no-install-recommends \
        -o Dpkg::Options::=--force-confold; \
    apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        ca-certificates \
        iproute2 \
        openvpn \
        wget \
        wireguard-tools; \
    rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    groupadd --gid 1000 haibox; \
    useradd --uid 1000 --gid 1000 --create-home --shell /bin/sh haibox; \
    install -d -o haibox -g haibox /workspace

LABEL org.opencontainers.image.title="HAIBOX VPN Gateway" \
      org.opencontainers.image.description="Trusted OpenVPN and WireGuard gateway for HAIBOX engagements" \
      org.opencontainers.image.version="0.1.0" \
      org.opencontainers.image.licenses="MIT" \
      haibox.image.name="vpn-gateway" \
      haibox.image.version="0.1.0"

USER haibox
WORKDIR /workspace
ENTRYPOINT ["/bin/sh"]
