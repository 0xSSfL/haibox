# Independent HAIBOX Network Security image.
#
# Build from the repository root (the Core dependency is built first):
#   uv run haibox image build network-security
#
# The image adds packet capture, DNS, and host-discovery tooling to Core. It
# does not add a default route or change the engagement network profile.

ARG BASE_IMAGE=haibox/core:0.1.0

FROM ${BASE_IMAGE}

USER root

# knot-dnsutils is intentionally absent. It pulls liblmdb0 through libknot15,
# and liblmdb0 carries three CRITICAL Debian findings (CVE-2019-16224,
# CVE-2019-16225, CVE-2019-16227) plus CVE-2019-16226 and CVE-2019-16228,
# none of which has a fixed Debian version in trixie, sid, or forky. ldnsutils provides the same DNS query and
# zone-transfer capability (drill, ldns-read-zone) and depends only on libc6,
# libldns3t64, libpcap0.8t64, and libssl3t64. bind9-dnsutils is not a
# substitute: bind9-libs pulls both liblmdb0 and libxml2. The replacement and
# the trade-off are recorded in docs/image-validation.md.
RUN set -eux; \
    apt-get -o Acquire::Retries=5 update; \
    apt-get -o Acquire::Retries=5 install -y --no-install-recommends \
        arping \
        hping3 \
        iputils-ping \
        ldnsutils \
        masscan \
        netdiscover \
        socat \
        tcpdump \
        traceroute \
        whois; \
    rm -rf /var/lib/apt/lists/*

USER haibox
WORKDIR /workspace

LABEL org.opencontainers.image.title="HAIBOX Network Security" \
      org.opencontainers.image.description="Network discovery and capture toolkit for the HAIBOX platform" \
      org.opencontainers.image.version="0.1.0" \
      org.opencontainers.image.licenses="MIT" \
      haibox.image.name="network-security" \
      haibox.image.version="0.1.0"
