# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright the Karst contributors.
#
# The aven image scripts/kind-aven-verify.sh loads into its kind cluster.
#
# Not deploy/images/karstd.Dockerfile: that image builds karstd from source
# inside Docker (several minutes uncached) and ships without the `karst` CLI,
# which this test needs to read `karst aven status` from inside the pod. This
# one copies binaries the runner already built. Same entrypoint, same
# nftables dependency, same "no /run/karst baked in" rule as the release image
# (see that file for why), so the pod the driver launches behaves the same.
#
# ubuntu:24.04 rather than the release image's debian:bookworm-slim because the
# binaries are built on an ubuntu-24.04 runner, against its newer glibc.
FROM ubuntu:24.04
RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates nftables iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/karst
COPY karstd karst /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/karstd"]
CMD ["--config", "/etc/karst/karstd.toml"]
