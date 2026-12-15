# Multi-stage build of the single `periscope` binary.
#   docker build --target check .   # fmt + clippy + tests (used by CI)
#   docker build .                  # runtime image (what Ignition deploys)
# Every app is deployed listening on 8080 (also handed over as $PORT).
FROM rust:1.93-slim AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

FROM builder AS check
# git: the git crate's tests drive the git CLI. postgresql: the store tests
# run against a throwaway cluster, which cannot run as root.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git postgresql \
 && rm -rf /var/lib/apt/lists/* \
 && rustup component add rustfmt clippy \
 && useradd --create-home ci && chown -R ci /src
# The pinned tool versions must agree across tools.env, this file and the code.
COPY scripts/tools.env scripts/tools.env
COPY Dockerfile Dockerfile
COPY scripts/ci-check.sh /usr/local/bin/ci-check.sh
USER ci
ENV CARGO_HOME=/home/ci/.cargo
RUN ci-check.sh

FROM builder AS build
RUN cargo build --release --locked -p periscope

# Real-tool verification of the engine wrappers (needs network):
#   docker build --target engines .
FROM debian:trixie-slim AS engines
ARG GITLEAKS_VERSION=8.24.2
ARG GITLEAKS_SHA256=fa0500f6b7e41d28791ebc680f5dd9899cd42b58629218a5f041efa899151a8e
ARG RUFF_VERSION=0.17.7
RUN apt-get update \
 && apt-get install -y --no-install-recommends git shellcheck python3 python3-pip curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir --break-system-packages "ruff==${RUFF_VERSION}" \
 && curl -fsSL -o /tmp/gl.tgz "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
 && echo "${GITLEAKS_SHA256}  /tmp/gl.tgz" | sha256sum -c - \
 && tar -xzf /tmp/gl.tgz -C /usr/local/bin gitleaks \
 && rm /tmp/gl.tgz
COPY --from=build /src/target/release/periscope /usr/local/bin/periscope
COPY scripts/verify-engines.sh /usr/local/bin/verify-engines.sh
RUN verify-engines.sh

FROM debian:trixie-slim
# Ignition's build passes these in; the binary shows them on its status page.
ARG VERSION=dev
ARG GIT_SHA=unknown
ARG CHANNEL=local
ENV VERSION=$VERSION GIT_SHA=$GIT_SHA CHANNEL=$CHANNEL
COPY --from=build /src/target/release/periscope /usr/local/bin/periscope
EXPOSE 8080
ENTRYPOINT ["periscope"]
CMD ["serve"]
