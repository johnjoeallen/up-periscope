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
COPY scripts/ci-check.sh /usr/local/bin/ci-check.sh
USER ci
ENV CARGO_HOME=/home/ci/.cargo
RUN ci-check.sh

FROM builder AS build
RUN cargo build --release --locked -p periscope

FROM debian:bookworm-slim
# Ignition's build passes these in; the binary shows them on its status page.
ARG VERSION=dev
ARG GIT_SHA=unknown
ARG CHANNEL=local
ENV VERSION=$VERSION GIT_SHA=$GIT_SHA CHANNEL=$CHANNEL
COPY --from=build /src/target/release/periscope /usr/local/bin/periscope
EXPOSE 8080
ENTRYPOINT ["periscope"]
CMD ["serve"]
