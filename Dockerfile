# Multi-stage build of the single `periscope` binary.
#   docker build --target check .   # fmt + clippy + tests (used by CI)
#   docker build .                  # runtime image (what Ignition deploys)
# Every app is deployed listening on 8080 (also handed over as $PORT).
FROM rust:1.93-slim AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

FROM builder AS check
# The git crate's tests drive the git CLI.
RUN apt-get update && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/*
RUN rustup component add rustfmt clippy \
 && cargo fmt --all --check \
 && cargo clippy --workspace --all-targets --locked -- -D warnings \
 && cargo test --workspace --locked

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
