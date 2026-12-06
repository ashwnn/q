# q + pinned external tools, no Rust toolchain in the final image.
#   docker build -t q .
#   docker run --rm -v "$PWD/q.toml:/q/q.toml:ro" -v q-state:/q/state q
FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN cargo build --release --locked

FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /q
COPY run install.sh ./
COPY scripts scripts
COPY --from=build /src/target/release/q bin/q
RUN scripts/install-tools.sh && rm -rf bin/nuclei-templates/.github
VOLUME /q/state
ENTRYPOINT ["./run"]
