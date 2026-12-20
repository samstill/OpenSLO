# syntax=docker/dockerfile:1

FROM rust:slim-bookworm AS builder
WORKDIR /app

# Cache dependencies separately from application code.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src target/release/openslo target/release/deps/openslo*

COPY src ./src
RUN touch src/*.rs \
    && rm -rf target/release/openslo target/release/deps/openslo* target/release/.fingerprint/openslo-* \
    && cargo build --release --locked \
    && test "$(stat -c%s target/release/openslo)" -gt 1000000

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 1001 openslo \
    && useradd -u 1001 -g 1001 -r -s /usr/sbin/nologin openslo \
    && mkdir -p /data /config \
    && chown -R openslo:openslo /data

COPY --from=builder /app/target/release/openslo /usr/local/bin/openslo

USER 1001:1001
ENV CONFIG_PATH=/config/config.toml \
    RUST_LOG=info

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/openslo", "--healthcheck", "http://127.0.0.1:8080/_sso/health"]

ENTRYPOINT ["/usr/local/bin/openslo"]
