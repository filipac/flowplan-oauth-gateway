# syntax=docker/dockerfile:1
FROM rust:1.100-trixie AS build
WORKDIR /src
# Keep build artifacts inside the cache mount instead of .cargo/config.toml's shared build-dir.
ENV CARGO_BUILD_BUILD_DIR=/src/target
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
    && cp target/release/flowplan-oauth-gateway /usr/local/bin/flowplan-oauth-gateway

FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /app gateway
WORKDIR /app
COPY --from=build /usr/local/bin/flowplan-oauth-gateway /app/flowplan-oauth-gateway
RUN mkdir -p storage/app storage/logs && chown -R gateway:gateway storage
USER gateway
ENV APP_ENV=production \
    APP_DEBUG=false \
    LOG_CHANNEL=stderr \
    SERVER_HOST=0.0.0.0 \
    SERVER_PORT=8000
EXPOSE 8000
CMD ["sh", "-c", "./flowplan-oauth-gateway migrate --force && exec ./flowplan-oauth-gateway"]
