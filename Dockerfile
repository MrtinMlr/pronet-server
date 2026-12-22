FROM rust:1-slim AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
COPY openapi.yaml ./
RUN cargo build --release

FROM debian:bookworm-slim
RUN useradd -r -u 10001 pronet && mkdir -p /data && chown pronet /data
COPY --from=build /app/target/release/pronet-server /usr/local/bin/pronet-server
USER pronet
ENV DATABASE_URL=sqlite:///data/pronet.db BIND_ADDR=0.0.0.0:8080
EXPOSE 8080
VOLUME /data
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["pronet-server", "healthcheck"]
ENTRYPOINT ["pronet-server"]
