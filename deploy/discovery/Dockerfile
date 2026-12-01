FROM rust:1.85-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release -p nexus-cli --bin nexus

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/nexus /usr/local/bin/nexus
EXPOSE 8080
ENTRYPOINT ["nexus", "discovery", "serve"]
CMD ["--listen", "0.0.0.0:8080", "--mode", "self-hosted"]
