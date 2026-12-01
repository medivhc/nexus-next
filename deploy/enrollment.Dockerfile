FROM rust:bookworm AS build
WORKDIR /source
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY vendor ./vendor
RUN cargo build --locked --release -p nexus-fabric-iroh --bin nexus-discovery

FROM debian:bookworm-slim
COPY --from=build /source/target/release/nexus-discovery /usr/local/bin/nexus-discovery
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/nexus-discovery"]
CMD ["--listen", "0.0.0.0:8080"]
