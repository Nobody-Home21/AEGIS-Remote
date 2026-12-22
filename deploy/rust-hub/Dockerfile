# Engineering container for Rust-only AEGIS Hub. Pin and review base digests
# before an externally reachable deployment. CA private key is NEVER copied.
FROM rust:stable-bookworm AS build
WORKDIR /source
COPY . .
# Source snapshots omit independently reviewed Cargo.lock. For disposable
# engineering builds only, generate a development lockfile, then use it for
# every test and build stage. Do NOT publish this image as production-ready.
RUN if [ ! -f Cargo.lock ]; then echo 'UNREVIEWED DEVELOPMENT DEPENDENCY LOCKFILE'; cargo generate-lockfile; fi \
    && cargo test --locked -p aegis-hub --all-targets \
    && cargo clippy --locked -p aegis-hub --all-targets -- -D warnings \
    && cargo build --locked --release -p aegis-hub --bin aegis-hub --bin aegis-link

FROM debian:bookworm-slim
RUN useradd --system --uid 65532 --home /var/lib/aegis --shell /usr/sbin/nologin aegishub \
    && mkdir -p /var/lib/aegis /etc/aegis \
    && chown -R 65532:65532 /var/lib/aegis
COPY --from=build /source/target/release/aegis-hub /usr/local/bin/aegis-hub
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/aegis-hub"]
CMD ["serve", "-config", "/etc/aegis/server.json"]
