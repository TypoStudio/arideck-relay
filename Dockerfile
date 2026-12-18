# The relay program (`ari-relay`) as a container image: built for Linux inside the image, run from a
# small image without a shell, as a user that is not root. Config is read-only at
# /etc/ari-relay/config.json; the key, the state and the ACME files go in the /data volume, owner-only.
#
#   docker build -t ari-relay .
#
# A local trial with a test CA (Pebble) instead of Let's Encrypt: dev/compose.yaml, dev/up.sh.

FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY proto proto
COPY acme acme
COPY server server
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p ari-relay \
    && install -m 0755 target/release/ari-relay /ari-relay \
    && mkdir -m 0700 /data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /ari-relay /usr/local/bin/ari-relay
# Owned by the user the relay runs as, 0700: a new volume mounted here takes both.
COPY --from=build --chown=nonroot:nonroot /data /data
USER nonroot
VOLUME ["/data"]
EXPOSE 443
ENTRYPOINT ["/usr/local/bin/ari-relay"]
CMD ["run", "/etc/ari-relay/config.json"]
