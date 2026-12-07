FROM rust:1-alpine AS build
RUN apk add --no-cache build-base ca-certificates
WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
COPY config.example.json ./
ENV RUSTFLAGS="-C target-feature=+crt-static"
RUN target=$(rustc -vV | sed -n 's/^host: //p') \
    && if [ ! -f Cargo.lock ]; then cargo generate-lockfile; fi \
    && cargo build --locked --release --target "$target" \
    && binary="target/$target/release/nwafu-cas-bridge" \
    && ! readelf -l "$binary" | grep -q INTERP \
    && ! readelf -d "$binary" | grep -q NEEDED \
    && install -m 0755 "$binary" /usr/local/bin/nwafu-cas-bridge \
    && mkdir -p /runtime/var/lib/cas-bridge \
    && chown 65532:65532 /runtime/var/lib/cas-bridge

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /usr/local/bin/nwafu-cas-bridge /usr/local/bin/nwafu-cas-bridge
COPY --from=build --chown=65532:65532 /runtime/var/lib/cas-bridge /var/lib/cas-bridge
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/nwafu-cas-bridge"]
