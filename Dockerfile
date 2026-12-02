FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY migrations migrations
COPY src src
# shortcut: no separate dependency layer, every build recompiles deps (~2 min); add cargo-chef if builds get slow.
RUN cargo build --release --locked

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /src/target/release/gh-webhook-proxy /gh-webhook-proxy
EXPOSE 8080 8081
HEALTHCHECK --interval=30s --timeout=5s CMD ["/gh-webhook-proxy", "--healthcheck"]
ENTRYPOINT ["/gh-webhook-proxy"]
