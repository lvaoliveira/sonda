# syntax=docker/dockerfile:1
# The sonda server image (ADR-0005): the server binary plus the built web
# app, on a distroless runtime with no shell, running as a non-root user.
# Base images are pinned by digest; Dependabot proposes updates.

# Node 22 LTS, as in CI's web job. Node 25+ no longer ships corepack, which
# installs the exact pnpm in package.json's packageManager field.
FROM node:22-trixie-slim@sha256:f0960f8dc047f358e3fb428f36ccba21732194fa5f0cac849f401e63e62fb9e6 AS web
WORKDIR /web
RUN corepack enable
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
# Honors pnpm-workspace.yaml's 14-day minimumReleaseAge, as in CI.
RUN --mount=type=cache,target=/root/.local/share/pnpm/store pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

FROM rust:1.100-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p sonda-server \
    && cp target/release/sonda-server /sonda-server

# The CLI as one static (musl) binary, for hosts without Rust:
# scripts/install-cli.sh builds this target. Not part of the server image.
FROM rust:1.100-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS cli-build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=sonda-cli-target \
    cargo build --release --locked -p sonda \
    && cp target/release/sonda /sonda

FROM scratch AS cli
COPY --from=cli-build /sonda /sonda

# The server image: the default target, so it stays last.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2
COPY --from=build /sonda-server /usr/local/bin/sonda-server
COPY --from=web /web/dist /usr/share/sonda/web
USER nonroot
# Inside the container the server must listen on all interfaces; compose.yaml
# publishes the port on the host's localhost only.
ENV SONDA_LISTEN=0.0.0.0:9000 \
    SONDA_WEB_DIR=/usr/share/sonda/web
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/sonda-server"]
