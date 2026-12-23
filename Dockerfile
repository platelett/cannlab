FROM rust:1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS builder
RUN apk add --no-cache build-base perl && rustup target add aarch64-unknown-linux-musl x86_64-unknown-linux-musl
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
RUN cargo build --locked --release -p cannlab-server && mkdir /runners && \
    cargo rustc --locked --release -p cannlab-runner --target aarch64-unknown-linux-musl -- -C linker=rust-lld && \
    cp target/aarch64-unknown-linux-musl/release/cannlab-runner /runners/arm64 && \
    cargo rustc --locked --release -p cannlab-runner --target x86_64-unknown-linux-musl -- -C linker=rust-lld && \
    cp target/x86_64-unknown-linux-musl/release/cannlab-runner /runners/amd64
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
LABEL org.opencontainers.image.source="https://github.com/platelett/cannlab" org.opencontainers.image.licenses="MIT" org.opencontainers.image.title="CANNLab Gateway" org.opencontainers.image.version="4.0.0"
RUN apk add --no-cache openssh-client ca-certificates && addgroup -g 1000 lab && adduser -D -u 1000 -G lab lab \
    && mkdir /trust /auth && chown lab:lab /trust /auth && chmod 700 /trust /auth
COPY --from=builder --chmod=0555 /src/target/release/cannlab-server /usr/local/bin/cannlab-server
COPY --from=builder --chmod=0555 /runners/ /opt/runners/
COPY LICENSE NOTICE.md /usr/share/licenses/cannlab/
ENV HOME=/home/lab
USER 1000:1000
WORKDIR /home/lab
EXPOSE 8080
CMD ["cannlab-server","api","serve"]
