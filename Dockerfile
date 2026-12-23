FROM --platform=$BUILDPLATFORM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY *.go reconcile.py ./
RUN go test -mod=readonly .
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -buildvcs=false -trimpath -mod=readonly -ldflags="-s -w" -o /out/cannlab .

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
LABEL org.opencontainers.image.source="https://github.com/platelett/cannlab" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.title="CANNLab Gateway" \
      org.opencontainers.image.version="3.0.0"
RUN apk add --no-cache openssh-client ca-certificates && addgroup -g 1000 lab && adduser -D -u 1000 -G lab lab \
    && mkdir /trust /auth && chown lab:lab /trust /auth && chmod 700 /trust /auth
COPY --from=build --chmod=0555 /out/cannlab /usr/local/bin/cannlab
COPY LICENSE LICENSE.* /usr/share/licenses/cannlab/
ENV HOME=/home/lab
USER 1000:1000
WORKDIR /home/lab
EXPOSE 8080
CMD ["cannlab","api","serve"]
