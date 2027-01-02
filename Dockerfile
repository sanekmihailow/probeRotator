# syntax=docker/dockerfile:1

# build stage: only the modules the binary needs are downloaded, test deps are not. It runs on
# the build machine and cross compiles, so an arm64 image needs no emulated compiler
FROM --platform=$BUILDPLATFORM golang:1.27-bookworm AS build
WORKDIR /src
COPY . .
ARG REVISION=unknown
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.revision=${REVISION}" -o /proberotator ./cmd/proberotator

# lego v5 release binary, checked against the release checksums
FROM --platform=$BUILDPLATFORM alpine:3.22 AS lego
ARG LEGO_VERSION=5.10.3
# no default here: it would win over the platform of the build and put an amd64 lego into arm64
ARG TARGETARCH
RUN apk add --no-cache curl && cd /tmp && \
    curl -fsSL -o lego.tgz "https://github.com/go-acme/lego/releases/download/v${LEGO_VERSION}/lego_v${LEGO_VERSION}_linux_${TARGETARCH}.tar.gz" && \
    curl -fsSL -o sums.txt "https://github.com/go-acme/lego/releases/download/v${LEGO_VERSION}/lego_${LEGO_VERSION}_checksums.txt" && \
    grep " lego_v${LEGO_VERSION}_linux_${TARGETARCH}.tar.gz\$" sums.txt | sed 's/  .*/  lego.tgz/' | sha256sum -c - && \
    tar -xzf lego.tgz -C /usr/local/bin lego

# run stage: proberotator and lego; sh stays for lego exec provider scripts. The base image is
# rebuilt rarely, apk upgrade brings the security fixes released since then
FROM alpine:3.22
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates tzdata && adduser -D -u 1000 proberotator && \
    mkdir -p /data /etc/proberotator && chown proberotator /data
COPY --from=lego /usr/local/bin/lego /usr/local/bin/lego
COPY --from=build /proberotator /usr/local/bin/proberotator
USER proberotator
ENV PROBEROTATOR_CONFIG=/etc/proberotator/config.yml \
    PROBEROTATOR_STORAGE=/data \
    PROBEROTATOR_LEGO=/usr/local/bin/lego
VOLUME /data
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/proberotator"]
CMD ["daemon"]
