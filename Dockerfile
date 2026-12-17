# syntax=docker/dockerfile:1

# build stage: only the modules the binary needs are downloaded, test deps are not
FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY . .
ARG REVISION=unknown
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.revision=${REVISION}" -o /proberotator ./cmd/proberotator

# lego v5 release binary, checked against the release checksums
FROM alpine:3.21 AS lego
ARG LEGO_VERSION=5.10.3
ARG TARGETARCH=amd64
RUN apk add --no-cache curl && cd /tmp && \
    curl -fsSL -o lego.tgz "https://github.com/go-acme/lego/releases/download/v${LEGO_VERSION}/lego_v${LEGO_VERSION}_linux_${TARGETARCH}.tar.gz" && \
    curl -fsSL -o sums.txt "https://github.com/go-acme/lego/releases/download/v${LEGO_VERSION}/lego_${LEGO_VERSION}_checksums.txt" && \
    grep " lego_v${LEGO_VERSION}_linux_${TARGETARCH}.tar.gz\$" sums.txt | sed 's/  .*/  lego.tgz/' | sha256sum -c - && \
    tar -xzf lego.tgz -C /usr/local/bin lego

# run stage: proberotator and lego; sh stays for lego exec provider scripts
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && adduser -D -u 1000 proberotator && \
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
