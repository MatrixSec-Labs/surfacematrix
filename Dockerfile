# syntax=docker/dockerfile:1
# SPDX-License-Identifier: Apache-2.0
#
# SurfaceMatrix container image: the scanner plus the ProjectDiscovery engines
# it orchestrates.
#
# The engines are pinned by version and installed at build time. A scan
# degrades gracefully when one is missing, so a slimmer image is a supported
# choice: build with --build-arg WITH_ENGINES=false to get the binary alone,
# and expect every discovery stage to report skipped-missing-binary.

FROM golang:1.23-alpine AS builder

WORKDIR /src

ARG VERSION=dev

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags "-s -w" \
    -o /out/surfacematrix \
    ./cmd/surfacematrix

# Engines are built in their own stage so a failure here is legible, so the
# scanner image is not rebuilt every time an engine version changes, and so
# their toolchain is independent of ours: the engines already require newer Go
# than this module targets, and following them would drag the whole build
# forward for no reason.
FROM golang:1.26-alpine AS engines

ARG WITH_ENGINES=true

# naabu links against libpcap; the others are pure Go.
RUN apk add --no-cache git build-base libpcap-dev

ARG SUBFINDER_VERSION=v2.14.0
ARG DNSX_VERSION=v1.3.0
ARG NAABU_VERSION=v2.6.1
ARG HTTPX_VERSION=v1.10.0
ARG NUCLEI_VERSION=v3.11.0

RUN mkdir -p /out && if [ "${WITH_ENGINES}" = "true" ]; then \
      GOBIN=/out go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION} && \
      GOBIN=/out go install github.com/projectdiscovery/dnsx/cmd/dnsx@${DNSX_VERSION} && \
      GOBIN=/out go install github.com/projectdiscovery/httpx/cmd/httpx@${HTTPX_VERSION} && \
      GOBIN=/out go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@${NUCLEI_VERSION} && \
      CGO_ENABLED=1 GOBIN=/out go install github.com/projectdiscovery/naabu/v2/cmd/naabu@${NAABU_VERSION} ; \
    fi

FROM alpine:3.20

# libpcap for naabu, ca-certificates for the engines' HTTPS calls, and nothing
# else: this image scans, it does not need a toolchain.
RUN apk add --no-cache ca-certificates libpcap \
    && adduser -D -u 65532 surfacematrix

COPY --from=builder /out/surfacematrix /usr/local/bin/surfacematrix
COPY --from=engines /out/ /usr/local/bin/

# The exploitability feed cache and any scan output live here, so a volume can
# outlive the container.
RUN mkdir -p /var/lib/surfacematrix \
    && chown surfacematrix:surfacematrix /var/lib/surfacematrix

USER surfacematrix
# HOME is set explicitly: nuclei stores its template directory and the config
# that points at it under HOME, and a build step without it writes them where
# nothing will look.
ENV HOME=/home/surfacematrix
ENV XDG_CACHE_HOME=/var/lib/surfacematrix
WORKDIR /var/lib/surfacematrix

# nuclei is useless without templates: it exits with "no templates provided
# for scan". They are fetched at build time rather than on first scan — a scan
# reaching out to GitHub for templates would make every scan depend on the
# internet and would quietly break the claim that `feeds update` is the only
# command that talks to the public network.
#
# Fetched here, as this user, rather than copied in from the build stage:
# nuclei records where its templates live in
# ~/.config/nuclei/.templates-config.json, so templates moved without that
# file are templates nuclei cannot find. The check is on that config rather
# than a directory path, because the install location is nuclei's to choose.
ARG WITH_ENGINES=true
RUN if [ "${WITH_ENGINES}" = "true" ]; then \
      nuclei -update-templates >/dev/null 2>&1; \
      test -s "${HOME}/.config/nuclei/.templates-config.json" ; \
    fi

ENTRYPOINT ["surfacematrix"]
CMD ["--help"]
