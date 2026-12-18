ARG K6_VERSION=2.4.0
ARG K6_COMMIT=dd9395906d48437a8d7ab53e309afa47ad8d67e0

# Release marker retained so Dependabot continues to surface upstream k6 image
# updates. The runtime binary is rebuilt below so security-qualified Go module
# overrides can be applied without losing exact upstream release provenance.
FROM grafana/k6:2.4.0@sha256:d41bb79cd8de5a7ad619b53570e3712633e8bff0937010a5c6c57a4747e7a276 AS upstream-release

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS builder
ARG K6_VERSION
ARG K6_COMMIT
ARG TARGETOS
ARG TARGETARCH
# Never replace the digest-pinned build toolchain through automatic downloads.
ENV GOTOOLCHAIN=local

WORKDIR /src/k6
RUN apk add --no-cache git=~2
RUN git init . \
    && git remote add origin https://github.com/grafana/k6.git \
    && git fetch --depth=1 origin "refs/tags/v${K6_VERSION}:refs/tags/v${K6_VERSION}" \
    && git checkout --detach "v${K6_VERSION}" \
    && test "$(git rev-parse HEAD)" = "${K6_COMMIT}"

# Emergency compiled-dependency security overrides live in a deliberately
# minimal repository-owned Go module. Each allowlisted version is applied to
# the ephemeral upstream checkout, verified after Go's module selection, and
# Complete the graph and checksums (including newly imported transitive modules)
# before re-verifying exact overrides, checking module integrity, and vendoring.
# Compilation is vendor-only; the k6 release tag/commit remain unchanged.
COPY docker/security-overrides/go.mod /tmp/k6-security-overrides.mod
RUN awk ' \
      $1 == "require" && NF == 3 { print $2, $3; next } \
      $1 == "require" && $2 == "(" { in_require = 1; next } \
      in_require && $1 == ")" { in_require = 0; next } \
      in_require && NF == 2 { print $1, $2 } \
    ' /tmp/k6-security-overrides.mod > /tmp/k6-security-overrides.txt \
    && test "$(wc -l < /tmp/k6-security-overrides.txt)" -eq 3 \
    && while read -r MODULE VERSION; do \
         case "${MODULE}" in \
           golang.org/x/crypto|golang.org/x/net|google.golang.org/grpc) GOFLAGS=-mod=mod go get "${MODULE}@${VERSION}" ;; \
           *) echo "unsupported security override: ${MODULE}" >&2; exit 1 ;; \
         esac; \
       done < /tmp/k6-security-overrides.txt \
    && GOFLAGS=-mod=mod go mod tidy \
    && while read -r MODULE VERSION; do \
         test "$(GOFLAGS=-mod=readonly go list -m -f '{{.Version}}' "${MODULE}")" = "${VERSION}"; \
       done < /tmp/k6-security-overrides.txt \
    && go mod verify \
    && go mod vendor \
    && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
       go build -mod=vendor -trimpath -o /out/k6

FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS runtime
ARG K6_VERSION
ARG K6_COMMIT

# The base is still digest pinned. Trivy evidence requires five narrowly scoped
# signed Alpine package security floors. No floating apk upgrade operation;
# every package target is independently constrained and provenance-verified.
RUN set -eux; \
    apk add --no-cache --upgrade \
        'busybox>=1.37.0-r32' \
        'busybox-binsh>=1.37.0-r32' \
        'ssl_client>=1.37.0-r32' \
        'libcrypto3>=3.5.10-r0' \
        'libssl3>=3.5.10-r0'

# The trust store is copied from the digest-pinned builder stage rather than
# installing a separate floating ca-certificates package in the runtime stage.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN adduser -D -u 12345 -g 12345 k6

LABEL org.opencontainers.image.source="https://github.com/grafana/k6" \
      org.opencontainers.image.version="${K6_VERSION}" \
      org.opencontainers.image.revision="${K6_COMMIT}"

WORKDIR /src
COPY --from=builder /out/k6 /usr/bin/k6
COPY --chown=12345:12345 lib /src/lib
COPY --chown=12345:12345 tests /src/tests
RUN mkdir -p /src/reports && chown -R 12345:12345 /src

USER 12345
ENTRYPOINT ["k6"]

# Image startup is deliberately non-traffic-generating. A caller must select
# `run` explicitly and provide K6_BASE_URL before any scenario can send traffic.
CMD ["version"]
