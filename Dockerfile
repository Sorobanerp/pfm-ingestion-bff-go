# ============================================================================
# Stage 1: Build Stage (Golang Cross-Compile for Target Platform Arm64)
# ============================================================================
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS builder
ARG TARGETOS=linux
ARG TARGETARCH=arm64
WORKDIR /workspace

COPY go.mod go.sum* ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /workspace/bin/pfm-ingestion-bff-go ./cmd/server

# ============================================================================
# Stage 2: Runtime Stage (Google Distroless Static Debian 12 Non-Root)
# ============================================================================
FROM --platform=$TARGETPLATFORM gcr.io/distroless/static-debian12:nonroot
WORKDIR /

COPY --from=builder /workspace/bin/pfm-ingestion-bff-go /pfm-ingestion-bff-go

EXPOSE 18100
USER nonroot:nonroot

ENTRYPOINT ["/pfm-ingestion-bff-go"]
