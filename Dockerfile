FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" -o /out/joinlint ./cmd/joinlint

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/dnoe/joinlint"
LABEL org.opencontainers.image.description="Zero-float cross-protocol webhook barrier validator, virtual-clock timeline simulator & MCP server."
LABEL io.modelcontextprotocol.server.name="io.github.dnoe/joinlint"
COPY --from=builder /out/joinlint /usr/local/bin/joinlint
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/joinlint", "mcp"]
