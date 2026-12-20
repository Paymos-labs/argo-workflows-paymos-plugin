# syntax=docker/dockerfile:1

FROM golang:1.23-bookworm AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY pkg ./pkg

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/paymos-executor-plugin ./cmd/paymos-executor-plugin

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/paymos-executor-plugin /paymos-executor-plugin

EXPOSE 4355
USER nonroot:nonroot

ENTRYPOINT ["/paymos-executor-plugin"]
