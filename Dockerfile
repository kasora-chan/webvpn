FROM golang:1.25-bookworm AS go-builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY *.go ./
RUN CGO_ENABLED=1 go build -ldflags="-s -w" -o /out/webvpn .

FROM node:22-bookworm-slim AS webrdp-builder

WORKDIR /webrdp
COPY webrdp/package.json webrdp/package-lock.json ./
COPY webrdp/patches ./patches
RUN npm ci

COPY webrdp/ ./
RUN npm run build && npm prune --omit=dev

FROM node:22-bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates tzdata && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

ENV PORT=8787 \
    PASSWORD="" \
    DATA=/app/data \
    RESOURCE=/app/resource

COPY --from=go-builder /out/webvpn /usr/local/bin/webvpn
COPY static /app/resource/static
COPY templates /app/resource/templates
COPY --from=webrdp-builder /webrdp/app.js /app/resource/webrdp/app.js
COPY --from=webrdp-builder /webrdp/package.json /webrdp/package-lock.json /app/resource/webrdp/
COPY --from=webrdp-builder /webrdp/lib /app/resource/webrdp/lib
COPY --from=webrdp-builder /webrdp/socket /app/resource/webrdp/socket
COPY --from=webrdp-builder /webrdp/client /app/resource/webrdp/client
COPY --from=webrdp-builder /webrdp/patches /app/resource/webrdp/patches
COPY --from=webrdp-builder /webrdp/node_modules /app/resource/webrdp/node_modules

RUN mkdir -p /app/data && chmod 755 /app/data

VOLUME ["/app/data"]
EXPOSE 8787

CMD ["/usr/local/bin/webvpn"]
