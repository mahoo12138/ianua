# syntax=docker/dockerfile:1
#
# 单二进制、纯 Go 静态编译镜像（CGO_ENABLED=0 + FROM scratch）。
# 若希望在本机 2 秒交叉编译打包，使用 ./build.sh（走 Dockerfile.prebuilt）。

# ---------- 前端 SPA 构建 ----------
FROM node:22-alpine AS web-build

WORKDIR /web
RUN corepack enable

# pnpm-workspace.yaml 也要一起 COPY：pnpm 12 把 allowBuilds 配置放在那里，
# 只拷 package.json 和锁文件会让 install 报 ERR_PNPM_IGNORED_BUILDS。
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile

COPY web ./
RUN pnpm build

# ---------- 构建 ----------
FROM golang:1.26-alpine AS build

RUN apk add --no-cache ca-certificates

WORKDIR /src
ENV CGO_ENABLED=0

COPY go.mod go.sum ./
RUN go mod download

COPY *.go ./
COPY internal ./internal
COPY templates ./templates
COPY static ./static
COPY --from=web-build /web/dist ./web/dist

ARG TARGETARCH
ARG VERSION=dev
RUN GOOS=linux GOARCH="${TARGETARCH:-amd64}" \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/ianua .

# /data 供 SQLite (ianua.db) 与自定义模板挂卷；预建目录并设非 root 属主
RUN mkdir -p /data && touch /data/.keep && chown -R 10001:10001 /data

# ---------- 运行 ----------
FROM scratch

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/ianua /ianua
COPY --from=build --chown=10001:10001 /data /data

USER 10001:10001

EXPOSE 3000

ENTRYPOINT ["/ianua"]
