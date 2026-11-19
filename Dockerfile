# syntax=docker/dockerfile:1
#
# 默认镜像：多阶段自编译，`docker compose up -d --build` 开箱可用。
# 首次构建会拉取 golang:1.24-alpine（约 250MB，之后走缓存）。
#
# 如果你不想让 Go 工具链占磁盘，用 ./build.sh 走本地交叉编译 + Dockerfile.prebuilt，
# 只需 2 秒，产出同样的镜像。

# ---------- 构建 ----------
FROM golang:1.24-alpine AS build

WORKDIR /src
ENV CGO_ENABLED=0

COPY go.mod ./
COPY *.go ./
COPY templates ./templates

# BuildKit 会注入 TARGETARCH，交叉编译到目标平台；普通 docker build 下回退到 amd64
ARG TARGETARCH
RUN GOOS=linux GOARCH="${TARGETARCH:-amd64}" \
    go build -trimpath -ldflags="-s -w" -o /out/ianua .

# /data 供主题选择等本地状态挂卷（compose 的 ianua-data:/data）。
# 预建目录并设好属主，named volume 首次挂载会继承这份所有权
RUN mkdir -p /data && touch /data/.keep && chown -R 10001:10001 /data

# ---------- 运行 ----------
# scratch：无 shell、无 libc，攻击面最小，镜像约 13MB
FROM scratch

COPY --from=build /out/ianua /ianua
COPY --from=build --chown=10001:10001 /data /data

# 非 root 运行（scratch 里没有 /etc/passwd，只能写数字 uid）
USER 10001:10001

EXPOSE 3000

# 健康检查由 compose 定义：scratch 里没有 wget/curl，用二进制自带的 -health 探针
ENTRYPOINT ["/ianua"]
