# oryui —— Ory 自建登录 UI 的运行时镜像
#
# 注意：这里**不做 go build**。
# 二进制由 ui/build.sh 在本机交叉编译（GOOS=linux GOARCH=<本机架构> CGO=0）后 COPY 进来。
# 原因：golang 官方镜像 ~800MB，叠加 go build cache 动辄 3-5GB，
#       本机磁盘曾经因此被撑爆导致 OrbStack 整个停摆。本地交叉编译只需 2 秒，产物 8.6MB。
#
# 镜像：scratch（无 shell / 无 libc），仅 10MB 左右，容器常驻内存 ~10MB。

FROM scratch

COPY oryui /oryui

# 非 root 运行（scratch 里没有 /etc/passwd，只能用数字 uid）
USER 10001:10001
EXPOSE 3000

# 健康检查：镜像里没有 wget/curl，用二进制自带的探针模式
# healthcheck:
#   test: ["CMD", "/oryui", "-health"]

ENTRYPOINT ["/oryui"]
