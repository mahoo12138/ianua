# ianua —— 自建身份门户（Kratos + Hydra 的前端）的运行时镜像
#
# 注意：这里**不做 go build**。
# 二进制由 build.sh 在本机交叉编译（GOOS=linux GOARCH=<本机架构> CGO=0）后 COPY 进来。
# 原因：golang 官方镜像 ~800MB，叠加 go build cache 动辄 3-5GB，
#       本机磁盘曾经因此被撑爆导致 OrbStack 整个停摆。本地交叉编译只需 2 秒。
#
# 镜像：scratch（无 shell / 无 libc），约 13MB，容器常驻内存 ~5MB。

FROM scratch

COPY ianua /ianua

# 非 root 运行（scratch 里没有 /etc/passwd，只能用数字 uid）
USER 10001:10001
EXPOSE 3000

# 健康检查：镜像里没有 wget/curl，用二进制自带的探针模式
# healthcheck:
#   test: ["CMD", "/ianua", "-health"]

ENTRYPOINT ["/ianua"]
