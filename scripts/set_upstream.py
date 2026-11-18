#!/usr/bin/env python3
"""把 auth.mahoo12138.cn 的 Zoraxy 上游从废弃的 pocket-id(11411) 切到 Ory nginx(18086)。

单域名子路径分流由 Ory 栈内的 nginx 完成，Zoraxy 只需把整个域名透传到 18086。
走 Zoraxy 管理 API，规则写进内部 DB（UI 可见可改）——直接往 conf/proxy/ 丢文件无效。

用法：
    python3 set_upstream.py            # 切换到 Ory（幂等：已是目标则跳过）
    python3 set_upstream.py --rollback # 回滚到原 pocket-id 上游 172.17.0.1:11411

密码从环境变量 ZR_PASS 读取，未设时用内置默认值（仅本机脚本，勿外传）。
"""

import http.cookiejar
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

ZR_BASE = os.environ.get("ZR_URL", "http://127.0.0.1:18080")
ZR_USER = os.environ.get("ZR_USER", "admin")
ZR_PASS = os.environ.get("ZR_PASS", "xm12345678")
DOMAIN = "auth.mahoo12138.cn"
UPSTREAM_NEW = "172.17.0.1:18086"   # Ory 栈内 nginx
UPSTREAM_OLD = "172.17.0.1:11411"   # 废弃的 pocket-id


class Zoraxy:
    def __init__(self, base):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar)
        )
        self.csrf = None

    def bootstrap(self):
        html = self.opener.open(self.base + "/login.html", timeout=20).read().decode()
        match = re.search(r'name="zoraxy\.csrf\.Token" content="([^"]+)"', html)
        if not match:
            raise RuntimeError("页面里没有 CSRF token，可能已被登录保护策略拦下")
        self.csrf = match.group(1)

    def post(self, path, fields=None):
        for attempt in (1, 2):
            if self.csrf is None:
                self.bootstrap()
            body = urllib.parse.urlencode(fields or {}).encode()
            req = urllib.request.Request(
                self.base + path,
                data=body,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "X-CSRF-Token": self.csrf,
                    "Origin": self.base,
                },
                method="POST",
            )
            try:
                resp = self.opener.open(req, timeout=60)
            except urllib.error.HTTPError as err:
                if err.code in (401, 403) and attempt == 1:
                    self.csrf = None
                    continue
                raise
            return resp.read().decode()

    def rule_exists(self):
        listing = self.post("/api/proxy/list", {"type": "host"})
        return listing.lower().find(DOMAIN.lower()) >= 0


def add_rule(zr, upstream):
    zr.post("/api/proxy/add", {
        "type": "host",
        "rootname": DOMAIN,
        "ep": upstream,
        "tls": "false",
        "tlsval": "true",
        "access": "default",
        "blockCommonExploits": "true",
        "disableWebSocket": "false",
        "enableUpgradeForwarding": "false",
    })


def main():
    rollback = "--rollback" in sys.argv
    target = UPSTREAM_OLD if rollback else UPSTREAM_NEW
    action = "回滚到 pocket-id" if rollback else "切换到 Ory"

    zr = Zoraxy(ZR_BASE)
    zr.bootstrap()
    zr.post("/api/auth/login", {"username": ZR_USER, "password": ZR_PASS})

    if not zr.rule_exists():
        print(f"{DOMAIN}: 当前无规则，直接新建 -> {target}")
        add_rule(zr, target)
    else:
        # Zoraxy 无原地改上游 API：删掉旧规则再按目标上游重建
        zr.post("/api/proxy/del", {"ep": DOMAIN})
        add_rule(zr, target)

    if zr.rule_exists():
        print(f"{DOMAIN}: {action} 完成 -> http://{target}（已写入 Zoraxy DB）")
    else:
        raise RuntimeError("操作后未在规则列表查到该域名，请到 Zoraxy UI 确认")


if __name__ == "__main__":
    sys.exit(main())
