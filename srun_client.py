"""西北师范大学深澜校园网 CLI 客户端。"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
import warnings
from typing import Any
from urllib.parse import urlparse

import requests
from requests.exceptions import ConnectionError as RequestsConnectionError
from requests.exceptions import RequestException, SSLError

from srun_crypto import build_login_params

# macOS 自带 Python 使用 LibreSSL，urllib3 v2 会报警；已在 requirements 中锁定 v1
warnings.filterwarnings("ignore", message="urllib3 v2 only supports OpenSSL")

BASE_URL = os.environ.get("NWNU_SRUN_URL", "https://auth.nwnu.edu.cn")
AC_ID = os.environ.get("NWNU_SRUN_AC_ID", "1")
FALLBACK_HOST = "auth.nwnu.edu.cn"
CALLBACK = "jQueryCallback"
UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)

_NETWORK_HINT = (
    "请确认：\n"
    "  1. 已连接西北师大校园网（NWNU-WLAN 或有线），且尚未完成网页认证；\n"
    "  2. 在浏览器能打开 https://auth.nwnu.edu.cn ；\n"
    "  3. 若在校外，需先连学校 VPN 再运行本工具；\n"
    "  4. 可尝试: python3 srun_client.py probe --base-url http://auth.nwnu.edu.cn"
)


def _candidate_base_urls(preferred: str) -> list[str]:
    """生成待尝试的 base URL 列表（HTTPS 失败时回退 HTTP）。"""
    preferred = preferred.rstrip("/")
    urls: list[str] = []
    for item in (preferred, f"https://{FALLBACK_HOST}", f"http://{FALLBACK_HOST}"):
        if item and item not in urls:
            urls.append(item)
    parsed = urlparse(preferred)
    host = parsed.netloc or FALLBACK_HOST
    if host:
        for scheme in ("https", "http"):
            url = f"{scheme}://{host}"
            if url not in urls:
                urls.append(url)
    return urls


def _format_request_error(exc: RequestException, tried: list[str]) -> str:
    lines = [f"无法连接认证服务器（已尝试: {', '.join(tried)}）", f"原因: {exc}"]
    if isinstance(exc, SSLError) or "SSL" in str(exc).upper():
        lines.append(
            "提示: 当前多为未接入校园网或网络拦截 HTTPS。"
            "请先连校园网后再试，或指定 --base-url http://auth.nwnu.edu.cn"
        )
    lines.append(_NETWORK_HINT)
    return "\n".join(lines)


def _parse_jsonp(text: str, callback: str = CALLBACK) -> dict[str, Any]:
    prefix = callback + "("
    if not text.startswith(prefix) or not text.endswith(")"):
        raise ValueError(f"非预期 JSONP 响应: {text[:200]}")
    return json.loads(text[len(prefix) : -1])


def classify_login_result(result: dict[str, Any]) -> str:
    """
    登录结果分类（需在 IP 未占用时测试才准确）：
    - ok: 认证成功
    - bad_password: 密码错误 (E2553)
    - not_found: 用户不存在 (E2531)
    - password_ok: 密码可能正确但无法上线（欠费、策略等）
    """
    if result.get("error") == "ok":
        return "ok"
    msg = (result.get("error_msg") or "") + (result.get("ploy_msg") or "")
    upper = msg.upper()
    if "E2553" in upper or "PASSWORD IS ERROR" in upper:
        return "bad_password"
    if "E2531" in upper or "USER NOT FOUND" in upper:
        return "not_found"
    return "password_ok"


def is_usable_login(status: str, *, include_policy_blocked: bool = True) -> bool:
    if status == "ok":
        return True
    if include_policy_blocked and status == "password_ok":
        return True
    return False


class SrunClient:
    def __init__(
        self,
        base_url: str = BASE_URL,
        ac_id: str = AC_ID,
        *,
        verify_ssl: bool = True,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.ac_id = ac_id
        self.verify_ssl = verify_ssl
        self.session = requests.Session()
        self._cached_ip: str = ""
        self._candidate_urls = _candidate_base_urls(self.base_url)

    def _headers(self) -> dict[str, str]:
        return {
            "User-Agent": UA,
            "Referer": f"{self.base_url}/srun_portal_pc?ac_id={self.ac_id}&theme=pro",
            "X-Requested-With": "XMLHttpRequest",
            "Accept": (
                "text/javascript, application/javascript, "
                "application/ecmascript, application/x-ecmascript, */*; q=0.01"
            ),
        }

    def _get(self, path: str, **kwargs: Any) -> requests.Response:
        """请求认证接口；HTTPS 失败时自动尝试 HTTP。"""
        errors: list[RequestException] = []
        tried: list[str] = []
        for base in self._candidate_urls:
            url = f"{base}{path}"
            tried.append(base)
            try:
                resp = self.session.get(
                    url,
                    headers=self._headers(),
                    timeout=kwargs.pop("timeout", 15),
                    verify=self.verify_ssl,
                    **kwargs,
                )
                resp.raise_for_status()
                if base != self.base_url:
                    self.base_url = base
                return resp
            except (SSLError, RequestsConnectionError) as exc:
                errors.append(exc)
                continue
            except RequestException:
                raise
        raise RequestsConnectionError(
            _format_request_error(errors[-1] if errors else RequestException("unknown"), tried)
        ) from (errors[-1] if errors else None)

    def get_challenge(self, username: str, ip: str = "") -> dict[str, Any]:
        params: dict[str, str] = {
            "callback": CALLBACK,
            "username": username,
            "ip": ip,
            "_": str(int(time.time() * 1000)),
        }
        resp = self._get("/cgi-bin/get_challenge", params=params)
        data = _parse_jsonp(resp.text)
        if data.get("res") != "ok":
            raise RuntimeError(data.get("error_msg") or data.get("error") or data)
        if not self._cached_ip:
            self._cached_ip = data.get("client_ip") or data.get("online_ip") or ""
        return data

    def client_ip(self) -> str:
        if not self._cached_ip:
            self.get_challenge("probe")
        if not self._cached_ip:
            raise RuntimeError("无法确定本机 IP")
        return self._cached_ip

    def logout_ip(self, username: str = "", ip: str = "") -> dict[str, Any]:
        """注销当前 IP 上的会话（批量测试前需调用）。"""
        client_ip = ip or self.client_ip()
        params = {
            "callback": CALLBACK,
            "action": "logout",
            "username": username,
            "ac_id": self.ac_id,
            "ip": client_ip,
            "_": str(int(time.time() * 1000)),
        }
        resp = self._get("/cgi-bin/srun_portal", params=params)
        return _parse_jsonp(resp.text)

    def login(self, username: str, password: str, ip: str = "") -> dict[str, Any]:
        challenge = self.get_challenge(username, ip)
        token = challenge["challenge"]
        client_ip = ip or challenge.get("online_ip") or challenge.get("client_ip") or ""
        if not client_ip:
            raise RuntimeError("无法确定本机 IP，请使用 --ip 指定")

        enc = build_login_params(
            token=token,
            username=username,
            password=password,
            ip=client_ip,
            ac_id=self.ac_id,
        )
        params = {
            "callback": CALLBACK,
            "action": "login",
            "username": username,
            "password": enc["password"],
            "os": "Mac OS",
            "name": "Macintosh",
            "nas_ip": "",
            "double_stack": "0",
            "chksum": enc["chksum"],
            "info": enc["info"],
            "ac_id": enc["ac_id"],
            "ip": enc["ip"],
            "n": enc["n"],
            "type": enc["type"],
            "captchaVal": "",
            "_": str(int(time.time() * 1000)),
        }
        resp = self._get("/cgi-bin/srun_portal", params=params)
        result = _parse_jsonp(resp.text)
        result["_client_ip"] = client_ip
        self._cached_ip = client_ip
        return result

    def check_login(
        self, username: str, password: str, ip: str = "", *, clear_ip: bool = True
    ) -> tuple[str, dict[str, Any]]:
        """先注销 IP 再登录，返回 (status, 原始响应)。"""
        client_ip = ip or self.client_ip()
        if clear_ip:
            self.logout_ip(ip=client_ip)
            time.sleep(0.2)
        result = self.login(username, password, client_ip)
        return classify_login_result(result), result

    def logout(self, username: str, ip: str = "") -> dict[str, Any]:
        challenge = self.get_challenge(username, ip)
        client_ip = ip or challenge.get("online_ip") or challenge.get("client_ip") or ""
        params = {
            "callback": CALLBACK,
            "action": "logout",
            "username": username,
            "ac_id": self.ac_id,
            "ip": client_ip,
            "_": str(int(time.time() * 1000)),
        }
        resp = self._get("/cgi-bin/srun_portal", params=params)
        return _parse_jsonp(resp.text)

    def online_info(self, username: str, ip: str = "") -> dict[str, Any]:
        challenge = self.get_challenge(username, ip)
        client_ip = ip or challenge.get("online_ip") or challenge.get("client_ip") or ""
        params = {
            "callback": CALLBACK,
            "action": "online",
            "username": username,
            "ac_id": self.ac_id,
            "ip": client_ip,
            "_": str(int(time.time() * 1000)),
        }
        resp = self._get("/cgi-bin/srun_portal", params=params)
        return _parse_jsonp(resp.text)


def _resolve_credentials(args: argparse.Namespace) -> tuple[str, str]:
    username = args.username or os.environ.get("NWNU_USERNAME", "")
    password = args.password or os.environ.get("NWNU_PASSWORD", "")
    if not username:
        username = input("学号/账号: ").strip()
    if not password:
        password = getpass.getpass("密码: ")
    if not username or not password:
        raise SystemExit("需要用户名和密码（参数、环境变量或交互输入）")
    return username, password


def _print_result(result: dict[str, Any], ok_msg: str, fail_msg: str) -> int:
    if result.get("res") == "ok" or result.get("error") == "ok":
        print(ok_msg)
        if result.get("suc_msg"):
            print(result["suc_msg"])
        return 0
    msg = result.get("error_msg") or result.get("error") or json.dumps(
        result, ensure_ascii=False
    )
    print(f"{fail_msg}: {msg}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="西北师范大学深澜校园网 CLI（auth.nwnu.edu.cn）",
    )
    parser.add_argument(
        "-u",
        "--username",
        help="学号/账号（或环境变量 NWNU_USERNAME）",
    )
    parser.add_argument(
        "-p",
        "--password",
        help="密码（或环境变量 NWNU_PASSWORD；不推荐在命令行明文传入）",
    )
    parser.add_argument(
        "--ip",
        default="",
        help="本机内网 IP；省略时由 get_challenge 自动返回",
    )
    parser.add_argument(
        "--base-url",
        default=BASE_URL,
        help=f"认证服务器地址（默认 {BASE_URL}）",
    )
    parser.add_argument(
        "--ac-id",
        default=AC_ID,
        help=f"接入 ID，与门户 ac_id 一致（默认 {AC_ID}）",
    )
    parser.add_argument(
        "-j",
        "--json",
        action="store_true",
        help="以 JSON 输出完整响应",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="跳过 SSL 证书校验（仅排障用）",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("login", help="登录校园网")
    sub.add_parser("logout", help="注销当前设备")
    sub.add_parser("info", help="查询在线信息")
    probe = sub.add_parser("probe", help="测试连通性并显示本机 IP")
    probe.add_argument("username", nargs="?", default="probe")

    args = parser.parse_args(argv)
    try:
        client = SrunClient(
            base_url=args.base_url,
            ac_id=args.ac_id,
            verify_ssl=not args.insecure,
        )
    except RequestException as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if args.command == "probe":
        try:
            data = client.get_challenge(args.username, args.ip)
        except RequestException as exc:
            print(str(exc), file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            print(f"服务器: {data.get('srun_ver', '?')}")
            print(f"client_ip: {data.get('client_ip', '?')}")
            print(f"online_ip: {data.get('online_ip', '?')}")
        return 0

    username, password = _resolve_credentials(args)

    try:
        if args.command == "login":
            result = client.login(username, password, args.ip)
        elif args.command == "logout":
            result = client.logout(username, args.ip)
        else:
            result = client.online_info(username, args.ip)
    except RequestException as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result.get("res") == "ok" else 1

    if args.command == "login":
        return _print_result(result, "登录成功", "登录失败")
    if args.command == "logout":
        return _print_result(result, "注销成功", "注销失败")
    return _print_result(result, "查询成功", "查询失败")


if __name__ == "__main__":
    raise SystemExit(main())
