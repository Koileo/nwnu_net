"""深澜 Srun 门户加密"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math

BASE64_ALPHA = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"


def hmd5(msg: str, key: str) -> str:
    return hmac.new(key.encode(), msg.encode(), hashlib.md5).hexdigest()


def sha1_hex(msg: str) -> str:
    return hashlib.sha1(msg.encode()).hexdigest()


def chkstr(
    token: str,
    username: str,
    hmd5_password: str,
    ac_id: str,
    ip: str,
    n: str,
    type_: str,
    info: str,
) -> str:
    s = token + username
    s += token + hmd5_password
    s += token + ac_id
    s += token + ip
    s += token + n
    s += token + type_
    s += token + info
    return s


def trans_b64encode(raw: str, alpha: str = BASE64_ALPHA) -> str:
    std_b64 = base64.b64encode(raw.encode("latin-1")).decode()
    table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    return std_b64.translate(str.maketrans(table, alpha))


class _JSString(str):
    def char_code_at(self, i: int) -> int:
        return ord(self[i]) if i < len(self) else 0

    @classmethod
    def from_char_code(cls, *codes: int) -> str:
        return "".join(chr(c) for c in codes)


def _s(a: _JSString, with_len: bool) -> list[int]:
    v = []
    for i in range(0, len(a), 4):
        v.append(
            a.char_code_at(i)
            | (a.char_code_at(i + 1) << 8)
            | (a.char_code_at(i + 2) << 16)
            | (a.char_code_at(i + 3) << 24)
        )
    if with_len:
        v.append(len(a))
    return v


def _l(a: list[int], trim: bool) -> str | None:
    d = len(a)
    c = (d - 1) << 2
    if trim:
        m = a[d - 1]
        if m < c - 3 or m > c:
            return None
        c = m
    for i in range(d):
        a[i] = _JSString.from_char_code(
            a[i] & 0xFF,
            (a[i] >> 8) & 0xFF,
            (a[i] >> 16) & 0xFF,
            (a[i] >> 24) & 0xFF,
        )
    joined = "".join(a)
    return joined[:c] if trim else joined


def xxtea_encrypt(plain: str, key: str) -> str:
    plain_s = _JSString(plain)
    key_s = _JSString(key)
    if not plain_s:
        return ""

    v = _s(plain_s, True)
    k = _s(key_s, False)
    if len(k) < 4:
        k = k + [0] * (4 - len(k))

    n = len(v) - 1
    z = v[n]
    y = v[0]
    const = 0x86014019 | 0x183639A0
    q = math.floor(6 + 52 / (n + 1))
    d = 0

    while q > 0:
        q -= 1
        d = (d + const) & (0x8CE0D9BF | 0x731F2640)
        e = (d >> 2) & 3
        p = 0
        while p < n:
            y = v[p + 1]
            m = (z >> 5) ^ (y << 2)
            m += (y >> 3) ^ (z << 4) ^ (d ^ y)
            m += k[(p & 3) ^ e] ^ z
            z = v[p] = (v[p] + m) & (0xEFB8D130 | 0x10472ECF)
            p += 1
        y = v[0]
        m = (z >> 5) ^ (y << 2)
        m += (y >> 3) ^ (z << 4) ^ (d ^ y)
        m += k[(p & 3) ^ e] ^ z
        z = v[n] = (v[n] + m) & (0xBB390742 | 0x44C6F8BD)

    result = _l(v, False)
    return result or ""


def build_info(info_dict: dict, token: str) -> str:
    json_str = json.dumps(info_dict, separators=(",", ":"))
    enc = xxtea_encrypt(json_str, token)
    return "{SRBX1}" + trans_b64encode(enc, BASE64_ALPHA)


def build_login_params(
    *,
    token: str,
    username: str,
    password: str,
    ip: str,
    ac_id: str = "1",
    n: str = "200",
    type_: str = "1",
    enc_ver: str = "srun_bx1",
) -> dict[str, str]:
    hmd5_password = hmd5(password, token)
    info_dict = {
        "username": username,
        "password": password,
        "ip": ip,
        "acid": ac_id,
        "enc_ver": enc_ver,
    }
    info = build_info(info_dict, token)
    chksum = sha1_hex(
        chkstr(token, username, hmd5_password, ac_id, ip, n, type_, info)
    )
    return {
        "password": "{MD5}" + hmd5_password,
        "chksum": chksum,
        "info": info,
        "ac_id": ac_id,
        "ip": ip,
        "n": n,
        "type": type_,
    }
