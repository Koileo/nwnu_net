# NWNU 校园网 CLI

西北师范大学深澜（Srun）校园网命令行登录工具，对接认证门户 [auth.nwnu.edu.cn](https://auth.nwnu.edu.cn)，在终端完成登录、注销与在线信息查询，无需打开浏览器。

## 功能

- **login** — 登录校园网
- **logout** — 注销当前设备
- **info** — 查询在线信息
- **probe** — 测试与认证服务器的连通性，并显示本机 IP

加密逻辑与门户 `Portal.js` 一致（见 `srun_crypto.py`）。HTTPS 连接失败时会自动尝试 HTTP。

## 环境要求

- Python 3.9+
- 已连接西北师大校园网（`NWNU-WLAN` 或有线），且尚未完成网页认证；或已通过学校 VPN 接入内网

## 安装

```bash
cd nwnu_net
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## 快速使用

```bash
# 交互输入学号与密码
python3 srun_client.py login

# 指定账号（密码会提示输入）
python3 srun_client.py login -u 2021000000

# 注销
python3 srun_client.py logout -u 2021000000

# 查询在线信息
python3 srun_client.py info -u 2021000000

# 探测连通性与本机 IP（无需密码）
python3 srun_client.py probe
```

## 环境变量

| 变量 | 说明 | 默认值 |
|------|------|--------|
| `NWNU_USERNAME` | 学号/账号 | — |
| `NWNU_PASSWORD` | 密码 | — |
| `NWNU_SRUN_URL` | 认证服务器地址 | `https://auth.nwnu.edu.cn` |
| `NWNU_SRUN_AC_ID` | 接入 ID（与门户 `ac_id` 一致） | `1` |

示例：

```bash
export NWNU_USERNAME=2021000000
export NWNU_PASSWORD='your_password'
python3 srun_client.py login
```

不建议在命令行用 `-p` 明文传密码（会留在 shell 历史里）；优先使用环境变量或交互输入。

## 常用参数

```
-u, --username    学号/账号
-p, --password    密码（不推荐明文）
--ip              本机内网 IP（省略时由服务器自动返回）
--base-url        认证服务器地址
--ac-id           接入 ID
-j, --json        以 JSON 输出完整响应
--insecure        跳过 SSL 证书校验（仅排障）
```

子命令：`login` | `logout` | `info` | `probe`

## 排障

无法连接认证服务器时，请确认：

1. 已连接校园网且尚未完成网页认证；
2. 浏览器能打开 https://auth.nwnu.edu.cn；
3. 在校外需先连学校 VPN；
4. 可尝试 HTTP 或探测命令：

```bash
python3 srun_client.py probe --base-url http://auth.nwnu.edu.cn
python3 srun_client.py login --base-url http://auth.nwnu.edu.cn -u 学号
```

macOS 自带 Python 使用 LibreSSL 时，`requirements.txt` 已将 `urllib3` 锁定在 1.x，避免与 v2 的兼容性警告。

## 项目结构

```
nwnu_net/
├── srun_client.py    # CLI 入口与 Srun API 封装
├── srun_crypto.py    # 登录参数加密（XXTEA、HMAC-MD5 等）
├── requirements.txt
└── README.md
```

## 说明

本工具仅供个人学习与便捷认证，请遵守学校网络使用规定。账号密码请自行保管，勿将含密码的配置提交到公开仓库。

## 许可

仅供学习交流使用；与西北师范大学及深澜官方无关联。
