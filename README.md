# switch-ctest-proxy

Self-loopback connectivity-test & HTTPS-tunnel proxy sysmodule for Nintendo Switch (derived from [`qwertycxz/NS-ctest-mock`](https://github.com/qwertycxz/NS-ctest-mock), Apache-2.0).

**简体中文说明见下方 [中文文档](#中文文档)。**

## What it solves

After the shutdown of the China-region Switch connectivity-test server (`ctest.cdn.n.nintendoswitch.cn`), China-region consoles can fail the Wi-Fi connectivity check even when local Wi-Fi and outbound internet work.

Instead of running an external proxy on a PC or Raspberry Pi, `switch-ctest-proxy` runs directly on the Switch as an Atmosphère sysmodule listening on `127.0.0.1:18081`:

- Answers `GET`/`HEAD` connectivity checks for `ctest.cdn.n.nintendoswitch.cn` with `HTTP/1.1 200 OK` (`X-Organization: Nintendo`, body `ok`).
- Rejects all other plain HTTP requests with `403 Forbidden`.
- Tunnels `CONNECT <host>:443` HTTPS traffic only to publicly routable IPv4 addresses (blocking private, loopback, CGNAT, link-local, `0.0.0.0/8`, and multicast/reserved ranges).

## Verified Hardware Status

Tested on real Nintendo Switch hardware:
- Firmware `19.0.2`
- Atmosphère `1.11.1`
- hekate `6.5.6`
- Boot log `/atmosphere/logs/switch-ctest.log`:
  - `0 initializing 0`
  - `1 started 0`
  - `2 listening 18081`
  - `3 connection check 200`

## Installation

1. Extract the release tarball (`switch-ctest-proxy-<ver>.tar.gz`) to the root of your SD card so these files exist:
   ```text
   sd:/atmosphere/contents/4E532D6374657374/exefs.nsp
   sd:/atmosphere/contents/4E532D6374657374/toolbox.json
   sd:/atmosphere/contents/4E532D6374657374/flags/boot2.flag
   ```
2. Optional: configure `sd:/atmosphere/hosts/emummc.txt` using [atmosphere/hosts/emummc.txt.example](atmosphere/hosts/emummc.txt.example) (do **not** redirect `ctest.cdn.n.nintendoswitch.cn` to `127.0.0.1` when using the proxy).
3. Reboot into Atmosphère.
4. In Switch **System Settings → Internet → Internet Settings → (Your Wi-Fi) → Change Settings → Proxy Settings**:
   - **Proxy Settings**: `On`
   - **Server**: `127.0.0.1`
   - **Port**: `18081`
   - **Auto-Authentication**: `Off`

## Troubleshooting

- Check `sd:/atmosphere/logs/switch-ctest.log` (up to 64 events per boot):
  - `0 initializing 0` / `1 started 0` / `2 listening 18081` — sysmodule started cleanly.
  - `3 connection check 200` — Switch NIFM check passed via `127.0.0.1:18081`.
  - `DNS failure 7` — expected for domains blocked by DNS MITM or without IPv4 records.
- You can toggle the sysmodule via any Hekate-Toolbox-compatible manager using Title ID `4E532D6374657374`.

## Architecture & Security Model

```text
src/
├── proxy_logic.h   # Pure platform-independent interface
├── proxy_logic.c   # Request parsing, strict Host matching, hostname & IPv4 validation
├── proxy.h         # Loopback socket server, HTTP check & HTTPS tunnel forwarding
├── main.c          # Switch sysmodule entry, BSD/FS/SM initialization, logging
└── app.py          # NPDM / toolbox.json generator
tests/
├── test_proxy_logic.c  # Unit tests (strict warnings + ASan/UBSan)
└── test_e2e.py         # POSIX loopback integration test reusing src/proxy.h + src/proxy_logic.c
verification/
├── cbmc_verify.c   # CBMC bounded model checking harnesses
└── README.md
```

Key security properties:
- **Loopback-only listener**: binds strictly to `127.0.0.1:18081` (not exposed on Wi-Fi LAN).
- **Strict `Host` header parsing**: parses header lines individually (case-insensitive name/value, rejects duplicate `Host` headers, rejects substring spoofing such as `evil-ctest.cdn.n.nintendoswitch.cn` or `ctest.cdn.n.nintendoswitch.cn.evil.com`).
- **Plain HTTP denied**: non-check HTTP requests receive `403 Forbidden`.
- **HTTPS-only tunneling**: `CONNECT` accepts only exact `:443` and valid ASCII hostnames (`1..253` chars, RFC 1035 label rules).
- **SSRF / private-IP filter**: `is_public_ipv4()` blocks `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, and `224.0.0.0+`.

Key NPDM & memory changes from upstream `NS-ctest-mock`:
- `system_resource_size: "0"` (was `"1000"`)
- `main_thread_stack_size: "8000"` (32 KB, was `"1000"` / 4 KB)
- `optimize_memory_allocation: false`, `prevent_code_reads: false`, `disable_device_address_space_merge: true`
- `main_thread_priority: 49`, `lowest_thread_priority: 24`
- BSS shrunk to ~220 KB (`BUFFER_LENGTH = 0x20000`, `fake_heap = 0x10000`)
- Explicit `udp_tx_buf_size = 0x2400`, `udp_rx_buf_size = 0xA500` in `BsdInitConfig`
- `sm` kept initialized so `sfdnsres` DNS resolution works at runtime

## Build, Test & Verify

### Unit tests (ASan + UBSan)
```sh
cc -std=c11 -O1 -g -Wall -Wextra -Wpedantic -Werror -Wshadow -Wstrict-prototypes \
  -fsanitize=address,undefined -fno-omit-frame-pointer \
  src/proxy_logic.c tests/test_proxy_logic.c -o test_proxy_logic && ./test_proxy_logic
```

### POSIX loopback integration test
```sh
python3 tests/test_e2e.py
# Optional online HTTPS tunnel check:
ENABLE_ONLINE_HTTPS=1 python3 tests/test_e2e.py
```

### Formal verification (CBMC)
See [verification/README.md](verification/README.md).

### Switch sysmodule build (Docker)
```sh
docker run --rm -v "$PWD:/work" -w /work devkitpro/devkita64:latest make V_VERSION=0.1.0
```
Outputs are generated under `atmosphere/contents/4E532D6374657374/`.

---

## 中文文档

本项目基于 [`qwertycxz/NS-ctest-mock`](https://github.com/qwertycxz/NS-ctest-mock)（Apache-2.0）改造，是一个运行在 Nintendo Switch 本机回环地址 `127.0.0.1:18081` 的联网检测与 HTTPS 隧道代理 sysmodule。

### 解决的问题

国行 Switch 官方联网检测域名（`ctest.cdn.n.nintendoswitch.cn`）停服后，即便局域网 Wi-Fi 与外网正常，系统联网测试也可能失败。使用本 sysmodule 后，无需电脑或树莓派做外部代理，直接在 Switch 本机完成检测：

- 对 `ctest.cdn.n.nintendoswitch.cn` 的 `GET`/`HEAD` 检测请求返回 `HTTP/1.1 200 OK`（含 `X-Organization: Nintendo` 与正文 `ok`）。
- 其他明文 HTTP 请求统一返回 `403 Forbidden`。
- `CONNECT <host>:443` 仅允许转发到公网 IPv4 地址（拦截私有网段、回环、CGNAT、链路本地、`0.0.0.0/8` 以及组播/保留地址）。

### 安装与设置

1. 将 Release 压缩包解压到 TF 卡根目录，确认存在：
   ```text
   sd:/atmosphere/contents/4E532D6374657374/exefs.nsp
   sd:/atmosphere/contents/4E532D6374657374/toolbox.json
   sd:/atmosphere/contents/4E532D6374657374/flags/boot2.flag
   ```
2. （可选）参考 [atmosphere/hosts/emummc.txt.example](atmosphere/hosts/emummc.txt.example) 配置 hosts；使用本机代理时**不要**将 `ctest.cdn.n.nintendoswitch.cn` 重定向到 `127.0.0.1`。
3. 重启进入 Atmosphère。
4. 在 **系统设置 → 互联网 → 互联网设置 → 当前 Wi-Fi → 更改设置 → 代理设置** 中配置：
   - **代理设置**：启用
   - **服务器**：`127.0.0.1`
   - **端口**：`18081`
   - **自动验证**：关闭

### 排查日志

查看 `sd:/atmosphere/logs/switch-ctest.log`：
- `0 initializing 0`、`1 started 0`、`2 listening 18081`：启动与监听正常。
- `3 connection check 200`：Switch 联网检测已通过。
- `DNS failure 7`：通常表示域名被 DNS MITM 屏蔽或无 IPv4 记录。

### 许可证与致谢

- 遵循 [Apache License 2.0](LICENSE)，详见 [NOTICE](NOTICE)。
- 上游项目：[`qwertycxz/NS-ctest-mock`](https://github.com/qwertycxz/NS-ctest-mock)。
- 本仓库不包含任何 Nintendo 专有资源、密钥、备份或个人网络信息。
