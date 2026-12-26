<p align="center">
  <img src="assets/icon.svg" width="88" height="88" alt="SelfCheckNX icon">
</p>

# SelfCheckNX

运行在 Nintendo Switch 本机回环地址 `127.0.0.1:18081` 的通用联网自检与 HTTPS 隧道代理 sysmodule（基于 [`qwertycxz/NS-ctest-mock`](https://github.com/qwertycxz/NS-ctest-mock) 改造，Apache-2.0）。

## 解决的问题

国行 Switch 官方联网检测域名（`ctest.cdn.n.nintendoswitch.cn`）停服后，即便局域网 Wi-Fi 与外网正常，系统联网测试仍可能失败。本 sysmodule 直接在 Switch 本机完成检测与转发，无需依赖电脑或树莓派等外部代理：

- 对 `ctest.cdn.n.nintendoswitch.cn` 的 `GET` / `HEAD` 联网检测请求返回 `HTTP/1.1 200 OK`（包含 `X-Organization: Nintendo` 与正文 `ok`）。
- 其他明文 HTTP 请求统一返回 `403 Forbidden`。
- `CONNECT <host>:443` 仅转发到公网 IPv4 地址（拦截私有网段、回环、CGNAT、链路本地、`0.0.0.0/8` 及组播/保留地址）。

## 真机验证状态

已在 Nintendo Switch 实机验证通过：
- 系统版本：`19.0.2`
- Atmosphère：`1.11.1`
- hekate：`6.5.6`
- 启动日志 `/atmosphere/logs/switch-ctest.log`：
  ```text
  0 initializing 0
  1 started 0
  2 listening 18081
  3 connection check 200
  ```

## 安装与设置

1. 将 Release 压缩包（`SelfCheckNX-<ver>.tar.gz`）解压到 TF 卡根目录，确认存在：
   ```text
   sd:/atmosphere/contents/4E532D6374657374/exefs.nsp
   sd:/atmosphere/contents/4E532D6374657374/toolbox.json
   sd:/atmosphere/contents/4E532D6374657374/flags/boot2.flag
   ```
2. （可选）参考 [atmosphere/hosts/emummc.txt.example](atmosphere/hosts/emummc.txt.example) 配置 `sd:/atmosphere/hosts/emummc.txt`。**使用本机代理时不要将 `ctest.cdn.n.nintendoswitch.cn` 重定向到 `127.0.0.1`。**
3. 重启进入 Atmosphère。
4. 在 Switch **系统设置 → 互联网 → 互联网设置 → 当前 Wi-Fi → 更改设置 → 代理设置** 中填写：
   - **代理设置**：启用
   - **服务器**：`127.0.0.1`
   - **端口**：`18081`
   - **自动验证**：关闭

## 排查日志

查看 `sd:/atmosphere/logs/switch-ctest.log`（每次开机最多记录 64 条事件）：
- `0 initializing 0` / `1 started 0` / `2 listening 18081`：sysmodule 已正常启动并监听。
- `3 connection check 200`：Switch 联网检测已通过 `127.0.0.1:18081`。
- `DNS failure 7`：通常表示域名被 DNS MITM 屏蔽或没有 IPv4 解析记录。

可在任意兼容 Hekate Toolbox 的管理器中按 Title ID `4E532D6374657374` 开关本模块。

## 目录结构与安全模型

```text
src/
├── proxy_logic.h       # 平台无关的核心接口声明
├── proxy_logic.c       # 请求解析、严格 Host 校验、主机名与 IPv4 过滤
├── proxy.h             # 回环 socket 服务、HTTP 检测与 HTTPS 隧道转发
├── main.c              # Switch sysmodule 入口、BSD/FS/SM 初始化与日志
└── app.py              # NPDM 与 toolbox.json 生成脚本
tests/
├── test_proxy_logic.c  # C 单元测试（严格警告 + ASan/UBSan）
└── test_e2e.py         # POSIX 回环端到端测试（直接复用 src/proxy.h + proxy_logic.c）
verification/
├── cbmc_verify.c       # CBMC 形式化验证 harness
└── README.md           # 验证性质说明与运行命令
```

安全与边界设计：
- **仅监听本机回环**：绑定 `127.0.0.1:18081`，不对局域网暴露。
- **严格 `Host` 头解析**：逐行解析（键名与值大小写不敏感），拒绝重复 `Host` 头、裸 CR/LF、内嵌 `\0` 以及子串伪造（如 `evil-ctest.cdn.n.nintendoswitch.cn` 或 `ctest.cdn.n.nintendoswitch.cn.evil.com`）。
- **拒绝非检测明文 HTTP**：统一返回 `403 Forbidden`。
- **仅允许 HTTPS 隧道**：`CONNECT` 仅接受精确的 `:443` 端口和合法 ASCII 主机名（1..253 字节，遵循 RFC 1035 标签规则）。
- **内网/保留地址过滤**：`is_public_ipv4()` 拦截 `0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.168.0.0/16` 和 `224.0.0.0+`。

## 相对上游 `NS-ctest-mock` 的关键改动

- `system_resource_size`: `"1000"` → `"0"`
- `main_thread_stack_size`: `"1000"`（4 KB）→ `"8000"`（32 KB）
- `optimize_memory_allocation: false`、`prevent_code_reads: false`、`disable_device_address_space_merge: true`
- `main_thread_priority`: `32` → `49`；`lowest_thread_priority`: `15` → `24`
- BSS 内存占用精简至约 220 KB（`BUFFER_LENGTH = 0x20000`、`fake_heap = 0x10000`）
- 在 `BsdInitConfig` 中显式设置 `udp_tx_buf_size = 0x2400`、`udp_rx_buf_size = 0xA500`
- 保留 `sm` 初始化状态，确保运行时 `sfdnsres` DNS 解析可用
- 性能优化：日志按 `(stage, result)` 去重并在内存维护写入偏移（避免重复 SD 刷写与 `fsFileGetSize` IPC）、尽力启用 `TCP_NODELAY`、在无 `POLLIN` 事件时直接关闭隧道对

## 构建、测试与形式化验证

### 单元测试（ASan + UBSan）
```sh
cc -std=c11 -O1 -g -Wall -Wextra -Wpedantic -Werror -Wshadow -Wstrict-prototypes \
  -fsanitize=address,undefined -fno-omit-frame-pointer \
  src/proxy_logic.c tests/test_proxy_logic.c -o test_proxy_logic && ./test_proxy_logic
```

### POSIX 回环端到端测试
```sh
python3 tests/test_e2e.py
# 可选：启用联网 HTTPS 隧道测试
ENABLE_ONLINE_HTTPS=1 python3 tests/test_e2e.py
```

### 形式化验证（CBMC）
详见 [verification/README.md](verification/README.md)。

### Switch sysmodule 构建（Docker）
```sh
docker run --rm -v "$PWD:/work" -w /work devkitpro/devkita64:latest make V_VERSION=0.1.0
```
产物输出在 `atmosphere/contents/4E532D6374657374/`。

## 许可证与致谢

- 遵循 [Apache License 2.0](LICENSE)，详见 [NOTICE](NOTICE)。
- 上游项目：[`qwertycxz/NS-ctest-mock`](https://github.com/qwertycxz/NS-ctest-mock)。
- 本仓库不包含任何 Nintendo 专有资源、密钥、备份或个人网络信息。
