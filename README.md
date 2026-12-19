# PacketScope

基于 Python、PySide6、Npcap 与 DuckDB 的 Windows 桌面抓包与协议分析工具。

采集层直接调用 Npcap 原生接口（`wpcap.dll`），协议解析使用自研的原始字节解析器，支持 pcap/pcapng 流式读写、显示过滤器、协议树与字节高亮联动、TCP 流重组与 Follow Stream、TLS 密钥日志解密、HTTP 对象导出、DuckDB SQL 分析以及命令行无头模式与规则触发抓包。

![PacketScope 界面](docs/screenshot.png)

## 功能特性

- **采集引擎**：Npcap 原生后端（混杂模式、BPF、snaplen、立即模式、缓冲区配置），实时 pps/bps 与丢包统计；环形 pcapng 文件轮转；会话记录上限保护；跨平台 libpcap 路径（Linux/macOS 已实现，Windows 完整验证）。
- **协议解析**：Ethernet、802.1Q VLAN、Linux cooked、Loopback、ARP、IPv4/IPv6、ICMP/ICMPv6、TCP/UDP、HTTP/1.1、DNS、TLS（SNI/ALPN/JA3）、DHCP、NTP、SSH、MQTT；插件式协议扩展（内置 Redis RESP 示例）。
- **专家信息**：TCP 重传/乱序/零窗口/RST、DNS 异常、HTTP 4xx/5xx、TLS 告警、ICMP 不可达等自动标注。
- **显示过滤器**：字段比较（`==` `!=` `>` `>=` `<` `<=`）、`contains`、正则 `~`、逻辑运算与括号、IP/CIDR、协议简写；语法错误定位提示。
- **会话与流**：双向会话表、TCP 按序号重组（处理乱序、重传、部分重叠）、Follow Stream（ASCII/Hex，客户端/服务端分色）、HTTP 消息与 chunked/gzip/deflate 解码。
- **TLS 解密**：支持 NSS `SSLKEYLOGFILE`，覆盖 TLS 1.3（AES-GCM、ChaCha20-Poly1305）与 TLS 1.2（GCM、CBC+EtM、ChaCha20-Poly1305）。
- **文件与导出**：pcap/pcapng 流式读写与后台加载；HTTP 对象导出；HAR 1.2 导出与 curl 命令生成；脱敏显示/导出；JSONL 审计日志。
- **分析与统计**：实时速率曲线、协议层级、Top Talkers、包长分布、吞吐序列；DuckDB 表 `packets` / `http_messages` / `dns_messages` 与视图 `protocol_stats` / `conversations`，支持只读 SQL 查询、按结果反过滤数据包及导出 `.duckdb`。
- **界面**：浅色主题、列宽自适应、协议/专家着色、可配置着色规则、自定义数据包列、查找（字符串/十六进制/正则）、时间显示模式、名称解析（DNS/服务名/MAC OUI）、会话自动保存与崩溃恢复。
- **命令行与自动化**：`read` / `convert` / `capture` / `remote` 子命令，支持触发规则自动保存前后时间窗口、远程 SSH 抓包管道、环形文件输出。

## 环境要求

- Windows 10/11（64 位），Python 3.10+（开发环境为 Python 3.13）
- [Npcap](https://npcap.com/#download)（安装时勾选 **Install Npcap in WinPcap API-compatible Mode**，确保 `wpcap.dll` 可用）
- 实时抓包需要**管理员权限**；离线文件分析、SQL、TLS 离线解密无需管理员权限
- Python 依赖见 `requirements.txt`（Scapy 仅用于网卡枚举与测试数据生成，不参与抓包热路径）

## 安装与运行

```powershell
git clone <你的仓库地址> packet-sniffer
cd packet-sniffer

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

启动图形界面：

```powershell
python main_pyside.py
```

实时抓包请使用管理员 PowerShell：

```powershell
Start-Process -FilePath ".\.venv\Scripts\python.exe" -ArgumentList "main_pyside.py" -Verb RunAs
```

命令行入口：

```powershell
python main_cli.py --help
```

## 命令行用法

```powershell
# 离线读取：表格 / JSON / CSV，支持显示过滤、统计摘要、对象导出、Follow、DuckDB 导出
python main_cli.py read sample.pcapng --filter "http.request" --format json --output out.json
python main_cli.py read sample.pcapng --stats --http-objects .\objects
python main_cli.py read sample.pcapng --follow 0 --keylog keylog.txt
python main_cli.py read sample.pcapng --duckdb analysis.duckdb
python main_cli.py read sample.pcapng --har out.har --curl 0 --resolve

# pcap / pcapng 互转（可按显示过滤器筛选）
python main_cli.py convert in.pcapng out.pcap --filter "dns"

# 无头抓包（需管理员权限）
python main_cli.py capture --list
python main_cli.py capture --iface WLAN --duration 10 --bpf "tcp port 80" --output cap.pcapng

# 环形文件轮转：按大小切分 pcapng 并仅保留最新 N 个文件
python main_cli.py capture --iface WLAN --ring-dir ring --ring-size-mb 64 --ring-count 8

# 触发规则：命中条件后保留前后时间窗口并自动保存
python main_cli.py capture --iface WLAN --trigger "http.response.code >= 500" --pre 2 --post 3 --max-triggers 1 --output alert.pcapng

# 远程抓包：通过 SSH 管道读取远端 tcpdump / dumpcap 输出
python main_cli.py remote --command 'ssh user@host "tcpdump -U -i eth0 -w - tcp port 443"' --duration 30 --output remote.pcapng
```

`read`、`capture`、`remote` 均支持 `--redact`（脱敏）与 `--audit-log audit.jsonl`（审计日志）等参数，详见 `--help`。

## 显示过滤器示例

| 表达式 | 含义 |
| --- | --- |
| `http.request` | HTTP 请求 |
| `http.request.method == "POST"` | POST 请求 |
| `ip.addr == 192.168.1.0/24` | 任一地址在指定网段内 |
| `tcp.port == 80 \|\| tcp.port == 443` | 80 或 443 端口 |
| `dns.qname contains example.com` | 域名包含 example.com |
| `tls.sni ~ "example\\.com$"` | SNI 正则匹配 |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | TCP SYN 请求 |
| `tcp.stream == 3` | 指定会话的所有数据包 |
| `expert.severity == Warning` | 带 Warning 级专家信息 |
| `!arp && !dns` | 排除 ARP 与 DNS |

BPF 过滤作用于实时采集阶段；离线文件与实时会话的二次筛选使用显示过滤器。

## 项目结构

```text
packet-sniffer/
├── app/
│   ├── capture.py          # 抓包引擎入口、记录构建、后台加载辅助、演示数据
│   ├── npcap.py            # wpcap/libpcap 的 ctypes 封装（抓包/BPF/丢包统计）
│   ├── dissect.py          # 原始字节协议解析、协议树（带偏移）、专家信息
│   ├── display_filter.py   # 显示过滤器词法/语法分析与求值
│   ├── flows.py            # 会话跟踪、TCP 重组、HTTP 流解码、Follow Stream
│   ├── tls_decrypt.py      # TLS 1.2/1.3 密钥日志解密
│   ├── export_objects.py   # HTTP 响应对象提取与导出
│   ├── search.py           # 数据包搜索（字符串/十六进制/正则）
│   ├── stats.py            # 协议层级、Top Talkers、包长分布、吞吐序列
│   ├── rules.py            # 触发规则窗口（前后时间保留）
│   ├── cli.py              # 命令行工具实现（read/convert/capture/remote）
│   ├── pcap_io.py          # pcap / pcapng 文件与任意字节流读写
│   ├── analytics.py        # DuckDB 只读分析层、扩展表与导出
│   ├── plugins.py          # 插件式协议解析框架
│   ├── nameres.py          # DNS IP 映射、服务名、MAC OUI 厂商
│   ├── http_export.py      # HAR 1.2 导出与 curl 命令生成
│   ├── privacy.py          # 敏感信息脱敏
│   ├── audit.py            # JSONL 审计日志
│   ├── remote.py           # 远程抓包命令管道
│   ├── coloring.py         # 可配置着色规则引擎
│   ├── columns.py          # 自定义列配置与持久化
│   ├── ringfile.py         # 环形 pcapng 文件轮转
│   ├── autosave.py         # 会话自动保存/崩溃恢复快照
│   └── models.py           # PacketRecord / FieldNode / ExpertInfo / hexdump
├── plugins/
│   └── redis.py            # 示例插件：Redis RESP 解析
├── ui/
│   ├── pyside_window.py    # PySide6 主界面
│   ├── export_dialog.py    # HTTP 对象导出对话框
│   ├── coloring_dialog.py  # 着色规则编辑对话框
│   └── columns_dialog.py   # 自定义列配置对话框
├── tests/
│   ├── test_*.py           # 单元测试（解析、过滤、流、pcap、TLS、分析、引擎等）
│   ├── pyside_smoke.py     # GUI + DuckDB 冒烟测试
│   └── pyside_screenshot.py# 界面截图生成（离屏）
├── docs/
│   └── screenshot.png      # 界面截图
├── main_pyside.py          # GUI 入口（含 --self-test 打包自检）
├── main_cli.py             # 命令行入口
├── PacketScope.spec        # PyInstaller 打包配置
├── requirements.txt
├── .gitignore
└── README.md
```

## 插件扩展

在项目根目录 `plugins/` 下新增 `*.py` 即可扩展协议解析。插件实现 `analyze(payload, context) -> PluginResult | None`，可声明 `NAME`（协议名 / 过滤简写）与 `FIELDS`（字段类型映射）；返回内容可包含摘要、字段、协议树节点与专家信息。单个插件异常不会影响内置解析器，可使用 `reload_plugins()` 重载。完整示例见 [`plugins/redis.py`](plugins/redis.py)。

## 开发与测试

```powershell
# 单元测试（86 项）
python -m unittest discover -s tests -p "test_*.py" -v

# PySide6 GUI + DuckDB 冒烟测试
python tests\pyside_smoke.py
```

`tests/pyside_screenshot.py` 可在离屏模式（`QT_QPA_PLATFORM=offscreen`）下重新生成 `docs/screenshot.png`。

## 打包为 exe

```powershell
pip install pyinstaller
pyinstaller --noconfirm --clean PacketScope.spec
```

- 产物：`dist\PacketScope.exe`（单文件；已内置 `plugins/redis.py` 等插件目录）
- 自检：`.\dist\PacketScope.exe --self-test`（验证插件加载、DuckDB、pcapng 读写与 cryptography 依赖，返回码 0 表示通过）
- 目标机器运行实时抓包仍需管理员权限与已安装的 Npcap；Npcap 安装包不随仓库分发，请从官网下载

## 已知限制

- Windows 为完整验证平台；Linux/macOS 的 libpcap 后端与权限检测已实现但未实机验证。
- 未实现 IPv4/IPv6 分片重组；HTTP/2、HTTP/3/QUIC、WebSocket、SMB 等尚未深度解析。
- TLS 解密需要捕获到完整握手且密钥日志包含对应会话密钥；TLS 1.0 隐式 IV 暂不支持；解密后的 HTTP/2 明文按文本/Hex 展示。
- 单包 HTTP 解析针对头部完整的报文；跨包分段/非首分段在列表中可能回退显示为 TCP，完整请求响应请通过“会话/流 → 跟踪会话”查看。
- 校验和只写入字段状态（`*.checksum.status`），不默认生成专家错误，避免本机校验和卸载造成误报。
- 插件为进程内 Python 代码，无沙箱隔离，请仅加载可信插件。
- 远程抓包需要本机具备可执行的 SSH/远端命令环境，且远端已安装 tcpdump 或 dumpcap。
- 名称解析的 DNS 映射仅来自当前会话捕获到的响应，内置 OUI 仅为常用厂商子集。
- 着色规则仅支持按显示过滤表达式匹配前景/背景色；自动更新检查尚未实现；崩溃恢复快照仅覆盖界面实时抓包期间（每 10 秒）。

## 声明

请仅对已获授权的网络与流量进行抓包分析。Npcap 为第三方软件，其安装与使用需遵循 Npcap 自身的许可协议。
