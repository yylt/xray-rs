# 使用说明

默认语言：中文 | [English](./usage.en.md)

本文基于当前 `src/` 的实现，说明如何使用 `xray-rs` 主程序，以及如何理解配置文件结构。README 以概览为主，本文件提供更细的用法说明。

## 1. 构建与运行

### 1.1 构建

```bash
cargo build --release
```

生成的常用二进制：

- `target/release/xray-rs`

### 1.2 运行主程序

主程序 CLI 来自：

- `src/main.rs`
- `src/command/root.rs`
- `src/command/run.rs`

当前主要子命令：

```bash
xray-rs run -c config.yaml
```

也支持 YAML：

```bash
xray-rs run -c config.yaml
xray-rs run -c config.yml
```

也支持 JSON：

```bash
xray-rs run -c config.json
```

默认配置文件名：

```bash
config.yaml
```

`run` 子命令支持选择 tokio 运行时线程模型，默认 `single`：

```bash
xray-rs run -c config.yaml --thread single
xray-rs run -c config.yaml --thread multi
```

- `single`：单线程运行时（`new_current_thread`）
- `multi`：多线程运行时（`new_multi_thread`）

如果后缀既不是 `.json` 也不是 `.yaml/.yml`，当前实现会直接报错 `unsupported config format`。

### 1.3 freedom 的可选 BPF TCP 转发

默认关闭，仅在 Linux 上显式配置：

```yaml
outbounds:
  - tag: direct
    protocol: freedom
    settings:
      bpf: true
```

启用后，进程启动时使用 PATH 中的 `clang`（需包含 BPF 后端）编译内嵌 C
程序，通过 Aya 加载并挂接 sockhash；启动时不下载依赖，不调用 bpftool。
编译/加载失败会拒绝启动并输出诊断。需要内核支持 SOCKHASH、SK_SKB stream
parser/verdict、相关 helper，以及足够的 BPF 权限和 memlock 额度；最低内核
版本为 4.18（sockmap 自 4.14，`bpf_sk_redirect_hash` 与 `SO_COOKIE` 自 4.18），
低于该版本会在启动加载阶段失败并给出诊断。
通常由具备相应权限的服务账户运行；普通用户的 unprivileged BPF 不够。
省略 settings、bpf 或设置 false 时，不编译、不加载，也不要求安装 clang。

加速仅用于 HTTP CONNECT、普通 HTTP 和 SOCKS5 CONNECT 经路由选中此
freedom 出口后的原生 TCP 连接；代理自身 TLS、WS、gRPC、XHTTP、Unix 和
UDP 不适用，继续使用原转发路径。隧道中的端到端 TLS 不影响资格。
HTTP 的预读或改写数据会先按序发送，再允许 BPF 接管。
入口/出口统计包含前缀、BPF 转发和用户态回退流量。BPF 部分按现有
生命周期监视周期上报 redirect helper 接受的字节差量，结束/错误/取消时
结算；用户态部分按目标 writer 接受的字节计数。两者均不代表远端 ACK
或实际交付，不能用这些指标推断零丢失或加速收益。
挂接前失败（如映射条目已存在或容量不足）会先撤销已建条目再退回用户态
转发，前缀不会重发；已挂接后的数据面错误直接终止该连接，不做回退。

对象不 pin 到系统文件路径。SIGINT/SIGTERM 停止及任务取消释放连接条目，
最后一个运行期引用释放时卸载程序和映射；强制退出由内核回收进程 fd。
需要真实内核权限的自动测试不会包含在默认 CI 的通过计数中，需在具备
权限的 Linux 环境显式执行对应 ignored 测试，不应把回退成功当作加速验证。

## 2. 主程序启动时会做什么

`run` 命令内部会按以下顺序工作：

1. 读取配置文件并反序列化为 `Config`
2. 初始化 `DnsResolver`
3. 构建所有 outbounds，对每个 outbound 生成一个 `ConnectionSink`
4. 构建 `Router`
5. 构建并启动所有 inbounds，对每个 inbound 生成一个 `ConnectionSource`
6. 接收连接，生成 `ProxyStream`
7. 使用路由器选出目标 outbound tag
8. 尝试连接选定出站，只有均衡组可以在建连失败后尝试其他成员
9. 建立双向转发

对应源码主要位于：

- `src/command/run.rs`
- `src/app/mod.rs`
- `src/app/source.rs`
- `src/app/sink.rs`
- `src/route/router.rs`

## 3. 顶层配置结构

主配置结构定义在 `src/command/run.rs`：

```json
{
  "outbounds": [],
  "inbounds": [],
  "routing": {},
  "log": {}
}
```

四个顶层字段都是可选的，但从实际使用角度看：

- 没有 `inbounds`，程序通常不会真正接收代理流量
- 没有 `outbounds`，即使有路由也可能没有有效目标
- 没有 `routing`，则会退化为“使用第一个 outbound 作为默认目标”
- 没有 `log`，则日志输出到 stderr，级别为 info

DNS 统一使用系统解析器，无应用内 DNS 缓存。顶层 `dns`（含 hosts/servers/disableCache）不再支持，出现时配置加载会报错；请通过操作系统配置 DNS。gRPC 目标快照与 Channel 复用不属于全局 DNS 缓存，此次保持不变。

`log` 字段结构：

```json
{
  "file": "/var/log/xray-rs.log",
  "level": "info"
}
```

- `file`：日志文件路径（追加写）；缺省时日志输出到 stderr
- `level`：过滤级别 `off|error|warn|info|debug|trace`，默认 `info`

对应配置结构定义在 `src/common/rslog.rs` 的 `LogSettings`，主配置结构在 `src/command/run.rs`。

## 4. inbounds

入站配置定义在 `src/app/mod.rs` 的 `InboundSettings`：

```json
{
  "listen": "127.0.0.1",
  "port": 1080,
  "tag": "socks-in",
  "protocol": "socks",
  "settings": {},
  "streamSettings": {}
}
```

字段说明：

- `listen`：监听地址
- `port`：监听端口
- `tag`：入站标签，用于路由匹配 `inboundTag`
- `protocol`：协议类型
- `settings`：该协议自己的配置
- `streamSettings`：底层传输设置

### 4.1 当前支持的入站协议

根据 `src/proxy/mod.rs`：

- `http`
- `socks`
- `trojan`
- `vless`
- `reverse`
- `tun`（feature 打开时）

### 4.2 一个最小 socks 入站示例

```json
{
  "listen": "127.0.0.1",
  "port": 1080,
  "tag": "socks-in",
  "protocol": "socks"
}
```

`http` 与 `socks` 在当前实现中，如果没有显式提供 `settings`，会使用默认值；这在 `src/proxy/mod.rs` 的反序列化逻辑中有专门处理。

## 5. outbounds

出站配置定义在 `src/app/mod.rs` 的 `OutboundSettings`：

```json
{
  "tag": "direct",
  "protocol": "freedom",
  "settings": {},
  "streamSettings": {}
}
```

字段说明：

- `tag`：出站标签，供路由命中后引用
- `protocol`：出站协议
- `settings`：协议专属配置
- `streamSettings`：传输层配置

### 5.1 当前支持的出站协议

根据 `src/proxy/mod.rs`：

- `freedom`：直连
- `blackhole`：阻断/丢弃
- `socks`
- `trojan`
- `vless`
- `reverse`

### 5.2 最小出站示例

直连：

```json
{
  "tag": "direct",
  "protocol": "freedom"
}
```

阻断：

```json
{
  "tag": "block",
  "protocol": "blackhole"
}
```

## 6. routing

路由配置位于 `src/route/mod.rs`，主要结构如下：

```json
{
  "domainStrategy": "AsIs",
  "rules": [
    {
      "domain": ["example.com"],
      "ip": ["10.0.0.0/8"],
      "inboundTag": "socks-in",
      "outboundTag": "direct"
    }
  ]
}
```

### 6.1 domainStrategy

支持三个值：

- `AsIs`
- `IPIfNonMatch`
- `IPOnDemand`

行为概览：

- `AsIs`：优先按域名 trie 或 IP trie 直接匹配，不主动为域名解析 IP 再匹配
- `IPIfNonMatch`：域名规则未命中时，会尝试 DNS 解析，再用 IP 规则匹配
- `IPOnDemand`：可能更主动地拿目标 IP，再同时考虑域名和 IP 规则

详细路由逻辑可见 `src/route/router.rs`。

### 6.2 rules

每条规则可包含：

- `domain` / `domains`
- `ip` / `ips`
- `inboundTag`
- `port`：独立匹配目标端口，不能和其他匹配条件写在同一条规则中。支持整数 `22`、字符串 `"443"`、列表及闭区间 `"80,443,8000-9000"`，端口范围为 1–65535。
- `outboundTag` 或 `balancerTag`，二选一

注意：

- 匹配优先级为 `inboundTag` → `port` → 域名/IP → 默认出站。端口规则重叠时取第一条；没有匹配条件的规则会被忽略并记录警告。
- `domain` 与 `ip` 均支持 `file:` 前缀，表示从文件读取规则列表

例如：

```json
{
  "domainStrategy": "IPIfNonMatch",
  "rules": [
    {
      "domain": ["example.com", "file:rules/domains.txt"],
      "outboundTag": "proxy"
    },
    {
      "ip": ["10.0.0.0/8", "file:rules/ips.txt"],
      "outboundTag": "direct"
    },
    {
      "inboundTag": "socks-in",
      "outboundTag": "proxy"
    }
  ]
}
```

### 6.3 均衡组与重试

升级时删除 `routing.fallbackTags`，即使为空数组也会报错。固定出站失败不切换到其他出站。若需在多个代理间重试，请用 `balancerTag` 引用 `routing.balancers` 中的组。每个可用成员最多尝试一次，全部失败或全熔断则拒绝连接。已开始转发的连接不重试。

`adaptive` 默认每 60 秒探测一次。探测和业务建连分别计数，任一连续失败 5 次熔断，连续探测成功 3 次恢复。

## 7. dns

主程序 DNS 配置位于 `src/route/mod.rs` 和 `src/route/resolver.rs`。

示例：

```json
{
  "disableCache": false,
  "hosts": [
    "localhost:127.0.0.1",
    "file:///etc/hosts"
  ],
  "servers": [
    "1.1.1.1:53",
    "tcp://8.8.8.8:53",
    "https://dns.google/dns-query"
  ],
  "groups": []
}
```

### 7.1 hosts

`hosts` 支持两类写法：

1. 内联条目：
   - `domain:ip1,ip2`
2. 文件条目：
   - `file:///path/to/hosts`

### 7.2 servers

当前解析器支持：

- 普通 UDP：如 `1.1.1.1:53`
- TCP DNS：如 `tcp://8.8.8.8:53`
- 部分 DoH：如 `https://dns.google/dns-query`

当前实现中的限制：

- 自定义 DoH 服务器并非全部支持
- `tls://`（DoT）当前会返回不支持错误

### 7.3 cache

`disableCache = false` 时，当前 `DnsResolver` 使用固定 TTL 缓存；`true` 时禁用缓存。

## 8. streamSettings

`streamSettings` 来自 `src/transport/mod.rs`，主要包括：

```json
{
  "network": "tcp",
  "security": "none",
  "tlsSettings": {},
  "wsSettings": {},
  "grpcSettings": {},
  "sockopt": {}
}
```

当前可见能力：

- `network`
  - `tcp`
  - `ws`
  - `grpc`
- `security`
  - `none`
  - `tls`

这意味着代理协议本身与底层传输可以组合使用，例如 TCP/TLS、WS、gRPC 等。

## 9. 一个更完整的示例

```json
{
  "inbounds": [
    {
      "listen": "127.0.0.1",
      "port": 1080,
      "tag": "socks-in",
      "protocol": "socks"
    },
    {
      "listen": "127.0.0.1",
      "port": 8080,
      "tag": "http-in",
      "protocol": "http"
    }
  ],
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "socks",
      "settings": {
        "servers": [
          {
            "address": "127.0.0.1",
            "port": 1090
          }
        ]
      }
    },
    {
      "tag": "direct",
      "protocol": "freedom"
    },
    {
      "tag": "block",
      "protocol": "blackhole"
    }
  ],
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      {
        "inboundTag": "http-in",
        "outboundTag": "proxy"
      },
      {
        "domain": ["example.com"],
        "outboundTag": "direct"
      },
      {
        "ip": ["10.0.0.0/8"],
        "outboundTag": "block"
      }
    ]
  }
}
```

> 注意：不同协议自己的 `settings` 细节由各协议模块决定。本文主要说明当前总装配与顶层结构，不穷举每个协议私有字段。

## 10. 日志与排障建议

当前主程序使用 slog（经 `src/common/rslog.rs`）初始化日志。日志行为可通过顶层 `log` 字段配置：

- 不配置 `log.file`：输出到 stderr
- 配置 `log.file`：追加写入指定文件
- `log.level` 控制过滤级别，默认 `info`

常见观察点：

- `Starting xray-rs proxy`
- DNS 初始化日志
- outbound 构建日志
- inbound 启动日志
- 路由结果日志
- daemon source/sink 退出日志

建议：

- 先用最小配置验证主流程
- 若路由未命中，检查 `tag` 与 `inboundTag` 是否一致
- 若域名路由不符合预期，检查 `domainStrategy`
- 若代理出站连接失败，检查均衡组成员及其探测目标是否可达

## 11. rsdns

独立 DNS 程序 `rsdns` 已迁移至独立仓库（本仓库 `rsdns/` 目录内为独立 crate），相关使用与设计文档见该仓库的 README 与 `docs/design/`。

## 12. 相关文档

- README（中文）：[`../README.md`](../README.md)
- README (English): [`../README.en.md`](../README.en.md)
- 架构说明（中文）：[`./arch.zh.md`](./arch.zh.md)
- Architecture (English): [`./arch.en.md`](./arch.en.md)

## 13. 说明

本文基于当前源码整理，重点描述“如何运行”和“配置如何被装配执行”。如果源码更新，请以实际实现为准。
