# Usage Guide

Default language: English | [中文](./usage.zh.md)

This document is based on the current `src/` implementation and explains how to use the main `xray-rs` program and how to understand its configuration structure. The README is a high-level overview; this file provides more detailed usage notes.

## 1. Build and Run

### 1.1 Build

```bash
cargo build --release
```

Common binaries produced:

- `target/release/xray-rs`

### 1.2 Run the main program

The main CLI is defined by:

- `src/main.rs`
- `src/command/root.rs`
- `src/command/run.rs`

The primary subcommand is:

```bash
xray-rs run -c config.yaml
```

YAML is also supported:

```bash
xray-rs run -c config.yaml
xray-rs run -c config.yml
```

JSON is also supported:

```bash
xray-rs run -c config.json
```

Default config filename:

```bash
config.yaml
```

The `run` subcommand accepts a tokio runtime thread-mode option, default `single`:

```bash
xray-rs run -c config.yaml --thread single
xray-rs run -c config.yaml --thread multi
```

- `single`: current-thread runtime (`new_current_thread`)
- `multi`: multi-thread runtime (`new_multi_thread`)

If the file extension is neither `.json` nor `.yaml/.yml`, the current implementation returns `unsupported config format`.

### 1.3 Optional BPF TCP relay for freedom

Disabled by default; on Linux it can be enabled explicitly:

```yaml
outbounds:
  - tag: direct
    protocol: freedom
    settings:
      bpf: true
```

When enabled, startup compiles the embedded C program with `clang` from `PATH`
(the BPF backend is required) and loads plus attaches it through Aya; nothing is
downloaded and `bpftool` is not invoked. A compile or load failure aborts startup
with diagnostics. Required: kernel SOCKHASH and SK_SKB stream parser/verdict
support, the related helpers, BPF privileges and memlock headroom; the minimum
kernel is 4.18 (sockmap since 4.14, `bpf_sk_redirect_hash` and `SO_COOKIE` since
4.18). Older kernels fail during load with diagnostics. Ordinary accounts need
more than unprivileged BPF. Omitting `settings`, omitting `bpf`, or setting it to
false neither compiles nor loads anything and does not require `clang`.

Acceleration only applies to HTTP CONNECT, plain HTTP and SOCKS5 CONNECT that
route to this freedom outbound over native TCP. Proxy TLS, WS, gRPC, XHTTP, Unix
and UDP keep the existing forwarding path; end-to-end TLS inside a tunnel does
not affect eligibility. Buffered HTTP preread or rewritten headers are written in
order before BPF takes over. A failure before arming (for example a duplicate map
entry or exhausted capacity) undoes created entries and falls back to userspace
forwarding without replaying the prefix; a data-plane error after arming closes
that connection instead of falling back.

Inbound/outbound statistics include prefixes, BPF traffic and userspace fallback.
BPF bytes are reported as redirect-helper admission deltas during lifecycle
monitoring and settled on completion, error or cancellation; userspace bytes are
counted when accepted by the destination writer. Neither means remote ACK or
actual delivery, and these counters do not establish losslessness or speedups.

Objects are not pinned. SIGINT/SIGTERM and task cancellation release connection
entries; the last runtime reference unloads programs and maps, while a forced
exit relies on the kernel reclaiming process fds. Tests that need real BPF
privileges are ignored by default and must be run explicitly on a capable Linux
host; a fallback test passing is not proof that the BPF path was verified.

## 2. What happens at startup

Internally, the `run` command works in this order:

1. Read the config file into `Config`
2. Initialize `DnsResolver`
3. Build all outbounds and turn each into a `ConnectionSink`
4. Build the `Router`
5. Build and start all inbounds and turn each into a `ConnectionSource`
6. Accept incoming connections and wrap them as `ProxyStream`
7. Use the router to select the outbound tag
8. Connect to the selected outbound; only a balancer can retry other members on connection failure
9. Start bidirectional forwarding

Relevant source locations:

- `src/command/run.rs`
- `src/app/mod.rs`
- `src/app/source.rs`
- `src/app/sink.rs`
- `src/route/router.rs`

## 3. Top-level config structure

The main config struct is defined in `src/command/run.rs`:

```json
{
  "outbounds": [],
  "inbounds": [],
  "routing": {},
  "log": {}
}
```

All four top-level fields are optional, but in practical terms:

- without `inbounds`, the program usually will not receive proxy traffic
- without `outbounds`, routing may not have any useful target
- without `routing`, behavior falls back to using the first outbound as the default target
- without `log`, logs go to stderr at info level

DNS always uses the system resolver without an application DNS cache. The top-level `dns` field (including hosts/servers/disableCache) is no longer supported and is rejected on config load; configure DNS through the OS. gRPC target snapshots and Channel reuse remain unchanged and are separate from the global DNS resolver.

The `log` field structure:

```json
{
  "file": "/var/log/xray-rs.log",
  "level": "info"
}
```

- `file`: path of the log file (append mode); when omitted, logs go to stderr
- `level`: filter level `off|error|warn|info|debug|trace`, default `info`

The matching config struct `LogSettings` lives in `src/common/rslog.rs`; the main config struct is in `src/command/run.rs`.

## 4. inbounds

Inbound config is defined by `InboundSettings` in `src/app/mod.rs`:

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

Field meanings:

- `listen`: listen address
- `port`: listen port
- `tag`: inbound tag used by routing `inboundTag`
- `protocol`: inbound protocol type
- `settings`: protocol-specific config
- `streamSettings`: transport-layer settings

### 4.1 Supported inbound protocols

According to `src/proxy/mod.rs`:

- `http`
- `socks`
- `trojan`
- `vless`
- `reverse`
- `tun` (when the feature is enabled)

### 4.2 Minimal socks inbound example

```json
{
  "listen": "127.0.0.1",
  "port": 1080,
  "tag": "socks-in",
  "protocol": "socks"
}
```

In the current implementation, `http` and `socks` can use defaults if `settings` is omitted. This is handled explicitly in the deserialization logic in `src/proxy/mod.rs`.

## 5. outbounds

Outbound config is defined by `OutboundSettings` in `src/app/mod.rs`:

```json
{
  "tag": "direct",
  "protocol": "freedom",
  "settings": {},
  "streamSettings": {}
}
```

Field meanings:

- `tag`: outbound tag referenced by routing
- `protocol`: outbound protocol
- `settings`: protocol-specific config
- `streamSettings`: transport-layer settings

### 5.1 Supported outbound protocols

According to `src/proxy/mod.rs`:

- `freedom`: direct connection
- `blackhole`: block/drop traffic
- `socks`
- `trojan`
- `vless`
- `reverse`

### 5.2 Minimal outbound examples

Direct:

```json
{
  "tag": "direct",
  "protocol": "freedom"
}
```

Blackhole:

```json
{
  "tag": "block",
  "protocol": "blackhole"
}
```

## 6. routing

Routing config is defined in `src/route/mod.rs` and looks roughly like this:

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

Supported values:

- `AsIs`
- `IPIfNonMatch`
- `IPOnDemand`

Behavior summary:

- `AsIs`: match directly against the domain trie or IP trie, without proactively resolving domains for IP matching
- `IPIfNonMatch`: if domain matching fails, try DNS resolution and then match IP rules
- `IPOnDemand`: may resolve IPs more proactively and consider both domain and IP rules

See `src/route/router.rs` for the detailed routing behavior.

### 6.2 rules

Each rule may contain:

- `domain` / `domains`
- `ip` / `ips`
- `inboundTag`
- `port`: a standalone destination port condition. Use an integer, a decimal string, or a comma-separated list with inclusive ranges, e.g. `"80,443,8000-9000"`. Ports must be in 1–65535.
- exactly one of `outboundTag` and `balancerTag`

Notes:

- Priority is `inboundTag` → `port` → domain/IP → default. The first matching port rule wins. Rules without conditions are ignored with a warning.
- both `domain` and `ip` support a `file:` prefix to load entries from files

Example:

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

### 6.3 Balancer groups and retries

Remove `routing.fallbackTags` before upgrading, even if it is empty. A fixed outbound never switches to another outbound. To retry across proxies, use `balancerTag` to reference a group in `routing.balancers`. Each available member is tried at most once. If all fail or all circuits are open, the connection is rejected. There are no retries after forwarding starts.

By default, `adaptive` probes every 60 seconds. Five consecutive probe failures or five consecutive connection failures open the circuit; three consecutive successful probes restore the member.

## 7. dns

Main-program DNS config is defined in `src/route/mod.rs` and `src/route/resolver.rs`.

Example:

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

`hosts` supports two formats:

1. inline entries:
   - `domain:ip1,ip2`
2. file entries:
   - `file:///path/to/hosts`

### 7.2 servers

The current resolver supports:

- plain UDP, such as `1.1.1.1:53`
- TCP DNS, such as `tcp://8.8.8.8:53`
- some DoH endpoints, such as `https://dns.google/dns-query`

Current limitations in the implementation:

- not every custom DoH server is supported
- `tls://` (DoT) currently returns an unsupported error

### 7.3 cache

When `disableCache = false`, the current `DnsResolver` uses a fixed-TTL cache. When `true`, caching is disabled.

## 8. streamSettings

`streamSettings` comes from `src/transport/mod.rs` and mainly includes:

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

Visible capabilities:

- `network`
  - `tcp`
  - `ws`
  - `grpc`
- `security`
  - `none`
  - `tls`

This means protocol logic can be combined with different transport layers such as TCP/TLS, WebSocket, or gRPC.

## 9. A fuller example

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

> Note: the exact `settings` structure for each protocol is defined by the protocol modules themselves. This document focuses on the top-level assembly and runtime behavior rather than every protocol-specific field.

## 10. Logging and troubleshooting

The main program currently initializes logging with slog (via `src/common/rslog.rs`). Logging behavior is configured through the top-level `log` field:

- without `log.file`: logs go to stderr
- with `log.file`: logs are appended to the given file
- `log.level` controls the filter level, default `info`

Common things to watch for:

- `Starting xray-rs proxy`
- DNS initialization logs
- outbound build logs
- inbound startup logs
- routing result logs
- daemon source/sink exit logs

Suggestions:

- start with a minimal config to validate the main path
- if routing does not match, verify that `tag` and `inboundTag` align
- if domain routing behaves unexpectedly, check `domainStrategy`
- if proxy outbound connections fail, check group members and probe target reachability

## 11. `rsdns`

The standalone DNS program `rsdns` has moved to its own repository (the `rsdns/` directory in this repo is an independent crate). See that repository's README and `docs/design/` for usage and design documentation.

## 12. Related docs

- README (Chinese): [`../README.md`](../README.md)
- README (English): [`../README.en.md`](../README.en.md)
- Architecture (Chinese): [`./arch.zh.md`](./arch.zh.md)
- Architecture (English): [`./arch.en.md`](./arch.en.md)

## 13. Notes

This document is derived from the current source code and focuses on how to run the program and how config is assembled into runtime behavior. If the implementation changes, treat the source code as the authority.
