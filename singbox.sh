#!/bin/bash

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin${PATH:+:$PATH}"

# ┌─ 文件说明（配置地基）─────────────────────────────
# │ singbox.sh = 主程序：交互菜单 / 节点增删改 / Argo / 服务与核心管理
# │ 地基：/usr/local/etc/sing-box/{config.json, relay.json, clash.yaml, metadata.json,
# │       argo_metadata.json, core-version.lock, .singboxlite.lock}
# │       /usr/local/bin/sing-box + /etc/systemd/system/sing-box.service (openrc: /etc/init.d/sing-box)
# │ CF-A (cfa-*) 入站经本文件的 cfa-apply / cfa-remove 无头入口并入 config.json
# └───────────────────────────────────────────────
# 配置、元数据、私钥和临时文件默认仅 root 可读写。
umask 077

# 基础路径定义
# SX: 版本 1.5 —— CF-A 并入主 sing-box (cfa-* 入站, 配置地基见文件说明块);
#     [19] 优选订阅 vless 走无损参数模式逐节点出订阅; 菜单输出统一停留防闪回;
#     1.1: CRLF 自动转 LF (advanced_relay.sh 曾以 CRLF 入库, Linux 下 bash -n 判语法错误 →
#          [18] 进阶功能闪回主菜单、[13] 整组更新被拒绝); 菜单动作返回非 0 时强制停留一次
#     1.2: 进阶转发 [2]/[3] 改为一次添加一个节点 (名称必可自定义); [8] 清空补齐 rule_set
#          定义清理, 空状态不再误报"清空失败"
#     1.3: 进阶转发添加完成后按任意键返回菜单 (方向键不会串到下一次菜单输入)
#     1.4: 修复 [5] 删除落地节点永远失败 (jq 过滤器少引号 → relay/0 is not defined);
#          落地关系/对接列表改显示自定义节点名; 校验失败时打印 sing-box 原话
#     1.79.23: HY2 DER pin 且未声明 insecure=1 时拒绝导入, 支持冒号指纹;
#           卸载同时清理 s 入口看门狗; s 入口端口冲突检查补齐; s/x 优先运行本地副本。
#     1.79.22: HY2 pin 格式澄清/修复: 分享链接 pinSHA256 官方格式就是叶证书 DER
#           指纹 hex (openssl x509 -fingerprint -sha256), 生成端原本就对, 不改;
#           错在 parser 把 DER hex 塞进 sing-box certificate_public_key_sha256
#           (那字段要公钥 SPKI 的 base64, 不可互转, 塞进去永远校验失败) ——
#           改为 DER pin 丢弃+insecure, base64 SPKI pin 才映射该字段(数组);
#           advanced_relay 校验同步改认 base64 SPKI。
#     1.79.21: GitHub API 限流兜底 (NAT 共享出口 IP 额度被打光时 api.github.com 返回 403,
#           yq/sing-box/cloudflared 装不上): 查最新版 tag 改走 releases/latest 重定向,
#           sing-box/cloudflared 的 SHA256 改从 expanded_assets 页面解析, 解析不到仍拒绝安装,
#           不降级无校验; 脚本自更新查 HEAD 加超时, 限流时快速回退 main 引用不卡死。
#     1.79.20: 审计修复批 (2026-12-20 只读审计 singbox.sh 部分):
#           入站合并同 tag 新覆盖旧, inbound/UUID/密码/WS路径生成失败中止不写文件;
#           TUIC/SS YAML 改用暴露端口, BATCH_LINK_PORT 仅批量模式生效且批量结束清理,
#           修改/刷新以 metadata clientPort 保存暴露端口 (存量从链接/YAML 恢复);
#           修改确认只认 y/Y, 三合一/建节点端口/子菜单 read EOF 不再当回车或死循环;
#           sing-box 包先下载落盘校验 SHA256 再解压; CLI 未知参数报错不进菜单,
#           install-singbox/ensure-singbox 可达; 改端口名称/tag 精确 token 替换
#           (443 不误改 4433); 删除全部改 D 键 (节点<99 时 99 兼容, >=99 时 99 可单删);
#           编号 08/09 按十进制; HY2 查 UDP、SS 查 TCP+UDP 冲突;
#           全局/Argo 删除子步骤查返回值再报结果; tag/节点名拼 jq 改 --arg/--argjson。
#     1.79.19: SNI 预设恢复包仓库/大厂 CDN 域名(不删除, 仅注释提示防偷流风险),
#           与 1.79.18 新增的学校站并存, 共 36 个。
#     1.79.18: SNI 预设新增奶云同款新加坡/日本学校站 14 个 + www.swift.org;
#           默认 SNI 与各保底回退由 www.amd.com 改为 www.kyoto-u.ac.jp。
#     1.79.17: Snell 节点接入 [5] 修改节点配置 —— 之前 variant 判定为 unsupported,
#           名称/连接地址/认证信息全被拒 (只有端口能改, 因为改端口走独立的 _modify_port)。
#           现在能改: 名称 / 客户端连接地址 / 端口 / PSK / 协议版本 v5<->v6。
#           PSK 可改是重点: 泄露后不用删节点重建 (重建会换端口, 链接/Token/客户端全废)。
#           版本切换会同时清掉另一版本的互斥字段 (v6 用 mode, v5 用 obfs_mode),
#           切 v6 前校验 psk >= 12 字节, 免得切完启动失败。
#           改完后同步重建 clash.yaml 的 psk/version/mode 并重新输出链接。
#     1.79.16: Snell 贯通进阶转发 —— [1] 落地机生成 Token / [3] 中转机导入链接都认 snell 了。
#           1) 落地机出站构造器新增 snell 分支: 入站 v5 → 出站 version 4
#              (sing-box 出站只接受 4 / 6, 不支持 v5 的 QUIC 代理模式, 写 5 必 check 失败),
#              入站 v6 → 出站 version 6 + mode; 有 obfs 时一并带过去。
#           2) parser.sh 新增 snell:// 解析 (version/reuse/mode/obfs-mode/obfs-host),
#              同样做 5→4 映射, 并在 psk 长度 (12-255) 与 v4/v6 字段互斥上做严格校验。
#           3) 导入 schema 加 snell 模式; 导入前先判中转机内核是否 >= 1.14,
#              否则会等 _restart_checked 失败后才回滚, 报错原因说不清。
#           4) 中转入口扫描 (_list_reusable_inbounds) 收录 snell, 前端提示标"不建议前端 (无 TLS)"。
#     1.79.15: [4] 更多协议 新增 Snell (v5 / v6), 放在第一位, 原 1-5 顺延为 2-6:
#           用 sing-box 原生 snell 入站 (1.14.0 起才有), 不额外起进程、不需要证书。
#           v5 线路层等价 v4 (sing-box 不支持 v5 的 QUIC 代理模式), 兼容 Surge 5 /
#           小火箭 / Stash / mihomo; v6 是新版, 客户端要求高且与 v5 不互通。
#           内核低于 1.14 时菜单该行标红提示, 选中后直接拒绝并指路 [15] 升级内核
#           (而不是等 sing-box check 报错再回滚)。
#           输出: snell:// 链接 (Surge / 小火箭 / sing-box 1.14+) + Clash/mihomo YAML 片段。
#           Snell 没有通用分享链接、v2rayN 不支持, 界面上明确写了这点。
#           注意: Snell 无 TLS / 无 Reality, 抗封锁弱于 Reality, 定位是「Surge 系补充协议」。
#     1.79.14: 回滚 1.79.13 的「聚合订阅出 Clash」—— 恢复成只出 Base64 聚合订阅。
#           回滚原因: 实际使用时打印的 scp 命令行里 server_ip 为空, 显示成
#           `scp root@:/usr/local/etc/sing-box/clash-client.yaml .`, 没有实用价值;
#           且 Clash 配置只能靠"下载文件再导入", 不像 Base64 那样复制粘贴就能用,
#           流程反而更绕。要恢复该功能可 `git revert` 本提交, 顺便把 server_ip
#           取值的时机修掉 (它在 _view_nodes_dispatch 里不是局部变量, 某些路径下为空)。
#     1.79.13: [3] 查看节点 的聚合订阅一次出两份 —— Base64 和 Clash 一起给:
#           原来只出聚合 Base64 (v2rayN / 小火箭那套格式), Clash 系客户端
#           (FlClash / Clash Verge / mihomo) 不认 base64 URI 列表, 导入必失败。
#           现在 y 之后除了 Base64, 还会生成 /usr/local/etc/sing-box/clash-client.yaml:
#           从服务端自用的 clash.yaml 删掉 port / socks-port / mixed-port /
#           external-controller / secret / dns / tun 这七组客户端用不到的字段
#           (留着会和客户端自己的 TUN、端口打架), 只保留 proxies / proxy-groups / rules,
#           并打印 scp 下载命令 —— FlClash 里「配置 → 添加 → 从文件导入」即可。
#           覆盖 普通 + Argo 节点; CF-A 由 cf_lite.sh 单独管理, 不在 clash.yaml 里, 会提示。
#           没 clash.yaml / 缺 yq / 0 个节点 三种情况都只提示不报错, 不留半成品文件。
#     1.79.12: 修 [K] 在「没装 sysctl 命令」的系统上直接报"环境不支持":
#           ① _nt_get 先用 sysctl, 取不到就退回读 /proc/sys/xxx —— 极简系统
#              (Alpine 精简镜像 / 自定义 rootfs) 常常根本没装 procps,
#              原来所有读取都走 sysctl, 于是整个 [K] 被误判成不可用
#           ② 可写性探针改为多键轮询 (tcp_congestion_control / somaxconn /
#              tcp_mtu_probing / tcp_rmem / rmem_max), 某个键不存在不再直接判失败
#           ③ 报错区分"一个键都读不到"(/proc/sys 未挂载) 与"能读不能写"(宿主锁定)
#           ④ 菜单: 缓冲组未启用时不再显示"设定 XMB 未生效", 改为中性 (未启用)
#     1.79.11: [K] 菜单顶部改为显示「当前生效的缓冲上限」, 并给出内核真实值:
#           原来顶部固定写"自动档位 32MB", 手动设成 128MB 后顶上还是 32MB, 看着像没生效。
#           现在顶部写"缓冲上限: 手动 128MB (自动档位 32MB)",
#           "当前内核"行加一项 TCP 窗口=XMB —— 这是 tcp_rmem 第三值的真实读数,
#           与设定值不符时标红并注明"未生效" (容器锁定 / 写入被拒时一眼可见)。
#           同时去掉 [2]/[6] 里重复的值显示, 避免同一信息出现三次。
#     1.79.10: [K] 缓冲组改为「按档位直接设置」, 并新增 [6] 手动指定上限:
#           ① 撤销 1.79.9 的「只升不降」—— 原值大就永远保留, 档位等于形同虚设,
#              行为不直观。现在按内存档位直设 (244MB→8MB / 256~512MB→16MB / ≥512MB→32MB),
#              本机原值更大时只给一行提示, 不阻止, 想保留就用 [6] 手动指定
#           ② 新增 [K] → [6] 手动指定缓冲上限 (1MB ~ max(内存/2, 32) 且不超过 512MB),
#              存 /etc/sx-net-tune/buf.manual, 优先级高于档位; [6] → [2] 可恢复自动档位
#           ③ 保留 1.79.9 的两条硬修复: 写完回读校验 (容器里 net.core.* 会静默失效)、
#              关闭时只还原 conf 里确实写过的键
#     1.79.9: 修 [K] 在真实机器上跑出来的两个问题 (线上实测发现):
#           ① 缓冲组「只升不降」—— 供应商常已把 tcp_rmem 上限调到几十 MB,
#              旧逻辑按内存分档硬写 8MB, 等于把接收窗口砍到 1/9 (实测 77MB → 8MB)。
#              现在上限取「档位值」与「本机当前值」的较大者, 只提升不降低;
#              没变化的键不写、也不记原值, 避免关闭时把本机原值改成内核默认值
#           ② 写入必须回读校验 —— LXC/OpenVZ 里 net.core.* 常常「返回 0 但值不变」,
#              只看退出码会把没生效的当成成功。现在写完读回比对, 不一致就报"写入无效"
#           另外: 关闭时只还原「本组确实写过」的键 (从 conf 文件读), 不再无脑还原整组,
#           避免「全部关闭」把从未启用过的 buffer 组参数重置成内核默认值;
#           缓冲组已启用时重新启用会先还原原值再重算, 可自动修好被旧版写小的机器;
#           (以上"只升不降"与"先还原再重算"两条, 1.79.10 已按需求撤销)
#           内核没有 net.core.default_qdisc 键时 (容器/裁剪内核) 只启 BBR 并说明原因
#     1.79.8: 修 [K] 内核网络调优在 Debian / Alpine 上误报「当前环境不支持修改内核参数」:
#           ① 去掉 [ -w /proc/sys ] 预判 —— procfs 目录权限位是 dr-xr-xr-x,
#              这个判断在正常 root 环境下也会假阴性, 真实写入测试根本没跑到
#           ② 改为逐键真写 (sysctl -w 失败再直接写 /proc/sys/xxx), 一项都写不进才算失败
#           ③ 不再依赖 sysctl -p (busybox 对 "key = value" 解析不保证), 逐键立即生效
#           ④ 补写 /etc/sysctl.conf 标记块 —— Alpine openrc 只读这个文件, 不读 sysctl.d,
#              否则重启后调优会丢失 (与 [S] TCP 时间戳同一套做法)
#           ⑤ 失败时输出具体原因 (sysctl 缺失 / 写入被拒) 与自查命令
#     1.79.7: 进阶功能 [16] 新增 [K] 内核网络调优 (三组独立开关):
#           ① FQ + BBR 队列/拥塞控制 (内核无 BBR 时只启用 fq/fq_codel 并提示)
#           ② 内存自适应读写缓冲窗口 (<256MB→8MB / 256~512MB→16MB / ≥512MB→32MB,
#              按 cgroup memory.max/high 取真实可用内存, 容器里不会误判)
#           ③ UDP/QUIC 队列 + netdev_max_backlog + tcp_slow_start_after_idle=0
#              + tcp_mtu_probing=1
#           关闭即删对应 sysctl.d 文件并按 /etc/sx-net-tune/orig.env 还原原值;
#           容器 / 只读 /proc/sys 环境直接拒绝, 不假装成功; 卸载时一并清理。
#     1.79.6: 修「纯 IPv6 机器创建节点时服务器地址变成 127.0.0.1」:
#           ① _probe_ip_family 由「2 源 + 2s 超时」改为「4 源 + 4s 超时」——
#              2 秒跑完 DNS+TCP+TLS 在跨境链路上基本不够, v6 常常整族超时;
#              并先看本机有无该族全局地址, 纯 v6 机器直接跳过 v4 探测, 避免卡 16 秒
#           ② _get_public_ip 两族都失败时退回网卡全局地址 (VPS 上通常就是公网地址),
#              不再把 127.0.0.1 一路传进分享链接
#           ③ _resolve_server_ip / _init_server_ip 失败时不再把地址族标记成"已解析",
#              网络恢复后本次会话还能重试; 127.0.0.1 不再当作有效值回灌
#           ④ 菜单启动时直接打印 IPv4/IPv6 探测结果, 不用去翻 public_ip.cache
#     1.79.5: 撤销 1.79.4 的依赖健壮性改动 (Debian EOL archive 源 / yq 多路兜底 /
#           unzip 移出关键依赖) —— 该问题只在 Debian 11 这类已 EOL 的系统上出现,
#           不值得为它扩大改动面。功能等同 1.79.3, 仅抬版本号, 避免已升到 1.79.4
#           的机器在 [13] 更新时被判成降级。
#     1.79.3: 修 CF-A 节点在 IPv6 源站下不通 (解析对但连不上):
#           ① cfa-* 入站的 listen 由 0.0.0.0 改为 "::" —— 原来只绑 IPv4,
#              CF 按 AAAA 回源时连不进来 (主脚本建节点一直用 "::", CF-A 是漏网的)
#           ② [4] 修改配置 增加 [5]「重新应用本机入站 + 刷新 DNS」: 升级后跑一次
#              即可把旧入站的监听地址改过来, 不必删节点重建
#           ③ 自检失败且源站是 IPv6 时, 提示放行 ip6tables (安全组之外本机也可能拦)
#     1.79.2: CF-A 跟随「入口地址探测」的地址族偏好 (纯 IPv6 下不再写错 DNS):
#           ① cf_lite.sh 的公网 IP 探测改为按族探测 (curl -4 / -6), 读同一个
#              /usr/local/etc/sing-box/node_ip_pref; 选 IPv6 优先时直接用 v6
#           ② IPv4 出口经 WARP 时 (纯 v6 机唯一的 v4 通路), 拿到的是 104.28.x
#              (Cloudflare 自家网段), A 记录指向它 CF 回源必然失败 → 有原生 v6
#              就自动改走 v6 并提示
#           ③ DNS 记录按地址族写 A / AAAA (原来硬编码 A), 切换族时清理同名旧记录;
#              cf_get_dns 同时认 A 与 AAAA; detect_nat 认 inet6
#           ④ CF-B (Argo) 节点信息/创建页显示当前入口地址探测偏好与本机地址
#     1.79.1: 回滚 1.79 —— 那一版加过一层「前置」(outbound.detour), 但方向与需求相反:
#           实现的是「入口 → 前置 → 落地」, 需要的是「前置 → 本机 → 落地」(入口侧前置),
#           而入口是客户端连的那一端, 本机无法把自己插到前置后面, 已整组撤销。
#           本版功能等同 1.78, 仅用于解开「本地 1.79 / 仓库 1.78 → 拒绝自动降级」的卡点。
#     1.78: 卸载清理解析改为全自动 —— 原来指向他机时逐条弹 y/N, 都卸载了还挨个问;
#           现在能删的直接删 (只删仍指向本机的), 指向他机/记录不存在/删除失败的
#           收进清单, 卸载末尾一次性列出, 提示去 CF 后台处理; 全清干净则无提示。
#           云端清理挪到删除 /etc/sing-box-cf-lite 之前 (凭据只在该目录时也能认证)。
#           清理能力同时保留在 证书管理 [4], 不卸载也能主动清
#     1.77: 证书子域名解析相关三处修正:
#           ① API Token 模式从不落盘 → 现在 token 单独存 certs/cf_token (600),
#              证书管理 [4] 清理解析时用它认证
#           ② 云端清理被 2>/dev/null 包住, 而 _info/_warn 全走 stderr → 整段静默,
#              删了哪条/跳过哪条完全看不到
#           ③ 按记录类型 (A/AAAA) 分别与本机 v4/v6 比对, 不再拿单一地址硬比,
#              避免 v6 环境下 v4 解析被误判成"指向他机"而保留
#     1.76: 修「[16]→[B] 选了 IPv6 优先, 创建节点仍填 IPv4」——
#           _get_public_ip 开头直接返回会话缓存 $server_ip, 只要之前取过一次地址,
#           后面改偏好永远拿到旧族; 现在 _get_public_ip 每次按当前偏好重新解析,
#           并用 _server_ip_family 记录「这次解析用的哪族」, 偏好一变 _resolve_server_ip
#           立即重解析 (无需重开脚本)。另: 缓存里首选族为空时补一次实时探测,
#           避免开机时 v6 未就绪导致缓存 v6=空、之后一直回退 v4
#     1.75: 清理过时的 xray 字样 —— CF-A 早已并入主 sing-box (单核), 菜单却还写
#           「CF Origin Rules 版 (xray + ...)」; 另修 [19] 优选订阅里 "xray-vless" 这种
#           把 xray 当前缀拼在协议名前的残留标签; 删除节点相关提示同步去掉 Xray
#     1.74: 节点名后缀改用对外(暴露)口 —— 填 443:33000 时名字显示 AnyTLS-33000,
#           与客户端实际连接端口一致; 之前显示内部监听口 443, 看名字配客户端容易填错。
#           单填端口时两者相同, 行为不变; VLESS-TCP / Socks 不支持内外分离, 保持原样
#     1.73: 补上 v1.72 漏改的一处 —— Any-Reality 输出分享链接时仍传内部口, 导致
#           填 443:31000 时屏幕上的链接是 443 (配置与 metadata 里的链接是对的)。
#           现在与 AnyTLS 一致: 监听内部口, 链接用暴露口
#     1.72: AnyTLS 菜单去掉「同时创建」—— 它固定占用 port+1, NAT 场景第二个节点常连不通,
#           且两节点共用同一 SNI/密码, 收益有限; 现在只有 [1] Any-Reality / [2] AnyTLS,
#           想两个都要就建两次(端口各自指定)。顺带修 AnyTLS/Any-Reality 忽略「内部:暴露」的问题:
#           之前把对外端口当成监听端口, 现在监听内部口、链接用暴露口(与 WS+TLS 一致)
#     1.71: 更多协议菜单去掉 [3]/[4] 的「可套 CDN」标注 (容易误解为脚本会自动套),
#           改为底部一行指路: 套 CF/CDN 用主菜单 [2], 并注明 CF-A/CF-B 均只建 VLESS
#     1.70: 协议菜单去重与措辞校正 —— [4] 更多协议的【证书】栏与 [1] 重复, 删掉只留一行指路
#           (编号回到 [0-5]); 各协议标注「免证书 / 需证书」, 并修正「都不如 Reality」与
#           Any-Reality 自相矛盾的提示; 选「已申请证书」时会明确告知 SNI 被证书域名替换
#           (此前伪装域名白填一句解释都没有); 过时的「[6] 一键申请」路径统一改为 [1]→[7]
#     1.69: 添加节点菜单 (sx→[1]) 直接给出证书入口 —— 新增 [7] 一键申请证书 / [8] 证书管理
#           (原来只在 [4] 更多协议里, 建 HY2/TUIC 时看不到「暂无证书」, 容易以为只能用自签);
#           [2] Hysteria2 标注「需 UDP 可用」(HY2 是 QUIC over UDP, 与 TUIC 同理);
#           清理批量创建里永远不可达的分支 (2/3/4/5/7/9, 白名单只放行 1/6/10) 与重复校验
#     1.68: 批量 / 三合一 也支持复用已申请证书 —— 原来批量模式一律静默自签,
#           已申请证书在「三合一」和「批量创建」里完全用不上; 现在向导里问一次
#           (BATCH_CERT_MODE), 统一套用到本次创建的所有节点; 单节点文案同步标注
#           Hysteria2 / AnyTLS / TUIC 都支持「自签 / 已申请证书」
#     1.67: 本机公网 IP 一览 + 节点地址探测偏好 —— 主菜单 / [14] DNS / [16] 头部显示
#           显示「公网」IPv4+IPv6 (curl 探测, 缓存 public_ip.cache 10 分钟; 探测失败才退回
#           网卡地址并标注 "(网卡)") —— NAT 小鸡网卡上只有 10.x, 不能拿它当本机 IP;
#           [16]→[B] 新增「入口: 节点地址探测」IPv4/IPv6 优先 (状态文件 node_ip_pref),
#           解决「设了 v6 优先但创建节点默认 IP 仍是 v4」—— 节点地址来自 _get_public_ip
#           的 curl 探测, 与 DNS 策略无关; 现在按该偏好先探测对应族, 失败回退另一族
#     1.66: 中转 [R] 清空补一道保险 —— 删 <tag>.pem/.key 前先比对主配置 inbound tag,
#           主/中转 tag 同构 (xxx-in-端口) 万一撞名也不会误删主节点证书
#     1.65: 卸载补两处残留 —— acme.sh 安装时自带的续期 cron 行 (此前只删本脚本那条);
#           ~/.acme.sh/account.conf 里明文保存的 SAVED_CF_Token/Key/Email 一并抹除;
#           无证书索引时也照样清 cron 与凭据残留
#     1.64: 删节点不再清理 CF 凭据 —— CF-A (cf_lite.sh do_delete_node) 删节点时保留
#           cf_account.json; CF-B (Argo 卸载) 也不再删共用的凭据文件。邮箱/API Key 只在
#           卸载脚本时清理, 删节点只清节点本身 + 云端资源
#     1.63: 删除节点只清节点本身 —— 已申请证书 (certs/) 与 CF 邮箱/Key 一律保留, 云端解析不动
#           (自签证书仍随节点删除: 每个节点独有, 下次创建自动重建); 卸载脚本改为一次性清理
#           云端解析 + 本地证书/私钥/acme.sh 记录/CF 凭据 (云端只删仍指向本机的记录)
#     1.62: AnyTLS 协议选择文案去掉 "可用但特征弱" 的误导性评价, 改为 "自签证书 / 已申请证书"
#           (该协议并不弱, 且本来就支持复用 [6] 申请的证书)
#     1.61: 一键申请证书的邮箱提示改为 "Cloudflare 邮箱 (账号邮箱)" (本就是 CF 账号邮箱, 兼作
#           Let's Encrypt 通知); 与 CF-A/CF-B 双向打通 —— 已存 cf_account.json 时默认复用邮箱 +
#           Global API Key (选项 3); 手动输入的 Global API Key 验签通过后回写凭据文件 (仅同邮箱)
#     1.60: 更多协议新增 [6] 一键申请证书 (Cloudflare 自动解析 + acme.sh DNS-01 + 自动续期)
#           + [7] 证书管理; 创建需要证书的节点可选「使用已申请证书和域名」
#     1.59: SNI 预设列表按实测总延迟升序编号 (失败排最后), 带延迟缓存与 [22] 重新实测
#     1.58: SNI 预设列表加内置兜底 + 紧凑布局 (18 行内), 修只显示 [22] 的问题
#     1.57: SNI 优选菜单改为 1=预设列表(内含一键检测全部) / 2=自定义 / 3=检测当前, 全数字编号
#     1.56: SNI 优选取代预设为 pypi/crates/mozilla/debian/alpine/rubygems/brew/rust/cpan + 名校; 检测增加 TLS 握手延迟(ms) 与批量测速
#     1.55: 新增 [6] 伪装域名(SNI)优选 (持久化到 default_sni, 所有直连创建默认用它); 修 DNS 查看一闪而过
#     1.54: 修 AnyTLS 协议菜单显示原始转义码 (echo 少了 -e), 改为纯文本标注
#     1.53: 端口统一写法提示从 [4] 移到 [1] 创建节点菜单 (所有入口同一套写法, 不必重复)
#     1.52: [4] 更多协议 去掉逐行长标注, 改为顶部统一提示 (直连首选 Reality, 其余属补充协议)
#     1.51: AnyTLS 协议选择重新编号为 1=Any-Reality / 2=AnyTLS / 3=两个都建 (逗号写法仍兼容)
#     1.50: AnyTLS / Trojan 证书改为全自动自签名; AnyTLS 默认选 Reality (回车即 Reality)
#     1.49: 中转补 AnyTLS 导入校验 (此前 anytls 链接能解析但被 schema 拒); 修 Trojan-WS 校验表达式; 入口列表加"是否适合做前端"标注
#     1.48: [4] 更多协议 新增 [4] Trojan + WS + TLS, SS-2022 顺延为 [5]
#     1.47: [4] 更多协议 按直连推荐度重排并标注 (1 AnyTLS / 2 TUIC / 3 WS-TLS / 4 SS-2022)
#     1.46: 修复 SS 链接端口为空 (client_port 被插进 if shadowtls 内部导致普通 SS 取不到端口 -> 客户端显示 -1)
#     1.45: 去掉手动节点的 "如何开启 Cloudflare CDN 优选" 长篇提示 (与 [2] 一键套CF 自动流程重复)
#     1.44: VLESS-WS-TLS 简化: 伪装域名回车用默认, 证书固定自动自签名; [4] 菜单文案更新
#     1.43: 手动节点不再输出"CF优选专用链接" (与 [2] 一键套CF 的自动配置冲突/误导), 只给直连链接
#     1.42: SS-2022+ShadowTLS v3 建完补 sing-box JSON 配置 + 说明(无标准单行链接), 不再"看起来什么都没输出"
#     1.41: parser.sh 新增 anytls:// 链接解析 (中转可直接粘贴导入 AnyTLS 落地)
#     1.40: 恢复手动创建 4 个协议 (SS-2022 / AnyTLS / TUIC / VLESS-WS-TLS), 挂在 [1] 的 [4] 更多协议; 端口写法与 [1]/[2] 一致
#     1.39: 端口提示统一为"(内部:暴露, 单填=内外一致, 回车=随机 30000-50000)"; 单节点创建也支持回车随机
#     1.38: 创建节点[1]/[2]/[3] 与删除节点后加停留, 防链接被主菜单 clear 擦掉
#     1.37: 单节点创建支持 "内部:暴露" 端口写法 (NAT 机器免手动改客户端端口), 覆盖 Reality/HY2/WS/gRPC/Trojan
#     1.36: 三合一端口输入改为宽容解析 (全角冒号/逗号/多余空格/CR 均可), 不再依赖 tr+xargs, 失败时回显收到的值
#     1.35: 修复 [1] 策略菜单被命令替换吞掉 (输出改 stderr); 修复 [6] 彻底移除 WARP 因 jq 引号未转义而失败
#     1.34: WARP 接管新增"解析策略"(双栈/优先v4/优先v6/仅v4/仅v6), 用 resolve 动作实现
#     1.33: 卸载补全 3 处漏点 (sing-box-relay 服务 / [S] sysctl 改动 / ~/.cloudflared 证书)
#     1.32: [16] 落地/中转/第三方节点导入 归入【进阶功能】组
#     1.31: 主菜单重排 —— 编号连续(1-18)、两列对齐、卸载移到最后
#     1.30: 新增 [S] TCP 时间戳开关 (治"电脑WiFi通/手机5G不通"), 区块更名【出口与网络优化】
#     1.29: 服务重启/停止菜单的 sing-box-cf 旧服务改为"存在才显示", 无则 Argo 顺位为 [2]
#     1.28: 服务重启/停止菜单收尾 (标题居中、说明列对齐、Argo 提示随动作变化)
#     1.27: 出口优化排序/对齐收尾 ([9] WARP → [B] 直连地址族 → [T] 排障 + 状态汇总行)
#     1.26: 撤掉 WARP [5] 刷出口地区 (实测 anycast 出口锁死在本机最近 PoP, 换端点也摇不动)
#     1.25: [5] 刷出口地区 改为"逐个换端点"探测 (重启只换同 PoP IP 池, 换端点才可能换地区)
#     1.24: WARP 菜单新增 [5] 刷出口地区 (反复重连直到命中目标地区), 彻底移除顺延为 [6]
#     1.23: 撤掉 WARP [6] 一键换 IP (实测重注册不改公网出口, 出口由 anycast/NAT 池决定)
#     1.22: WARP 菜单新增 [6] 一键换 IP (注销旧账户→重注册→自动还原接管规则)
#     1.21: 修正 WARP 口径说明 —— 自定义规则是"命中走 WARP, 其余走直连"; 只有全量接管才是"未命中走 WARP"
#     1.20: [U]/[V] 收进 [T] 中转排障, 主菜单只留 [B] 与状态汇总 (出口优化更清爽)
#     1.19: 修正提示里过期的 [R-1] 指向(现为 [8]→[1]); [U]/[B]/[V] 返回键统一为 0 ([U] 的关闭改为 4)
#     1.18: [B]/[V] 改用 domain_resolver (sing-box 1.12+ 已废弃 domain_strategy, 1.13 直接 FATAL)
#     1.17: WARP 自定义规则改用专用 rules/warp.json; 与落地规则集撞名时自动改 warp- 前缀并保留原定义
#     1.16: 去掉"入口直连兜底"自动注入 (它会让 WARP 接管永远轮不到), 并清理历史残留
#     1.15: 进阶转发新增 [B] 本机直连地址族 (作用于 config.json 的 direct 出站, 治 v4 送中)
#     1.14: [V] 文案纠正(该字段作用于"中转机→落地"的解析) + 无对应地址族时拒绝设置, 避免整条链路断流
#     1.13: 进阶转发新增 [V] IPv4/IPv6 优先 (domain_strategy 一次性作用于全部落地出站, 校验失败自动回滚)
#     1.12: 修复"落地节点名称一闪而过无法改名"(粘贴残留吃掉输入) 与 #片段中文解码乱码 (\\x 少一层转义)
#     1.11: [U] 的"换落地"[3] 修好 —— 原来已配置时复用旧落地, 等于空操作
#     1.10: [U] UDP 转发开启时自动给 vless 落地补 packet_encoding=xudp (否则 sing-box 报 UDP is not supported), 并拒绝 trojan/http 落地
#     1.9: 进阶转发新增 [U] UDP 转发开关 (NAT 小鸡禁 UDP 时把 DNS/QUIC 交给落地走 TCP 隧道)
#     1.8: [4] 落地模式改为按规则里的 rule_set 判定 (旧版读 relay_links.json 的 relay_mode, 会误报"全局兜底")
#     1.7: 修复主菜单 [8] 查看运行状态"打不开" (打印完立刻 return, 被下一轮 clear 擦掉) -> 加停留
#     1.6: 规则整理时 reject 规则恒排第一 (供"拒绝 QUIC"这类动作规则常驻); 绑定入口不再删 reject 规则
#     1.5: 进阶转发菜单重排 (8=分流管理 / R=清空 / 9=WARP / 10=端口转发, 四组分区);
#          中转规则与 WARP 接管规则顺序规范化 + 仅分流入入口补直连兜底, 两套互不抢占
export SCRIPT_VERSION="1.79.23"
export DEFAULT_SNI="www.kyoto-u.ac.jp"
export WS_EARLY_DATA_SIZE="2560"
export WS_EARLY_DATA_HEADER="Sec-WebSocket-Protocol"
SELF_SCRIPT_PATH="$(readlink -f "$0")"
SCRIPT_DIR="$(dirname "$SELF_SCRIPT_PATH")"
SINGBOX_DIR="/usr/local/etc/sing-box"
# SX: 自动证书 (Cloudflare DNS-01 + acme.sh) 落位
CERT_STORE_DIR="${SINGBOX_DIR}/certs"
CERT_INDEX_FILE="${CERT_STORE_DIR}/managed.json"
CERT_RELOAD_SCRIPT="${SINGBOX_DIR}/cert-reload.sh"
ACME_HOME="${ACME_HOME:-${HOME:-/root}/.acme.sh}"
CF_API_BASE="https://api.cloudflare.com/client/v4"

# SX: 伪装域名(SNI)优选 —— 若用户保存过默认值, 开机即用
if [ -s "${SINGBOX_DIR}/default_sni" ]; then
    _SNI_SAVED=$(head -n1 "${SINGBOX_DIR}/default_sni" 2>/dev/null | tr -d '[:space:]')
    [ -n "$_SNI_SAVED" ] && export DEFAULT_SNI="$_SNI_SAVED"
    unset _SNI_SAVED
fi
SINGBOX_FIXED_VERSION="1.13.21"
SINGBOX_CORE_LOCK_FILE="${SINGBOX_DIR}/core-version.lock"
GITHUB_RAW_BASE="https://raw.githubusercontent.com/XIEBROxzz/sx-cf-lite/main"
GITHUB_REPO_API="https://api.github.com/repos/XIEBROxzz/sx-cf-lite"
SCRIPT_UPDATE_URL="${GITHUB_RAW_BASE}/singbox.sh"

# --- 核心工具函数 ---

# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'
ORANGE='\033[0;33m'

# 打印消息函数
_info() { echo -e "${CYAN}[信息] $1${NC}" >&2; }
_success() { echo -e "${GREEN}[成功] $1${NC}" >&2; }
_warn() { echo -e "${YELLOW}[注意] $1${NC}" >&2; }
_warning() { _warn "$1"; } # 别名兼容
_error() { echo -e "${RED}[错误] $1${NC}" >&2; }

# 输出后统一停留 —— 防上层菜单循环顶部 clear 把结果瞬擦掉(实测报告: "出点后不停留闪回菜单")
_pause_back() {
    echo ""
    read -r -p "  按回车键返回..." _pause_back_dummy
}

# Podman 容器通常没有 NET_ADMIN，nftables 转发会由 advanced_relay.sh
# 自动降级到 sing-box 用户态转发。检测到该环境时不安装不会被使用的
# 可选包，避免 128M 容器在 apk 解包时触发 OOM。
_is_podman_environment() {
    [ -f /run/.containerenv ] && return 0
    grep -qaE 'libpod|podman' /proc/1/cgroup /proc/1/environ 2>/dev/null
}

# BusyBox flock 不支持 util-linux 的 -w 参数；两者都支持 -n。
# 使用短间隔轮询实现有界等待，保证 Alpine 与 Debian 共用同一套锁语义。
_flock_wait() {
    local fd="$1" timeout="${2:-30}" attempts i
    [[ "$fd" =~ ^[0-9]+$ && "$timeout" =~ ^[0-9]+$ ]] || return 1
    attempts=$((timeout * 10))
    for ((i = 0; i <= attempts; i++)); do
        flock -n "$fd" 2>/dev/null && return 0
        ((i < attempts)) && sleep 0.1
    done
    return 1
}

# 所有脚本组件约定使用同一把状态锁。外层事务持锁时会导出
# SINGBOXLITE_LOCK_HELD=1，避免原子写函数重复加锁造成父子死锁。
_with_state_lock() {
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" = "1" ]; then
        "$@"
        return $?
    fi
    if ! command -v flock &>/dev/null; then
        _error "缺少 flock，拒绝在无共享锁保护下修改配置；请先安装 util-linux。"
        return 1
    fi

    (
        mkdir -p "$SINGBOX_DIR" 2>/dev/null || exit 1
        exec 9>"${SINGBOX_DIR}/.singboxlite.lock" || exit 1
        if ! _flock_wait 9 30; then
            _error "等待 singbox-lite 状态锁超时，请稍后重试。"
            exit 1
        fi
        export SINGBOXLITE_LOCK_HELD=1
        "$@"
    )
}

_secure_state_permissions() {
    [ -d "$SINGBOX_DIR" ] && chmod 700 "$SINGBOX_DIR" 2>/dev/null || true
    local path
    for path in \
        "$CONFIG_FILE" "$CLASH_YAML_FILE" "$METADATA_FILE" "$ARGO_METADATA_FILE" \
        "${SINGBOX_DIR}/relay.json" "${SINGBOX_DIR}/relay_links.json" \
        "${SINGBOX_DIR}/relay_pf.json" "$SINGBOX_CORE_LOCK_FILE" "/usr/local/etc/xray/config.json" \
        "/usr/local/etc/xray/metadata.json"; do
        [ -f "$path" ] && chmod 600 "$path" 2>/dev/null || true
    done
    for path in "$SINGBOX_DIR"/*.key /usr/local/etc/xray/*.key; do
        [ -f "$path" ] && chmod 600 "$path" 2>/dev/null || true
    done
}

# 检查 root 权限
_check_root() {
    if [[ $EUID -ne 0 ]]; then
        _error "此脚本必须以 root 权限运行。"
        exit 1
    fi
}

# 编解码器 (纯 Bash 稳健实现)
_url_decode() {
    local data="${1//+/ }"
    printf '%b' "${data//%/\\x}"
}
_url_encode() {
    # [修复] 使用 jq 内建 @uri 过滤器，完美处理 UTF-8 多字节字符
    # jq 是必装依赖，@uri 以字节为单位执行标准 percent-encoding
    printf '%s' "$1" | jq -sRr @uri
}

_ws_path_with_early_data() {
    local ws_path="${1:-/}"
    # SX: 输入是完整链接(上游路径污染)时原样返回且不再叠加 ed, 防止 path= 吞链嵌套
    if [[ "$ws_path" == *"://"* ]]; then
        printf '%s' "$ws_path"
        return
    fi
    if [[ "$ws_path" == *"ed="* ]]; then
        printf '%s' "$ws_path"
        return
    fi
    if [[ "$ws_path" == *"?"* ]]; then
        printf '%s&ed=%s' "$ws_path" "$WS_EARLY_DATA_SIZE"
    else
        printf '%s?ed=%s' "$ws_path" "$WS_EARLY_DATA_SIZE"
    fi
}

_cert_sha256_hex() {
    local cert_path="$1"
    [ -f "$cert_path" ] || return 1
    openssl x509 -in "$cert_path" -noout -fingerprint -sha256 2>/dev/null | \
        awk -F= 'NR==1 { gsub(":", "", $2); print tolower($2) }'
}

_tls_insecure_params() {
    local skip_verify="$1"
    local cert_path="$2"
    local insecure_param=""
    if [[ "$skip_verify" == "true" ]]; then
        local cert_pcs=$(_cert_sha256_hex "$cert_path")
        # Xray 已在 2026-06-01 后移除 allowInsecure；同时携带
        # insecure=1 与 pcs 会让新核心直接拒绝配置。能固定自签叶证书
        # 时只使用证书指纹，无法计算时才保留旧参数作为兼容兜底。
        if [ -n "$cert_pcs" ]; then
            insecure_param="&pcs=${cert_pcs}"
        else
            insecure_param="&insecure=1"
        fi
    fi
    printf '%s' "$insecure_param"
}

_append_pcs_to_tls_link() {
    local url="$1"
    local cert_path="$2"
    [ -n "$url" ] || return 0
    [[ "$url" == *"pcs="* ]] && { printf '%s' "$url"; return 0; }

    local cert_pcs=$(_cert_sha256_hex "$cert_path")
    [ -n "$cert_pcs" ] || { printf '%s' "$url"; return 0; }

    local body="$url"
    local fragment=""
    if [[ "$url" == *"#"* ]]; then
        body="${url%%#*}"
        fragment="#${url#*#}"
    fi

    local sep="&"
    [[ "$body" != *"?"* ]] && sep="?"
    printf '%s%s%s%s' "$body" "$sep" "pcs=${cert_pcs}" "$fragment"
}

_ss_base64_encode() {
    # Shadowsocks SIP002 规范要求 Base64 编码不带填充 (No Padding)
    printf '%s' "$1" | base64 | tr -d '\n\r ' | sed 's/=//g'
}

# ── 本机公网地址 (探测 + 缓存) / 网卡地址 (兜底) ──────────────────
# SX: 显示的是「公网」IP —— NAT 小鸡网卡上只有 10.x, 拿网卡地址当本机 IP 会误导。
#     探测有网络开销, 所以缓存到 public_ip.cache (10 分钟), 菜单渲染只读文件不探测。

# 网卡全局地址 (瞬时, 不走网络) —— 只在公网探测失败时兜底
_local_iface_addr() {
    local fam="$1" addr=""
    command -v ip >/dev/null 2>&1 || { printf ''; return; }
    addr=$(ip -"$fam" -o addr show scope global 2>/dev/null \
           | awk '{print $4}' | cut -d/ -f1 \
           | grep -vE '^(fe80|fd[0-9a-fA-F]{2}:|fc[0-9a-fA-F]{2}:|::1$)' | head -n 1)
    printf '%s' "$addr"
}

_PUB_IP_CACHE_TTL=600   # 秒; 公网 IP 变化不频繁, 10 分钟足够

_public_ip_cache_file() { printf '%s/public_ip.cache' "$SINGBOX_DIR"; }

# 缓存是否新鲜 (顺带把 ts 读进 _PUB_CACHE_TS)
_public_ip_cache_fresh() {
    local f ts now
    _PUB_CACHE_TS=""
    f=$(_public_ip_cache_file)
    [ -s "$f" ] || return 1
    ts=$(sed -n 's/^ts=//p' "$f" 2>/dev/null | head -n 1)
    [[ "$ts" =~ ^[0-9]+$ ]] || return 1
    now=$(date +%s 2>/dev/null) || return 1
    [ $((now - ts)) -le "$_PUB_IP_CACHE_TTL" ] || return 1
    _PUB_CACHE_TS="$ts"
    return 0
}

# 读缓存的一族 ($1=4|6) —— 过期也照样返回上次结果, 免得缓存过期后菜单变空白
_public_ip_cached() {
    local fam="$1" f v
    f=$(_public_ip_cache_file)
    [ -s "$f" ] || return 0
    v=$(sed -n "s/^v${fam}=//p" "$f" 2>/dev/null | head -n 1)
    printf '%s' "$v"
}

# 探测两族并原子写缓存 (空值也会写入 —— "探测过但没有 v6" 与 "没探测过" 必须能区分)
_public_ip_refresh() {
    local f tmp v4 v6
    f=$(_public_ip_cache_file)
    mkdir -p "$SINGBOX_DIR" 2>/dev/null
    tmp="${f}.tmp.$$"
    v4=$(_probe_ip_family 4)
    v6=$(_probe_ip_family 6)
    {
        printf 'v4=%s\n' "$v4"
        printf 'v6=%s\n' "$v6"
        printf 'ts=%s\n' "$(date +%s 2>/dev/null)"
    } > "$tmp" 2>/dev/null || { rm -f -- "$tmp"; return 1; }
    chmod 600 "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$f" 2>/dev/null || { rm -f -- "$tmp"; return 1; }
    return 0
}

# 菜单进入时调一次: 缓存新鲜则秒过, 否则同步探测一次 (最多 ~4s, 有提示)
_ensure_public_ip_cache() {
    _public_ip_cache_fresh && return 0
    _info "正在探测本机公网 IP (IPv4 / IPv6)..."
    if ! _public_ip_refresh; then
        _warn "公网 IP 探测失败, 将显示网卡地址"
        return 0
    fi
    # SX 1.79.6: 把探测结果直接说出来 —— 建节点时默认地址是 127.0.0.1 的话,
    #     用户在这里就能看出是哪一族没探到, 不用去翻 public_ip.cache
    local v4 v6
    v4=$(_public_ip_cached 4)
    v6=$(_public_ip_cached 6)
    if [ -z "$v4" ] && [ -z "$v6" ]; then
        _warn "两族公网 IP 均未探到 (无外网出口 / DNS 不通 / 探测站点被墙)"
    else
        _info "公网 IP: IPv4 ${v4:-无}   IPv6 ${v6:-无}"
    fi
    return 0
}

# 输出一行: "IPv4 1.2.3.4   IPv6 2400:xxxx::1" —— 纯读缓存, 不发网络请求
_local_ip_line() {
    local v4 v6
    v4=$(_public_ip_cached 4)
    v6=$(_public_ip_cached 6)
    # 公网探测不到 (无网络/无该族出口) 时退回网卡地址, 并标注来源
    if [ -z "$v4" ]; then
        v4=$(_local_iface_addr 4)
        [ -n "$v4" ] && v4="${v4} (网卡)"
    fi
    if [ -z "$v6" ]; then
        v6=$(_local_iface_addr 6)
        [ -n "$v6" ] && v6="${v6} (网卡)"
    fi
    printf 'IPv4 %s   IPv6 %s' "${v4:-无}" "${v6:-无}"
}

# ── 节点地址探测的地址族偏好 (入口地址) ────────────────────────
# SX: 与 [16][B]「本机直连地址族」是两个方向 —— 那个管出站拨号用哪族,
#     这个管「创建节点时默认填哪个地址」。状态文件由 advanced_relay.sh 的 [16][B] 写入
_node_ip_pref_file() { printf '%s/node_ip_pref' "$SINGBOX_DIR"; }

_node_ip_pref() {
    local f v=""
    f=$(_node_ip_pref_file)
    [ -s "$f" ] && v=$(head -n 1 "$f" 2>/dev/null | tr -d '[:space:]' | tr 'A-Z' 'a-z')
    case "$v" in ipv6) printf 'ipv6' ;; *) printf 'ipv4' ;; esac
}

# 探测某一族的公网地址 (强制走该族, 多源轮询)
# SX 1.79.6: 原来只有 2 个源 + --max-time 2 —— 2 秒内要跑完 DNS + TCP + TLS,
#     跨境链路基本不够, 纯 IPv6 机器上经常两源全部超时, 于是 server_ip 落到
#     127.0.0.1, 建出来的节点链接里写着 127.0.0.1。现在 4 源 + 4s 超时。
#     另外先看本机有没有该族全局地址: 纯 v6 机器没有 v4 地址时直接跳过 v4 探测,
#     否则 4 个源各等 4 秒, 菜单启动能卡 16 秒。
_probe_ip_family() {
    local fam="$1" ip="" url
    local -a urls
    # 没有 ip 命令时无法判断, 直接按原逻辑探测, 不能因此判定"该族不可用"
    if command -v ip >/dev/null 2>&1 && [ -z "$(_local_iface_addr "$fam")" ]; then
        return 1
    fi
    if [ "$fam" = "6" ]; then
        urls=(https://icanhazip.com https://api64.ipify.org
              https://ipinfo.io/ip   https://ifconfig.co/ip)
    else
        urls=(https://icanhazip.com https://api.ipify.org
              https://ipv4.icanhazip.com https://ifconfig.me/ip)
    fi
    for url in "${urls[@]}"; do
        ip=$(timeout 6 curl -fsS"$fam" --connect-timeout 3 --max-time 4 "$url" 2>/dev/null) || ip=""
        ip=$(printf '%s' "$ip" | tr -d '\r\n' | awk '{print $1}')
        case "$fam" in
            4)
                if printf '%s' "$ip" | grep -qE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
                    printf '%s' "$ip"; return 0
                fi
                ;;
            6)
                # 必须含冒号 —— 有些站点出错时返回纯 hex, 会被这个正则误判成地址
                if printf '%s' "$ip" | grep -qE '^[0-9a-fA-F:]+$' \
                   && printf '%s' "$ip" | grep -q ':'; then
                    printf '%s' "$ip"; return 0
                fi
                ;;
        esac
        ip=""
    done
    return 1
}

# 公网 IP 获取 —— 严格按节点地址偏好解析, 不复用 server_ip 旧值
# SX: 之前这里第一行直接返回 $server_ip, 导致 [16]→[B] 改成「IPv6 优先」后,
#     本次会话里只要早先取过一次地址 (server_ip 已被填成 v4), 后面创建节点永远拿到 v4,
#     脚本还得提示"需重开脚本生效"。现在每次调用都按当前偏好重新解析。
_get_public_ip() {
    local pref ip first second
    pref=$(_node_ip_pref)
    if [ "$pref" = "ipv6" ]; then first=6; second=4; else first=4; second=6; fi
    # 优先用菜单启动时探好的缓存, 避免创建节点时再等一轮 curl
    ip=$(_public_ip_cached "$first")
    # SX: 缓存里首选族为空 ≠ 没有该族 —— 开机时 v6 可能还没起来, 现探一次再回退
    [ -z "$ip" ] && ip=$(_probe_ip_family "$first")
    [ -z "$ip" ] && ip=$(_public_ip_cached "$second")
    [ -z "$ip" ] && ip=$(_probe_ip_family "$second")
    # SX 1.79.6: 公网探测全失败时先退回网卡全局地址 —— VPS 网卡上通常就是公网地址,
    #     比沿用 127.0.0.1 有用得多 (NAT 机器会拿到内网地址, 但至少不是回环)。
    #     只在首次回退时提示一次, 避免每次调用都刷屏。
    if [ -z "$ip" ]; then
        if [ "$pref" = "ipv6" ]; then
            ip=$(_local_iface_addr 6); [ -z "$ip" ] && ip=$(_local_iface_addr 4)
        else
            ip=$(_local_iface_addr 4); [ -z "$ip" ] && ip=$(_local_iface_addr 6)
        fi
        if [ -n "$ip" ] && [ -z "$_PUB_IP_FALLBACK_WARNED" ]; then
            _PUB_IP_FALLBACK_WARNED=1
            _warn "公网 IP 探测失败, 已退回网卡地址: ${ip} (请确认它是公网可达地址)"
        fi
    fi
    # 兜底: 会话里已有的值。127.0.0.1 是"上次也失败"的占位, 不能再往下传
    [ -z "$ip" ] && [ -n "$server_ip" ] && [ "$server_ip" != "null" ] \
        && [ "$server_ip" != "127.0.0.1" ] && ip="$server_ip"
    printf '%s' "$ip"
}
_get_ip() { _get_public_ip; } # 别名兼容

# SX: 把 server_ip 与「解析时用的偏好」绑在一起 —— 偏好变了就重解析,
#     偏好没变才复用, 这样改完 [16]→[B] 立刻生效, 不必重开脚本
_server_ip_family=""
_resolve_server_ip() {
    local pref ip
    pref=$(_node_ip_pref)
    # 127.0.0.1 是失败占位, 不能当成"已解析"而跳过重试
    if [ -n "$server_ip" ] && [ "$server_ip" != "null" ] && [ "$server_ip" != "127.0.0.1" ] \
       && [ "$_server_ip_family" = "$pref" ]; then
        return 0
    fi
    ip=$(_get_public_ip)
    if [ -n "$ip" ] && [ "$ip" != "127.0.0.1" ]; then
        server_ip="$ip"
        _server_ip_family="$pref"
    else
        # SX 1.79.6: 探测失败时不要把族标记成"已解析" —— 原来失败也写 family,
        #     导致本次会话再也不重试, 网络恢复后仍一直显示 127.0.0.1
        _server_ip_family=""
    fi
    return 0
}

# 系统环境检测
_detect_init_system() {
    if [ -f /sbin/openrc-run ] || command -v rc-service &>/dev/null; then
        export INIT_SYSTEM="openrc"
        export SERVICE_FILE="/etc/init.d/sing-box"
    elif command -v systemctl &>/dev/null && [ -d /run/systemd/system ]; then
        export INIT_SYSTEM="systemd"
        export SERVICE_FILE="/etc/systemd/system/sing-box.service"
    else
        export INIT_SYSTEM="direct"
        export SERVICE_FILE=""
    fi
}

# 端口占用检查
_check_port_occupied() {
    local port=$1
    local proto=${2:-tcp}
    if [[ "$proto" == "tcp" ]]; then
        if command -v ss &>/dev/null; then
            ss -lnpt | grep -q ":${port} " && return 0
        else
            netstat -lnpt | grep -q ":${port} " && return 0
        fi
    else
        if command -v ss &>/dev/null; then
            ss -lnpu | grep -q ":${port} " && return 0
        else
            netstat -lnpu | grep -q ":${port} " && return 0
        fi
    fi
    return 1
}

_is_pid_running_cmd() {
    local pid="$1"
    local pattern="$2"
    [[ "$pid" =~ ^[0-9]+$ ]] && [ "$pid" -gt 1 ] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    if [ -r "/proc/${pid}/cmdline" ]; then
        tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null | grep -Fq "$pattern"
    else
        ps -p "$pid" -o args= 2>/dev/null | grep -Fq "$pattern"
    fi
}

_is_pid_file_running_cmd() {
    local pid_file="$1"
    local pattern="$2"
    local pid
    [ -s "$pid_file" ] || return 1
    pid=$(cat "$pid_file" 2>/dev/null)
    _is_pid_running_cmd "$pid" "$pattern"
}

_prepare_singbox_runtime_pid() {
    local legacy_pid_file="/tmp/sing-box.pid"
    mkdir -p "$RUNTIME_DIR" || return 1
    chmod 700 "$RUNTIME_DIR" 2>/dev/null || return 1

    if _is_pid_file_running_cmd "$PID_FILE" "$SINGBOX_BIN"; then
        rm -f -- "$legacy_pid_file"
        return 0
    fi
    rm -f -- "$PID_FILE"

    # 仅迁移能通过 cmdline 校验的旧 PID，绝不盲信 /tmp 中的内容。
    if _is_pid_file_running_cmd "$legacy_pid_file" "$SINGBOX_BIN"; then
        local legacy_pid
        legacy_pid=$(cat "$legacy_pid_file" 2>/dev/null)
        printf '%s\n' "$legacy_pid" > "$PID_FILE" || return 1
        chmod 600 "$PID_FILE" 2>/dev/null || return 1
    fi
    rm -f -- "$legacy_pid_file"
}

# 根据 inbound 类型判断其实际监听的传输层，并允许在改端口时排除自身
# 及自身的 HY2 原生 hop 子节点。
_check_port_in_singbox_file() {
    local file="$1" port="$2" proto="${3:-tcp}" exclude_tag="${4:-}"
    [ -s "$file" ] || return 1
    jq -e --argjson port "$port" --arg proto "$proto" --arg exclude "$exclude_tag" '
        def transports:
            if (.type == "hysteria2" or .type == "tuic") then ["udp"]
            elif (.type == "shadowsocks" or .type == "mixed") then ["tcp", "udp"]
            elif .type == "direct" then
                ((.network // "tcp") | if . == "tcp+udp" then ["tcp", "udp"] else [.] end)
            else ["tcp"] end;
        .inbounds[]?
        | select((.listen_port | tonumber?) == $port)
        | select($exclude == "" or (.tag != $exclude and ((.tag // "") | startswith($exclude + "-hop-") | not)))
        | select(transports | index($proto) != null)
    ' "$file" >/dev/null 2>&1
}

_check_port_in_xray_config() {
    local port="$1" proto="${2:-tcp}"
    local xray_config="/usr/local/etc/xray/config.json"
    [ -s "$xray_config" ] || return 1
    jq -e --argjson port "$port" --arg proto "$proto" '
        def transports:
            ((.streamSettings.network // .settings.network // "tcp") | ascii_downcase) as $network
            | if ($network == "quic" or $network == "udp") then ["udp"]
              elif ($network == "tcp,udp" or $network == "tcp+udp") then ["tcp", "udp"]
              elif .protocol == "shadowsocks" then ["tcp", "udp"]
              else ["tcp"] end;
        .inbounds[]?
        | select((.port | tonumber?) == $port)
        | select(transports | index($proto) != null)
    ' "$xray_config" >/dev/null 2>&1
}

_check_port_in_pf_metadata() {
    local port="$1" proto="${2:-tcp}"
    local pf_meta="${SINGBOX_DIR}/relay_pf.json"
    [ -s "$pf_meta" ] || return 1
    jq -e --arg port "$port" --arg proto "$proto" '
        to_entries[]?
        | select(.key == $port)
        | (.value.network // "tcp") as $network
        | select($network == $proto or $network == "tcp+udp")
    ' "$pf_meta" >/dev/null 2>&1
}

# 兼容旧调用；默认检查主 sing-box 的 TCP 监听。
_check_port_in_config() {
    local port="$1" proto="${2:-tcp}" exclude_tag="${3:-}"
    _check_port_in_singbox_file "$CONFIG_FILE" "$port" "$proto" "$exclude_tag"
}

# 综合端口碰撞检测：系统监听、主配置、中转配置、Xray、端口转发和
# HY2 跳跃范围统一检查；TCP/UDP 分开判断。
_check_port_conflict() {
    local port="$1" requested_proto="${2:-tcp}" silent="${3:-false}" exclude_tag="${4:-}" skip_system="${5:-false}"
    if [[ ! "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
        [ "$silent" != "true" ] && _error "端口 ${port} 无效，应为 1-65535。"
        return 0
    fi

    local protocols=""
    case "$requested_proto" in
        tcp) protocols="tcp" ;;
        udp) protocols="udp" ;;
        tcp+udp|udp+tcp|both) protocols="tcp udp" ;;
        *) protocols="$requested_proto" ;;
    esac

    local proto source
    for proto in $protocols; do
        source=""
        if _check_port_in_singbox_file "$CONFIG_FILE" "$port" "$proto" "$exclude_tag"; then
            source="主 sing-box 配置"
        elif _check_port_in_singbox_file "${SINGBOX_DIR}/relay.json" "$port" "$proto" ""; then
            source="中转 relay.json"
        elif _check_port_in_xray_config "$port" "$proto"; then
            source="Xray 配置"
        elif _check_port_in_pf_metadata "$port" "$proto"; then
            source="端口转发规则"
        elif [ "$skip_system" != "true" ] && _check_port_occupied "$port" "$proto"; then
            source="系统监听"
        fi
        if [ -n "$source" ]; then
            [ "$silent" != "true" ] && _error "${proto^^} 端口 ${port} 已被${source}占用。"
            return 0
        fi

        if [ "$proto" = "udp" ]; then
            local hop_conflict
            hop_conflict=$(_find_udp_hop_conflict_in_range "$port" "$port" "$exclude_tag")
            if [ -n "$hop_conflict" ]; then
                local c_tag c_name c_range c_mode
                IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
                [ "$silent" != "true" ] && _error "UDP 端口 ${port} 落在已有 HY2 端口跳跃范围 ${c_range} 内（${c_name}, ${c_tag}, ${c_mode}）。"
                return 0
            fi
        fi
    done
    return 1
}

_find_pf_udp_conflict_in_range() {
    local start="$1" end="$2"
    local pf_meta="${SINGBOX_DIR}/relay_pf.json"
    [ -f "$pf_meta" ] || return 1
    jq -r --argjson start "$start" --argjson end "$end" '
        to_entries[]
        | (.key | tonumber?) as $port
        | select($port != null and $port >= $start and $port <= $end)
        | select(.value.network == "udp" or .value.network == "tcp+udp")
        | [
            .key,
            (.value.name // "端口转发"),
            (.value.network_display // .value.network // "UDP"),
            ((.value.target_addr // "") + ":" + ((.value.target_port // "") | tostring))
          ]
        | @tsv
    ' "$pf_meta" 2>/dev/null | head -n 1
}

_find_udp_hop_conflict_in_range() {
    local start="$1" end="$2" exclude_tag="${3:-}"
    local conflict=""
    if [ -f "$METADATA_FILE" ]; then
        conflict=$(jq -r --argjson start "$start" --argjson end "$end" --arg exclude "$exclude_tag" '
            to_entries[]
            | select(.key != $exclude)
            | select(.value.portHopping)
            | (.value.portHopping | capture("^(?<start>[0-9]+)-(?<end>[0-9]+)$")?) as $range
            | select($range != null)
            | ($range.start | tonumber) as $other_start
            | ($range.end | tonumber) as $other_end
            | select($start <= $other_end and $end >= $other_start)
            | [
                .key,
                (.value.name // .key),
                .value.portHopping,
                ("主HY2/" + (.value.portHoppingMode // "unknown"))
              ]
            | @tsv
        ' "$METADATA_FILE" 2>/dev/null | head -n 1)
        [ -n "$conflict" ] && { echo "$conflict"; return 0; }
    fi

    local relay_links="${SINGBOX_DIR}/relay_links.json"
    if [ -f "$relay_links" ]; then
        conflict=$(jq -r --argjson start "$start" --argjson end "$end" --arg exclude "$exclude_tag" '
            to_entries[]
            | select(.key != $exclude)
            | select(.value.port_hopping)
            | (.value.port_hopping | capture("^(?<start>[0-9]+)-(?<end>[0-9]+)$")?) as $range
            | select($range != null)
            | ($range.start | tonumber) as $other_start
            | ($range.end | tonumber) as $other_end
            | select($start <= $other_end and $end >= $other_start)
            | [
                .key,
                (.value.node_name // .key),
                .value.port_hopping,
                "中转HY2/nftables"
              ]
            | @tsv
        ' "$relay_links" 2>/dev/null | head -n 1)
        [ -n "$conflict" ] && { echo "$conflict"; return 0; }
    fi

    return 1
}

# nftables 规则管理 (独立表，避免污染系统其他防火墙规则)
export NFT_TABLE="singboxlite"
export NFT_PERSIST_FILE="/etc/nftables.d/singboxlite.nft"

_nft_ensure_base() {
    command -v nft &>/dev/null || return 1
    nft list table inet "$NFT_TABLE" >/dev/null 2>&1 || nft add table inet "$NFT_TABLE" >/dev/null 2>&1 || return 1
    nft list chain inet "$NFT_TABLE" prerouting >/dev/null 2>&1 || nft add chain inet "$NFT_TABLE" prerouting '{ type nat hook prerouting priority -100; policy accept; }' >/dev/null 2>&1 || return 1
    nft list chain inet "$NFT_TABLE" output >/dev/null 2>&1 || nft add chain inet "$NFT_TABLE" output '{ type nat hook output priority -100; policy accept; }' >/dev/null 2>&1 || return 1
    nft list chain inet "$NFT_TABLE" postrouting >/dev/null 2>&1 || nft add chain inet "$NFT_TABLE" postrouting '{ type nat hook postrouting priority 100; policy accept; }' >/dev/null 2>&1 || return 1
    nft list chain inet "$NFT_TABLE" forward >/dev/null 2>&1 || nft add chain inet "$NFT_TABLE" forward '{ type filter hook forward priority 0; policy accept; }' >/dev/null 2>&1 || return 1
}

_nft_delete_rules_by_comment() {
    local comment="$1"
    local table_dump tables entries chain handle delete_failed=0
    command -v nft &>/dev/null || return 0
    if ! table_dump=$(nft -a list table inet "$NFT_TABLE" 2>/dev/null); then
        tables=$(nft list tables 2>/dev/null) || return 1
        if ! printf '%s\n' "$tables" | grep -Eq "^[[:space:]]*table[[:space:]]+inet[[:space:]]+${NFT_TABLE}[[:space:]]*$"; then
            return 0
        fi
        return 1
    fi
    entries=$(printf '%s\n' "$table_dump" | awk -v c="comment \"$comment\"" '
        /^[[:space:]]*chain / { chain=$2 }
        index($0, c) && /# handle / { print chain, $NF }
    ') || return 1
    [ -z "$entries" ] && return 0
    while read -r chain handle; do
        [ -n "$chain" ] && [ -n "$handle" ] || continue
        nft delete rule inet "$NFT_TABLE" "$chain" handle "$handle" >/dev/null 2>&1 || delete_failed=1
    done <<< "$entries"
    [ "$delete_failed" -eq 0 ]
}

_nft_port_expr() {
    local start="$1" end="$2"
    if [ "$start" = "$end" ]; then
        echo "$start"
    else
        echo "${start}-${end}"
    fi
}

_nft_apply_redirect_rule() {
    local action="$1" start_port="$2" end_port="$3" target_port="$4" comment="$5"
    if [ "${MAIN_CREATE_TX_ACTIVE:-0}" = "1" ] && [ "${MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE:-0}" != "1" ]; then
        return 1
    fi
    if [ "$action" = "delete" ]; then
        command -v nft >/dev/null 2>&1 || return 1
        _nft_delete_rules_by_comment "$comment"
        return $?
    fi
    _nft_ensure_base || return 1
    _nft_delete_rules_by_comment "$comment" || return 1
    nft add rule inet "$NFT_TABLE" prerouting udp dport "$(_nft_port_expr "$start_port" "$end_port")" redirect to ":${target_port}" comment "$comment" >/dev/null 2>&1
}

_nft_can_redirect() {
    local test_port="${1:-65530}" target_port="${2:-65531}" comment="singboxlite-test-redirect-$$"
    _nft_apply_redirect_rule add "$test_port" "$test_port" "$target_port" "$comment" || return 1
    _nft_apply_redirect_rule delete "$test_port" "$test_port" "$target_port" "$comment" || return 1
    return 0
}

_save_nftables_rules() {
    command -v nft &>/dev/null || return 0
    mkdir -p /etc/nftables.d || return 1
    local persist_tmp
    persist_tmp=$(mktemp "${NFT_PERSIST_FILE}.tmp.XXXXXX") || return 1
    if ! nft list table inet "$NFT_TABLE" > "$persist_tmp" 2>/dev/null; then
        rm -f -- "$persist_tmp"
        return 1
    fi
    chmod 600 "$persist_tmp" 2>/dev/null || true
    mv -f "$persist_tmp" "$NFT_PERSIST_FILE" || { rm -f -- "$persist_tmp"; return 1; }

    if [ ! -f /etc/nftables.conf ]; then
        {
            echo '#!/usr/sbin/nft -f'
            echo 'include "/etc/nftables.d/*.nft"'
        } > /etc/nftables.conf || return 1
    elif ! grep -q 'singboxlite\.nft\|/etc/nftables\.d/\*\.nft' /etc/nftables.conf 2>/dev/null; then
        echo 'include "/etc/nftables.d/singboxlite.nft"' >> /etc/nftables.conf || return 1
    fi
    if command -v systemctl &>/dev/null; then
        systemctl enable nftables >/dev/null 2>&1 || true
    fi
    if command -v rc-update &>/dev/null; then
        rc-update add nftables default >/dev/null 2>&1 || true
    fi
    return 0
}

_remove_nftables_rules() {
    if command -v nft &>/dev/null; then
        nft delete table inet "$NFT_TABLE" >/dev/null 2>&1 || true
    fi
    rm -f "$NFT_PERSIST_FILE"
    if [ -f /etc/nftables.conf ]; then
        sed -i '\|/etc/nftables.d/singboxlite.nft|d' /etc/nftables.conf 2>/dev/null || true
    fi
}

# 公网 IP 初始化
_init_server_ip() {
    _info "正在获取服务器公网 IP..."
    _resolve_server_ip
    if [ -z "$server_ip" ] || [ "$server_ip" == "null" ] || [ "$server_ip" == "127.0.0.1" ]; then
        _warn "自动获取 IP 失败，将回退到 127.0.0.1"
        _warn "下一步可直接手动填写公网地址。排查: curl -6 -sS https://icanhazip.com / ip -6 addr show scope global"
        server_ip="127.0.0.1"
        # SX 1.79.6: 失败不锁定地址族, 让后续 _resolve_server_ip 还能重试
        _server_ip_family=""
    else
        _success "当前服务器公网 IP: ${server_ip}"
    fi
}

# 统一服务管理
_manage_service() {
    local action="$1"

    # NTP 查询失败不等于核心必然退出，但首次查询仍有等待成本。
    # 先有界探测，再迁移脚本管理的默认配置；容器也可使用进程内时间补偿。
    if [[ "$action" == "restart" || "$action" == "start" ]]; then
        _time_prepare_ntp_config || return 1
        _ensure_relay_config || return 1
        local preflight_result
        if ! preflight_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
            _error "拒绝启动：config.json + relay.json 组合配置无效。"
            echo "$preflight_result"
            return 1
        fi
        _secure_state_permissions
    fi

    [ -z "$INIT_SYSTEM" ] && _detect_init_system
    [ "$action" == "status" ] || _info "正在使用 ${INIT_SYSTEM} 执行: $action..."
    case "$INIT_SYSTEM" in
        systemd)
            if [ "$action" == "status" ]; then systemctl status sing-box --no-pager -l; return; fi
            # Containers and rapid successive management operations can exhaust
            # systemd's start-rate counter even when the configuration is valid.
            # Clear the counter before an explicit operator start/restart.
            if [ "$action" == "start" ] || [ "$action" == "restart" ]; then
                systemctl reset-failed sing-box >/dev/null 2>&1 || true
            fi
            systemctl "$action" sing-box 8>&- 9>&- 219>&- ;;
        openrc)
            if [ "$action" == "status" ]; then rc-service sing-box status; return; fi
            rc-service sing-box "$action" 8>&- 9>&- 219>&- ;;
        direct)
            if ! _prepare_singbox_runtime_pid; then
                _error "无法准备受保护的运行目录: ${RUNTIME_DIR}"
                return 1
            fi
            case "$action" in
                start)
                    if _is_pid_file_running_cmd "$PID_FILE" "$SINGBOX_BIN"; then
                        _success "sing-box 已在 direct 模式运行。"
                        return 0
                    fi
                    rm -f "$PID_FILE"
                    [ -s "${SINGBOX_DIR}/relay.json" ] || echo '{"inbounds":[],"outbounds":[],"route":{"rules":[]}}' > "${SINGBOX_DIR}/relay.json"
                    nohup env GOMEMLIMIT="$(_get_mem_limit)MiB" \
                        "$SINGBOX_BIN" run -c "$CONFIG_FILE" -c "${SINGBOX_DIR}/relay.json" \
                        >> "$LOG_FILE" 2>&1 8>&- 9>&- 219>&- &
                    echo $! > "$PID_FILE"
                    chmod 600 "$PID_FILE" 2>/dev/null || true
                    sleep 1
                    if ! _is_pid_file_running_cmd "$PID_FILE" "$SINGBOX_BIN"; then
                        _error "sing-box 启动后立即退出，请检查日志。"
                        rm -f "$PID_FILE"
                        return 1
                    fi
                    _success "sing-box 已以 direct 后台模式启动。"
                    ;;
                stop)
                    if [ -s "$PID_FILE" ]; then
                        local pid
                        pid=$(cat "$PID_FILE" 2>/dev/null)
                        if _is_pid_running_cmd "$pid" "$SINGBOX_BIN"; then
                            kill "$pid" 2>/dev/null
                        fi
                    fi
                    rm -f "$PID_FILE"
                    _success "sing-box direct 后台进程已停止。"
                    ;;
                restart)
                    _manage_service stop
                    sleep 1
                    _manage_service start
                    ;;
                status)
                    if _is_pid_file_running_cmd "$PID_FILE" "$SINGBOX_BIN"; then
                        _success "sing-box direct 后台模式运行中 (PID: $(cat "$PID_FILE"))"
                    else
                        rm -f "$PID_FILE"
                        _warn "sing-box direct 后台模式未运行。"
                        return 1
                    fi
                    ;;
                *) _error "direct 模式不支持的服务操作: $action"; return 1 ;;
            esac
            ;;
        *) _error "不支持的服务管理系统" ;;
    esac
}

# SX: 全量服务管理 —— 一并动作 sing-box 主服务与 sing-box-cf (CF-A)。
# 提醒: 临时隧道随机域名由 cloudflared 独立会话产生；sing-box 重启
# 不影响会话域名，仅 cloudflared 进程重启/整机重启后随机域名才会更换。
_manage_all_services() {
    local action="$1"

    # --- sing-box 主服务 ---
    if [ -n "$SINGBOX_BIN" ] && [ -x "$SINGBOX_BIN" ] && [ -f "$CONFIG_FILE" ]; then
        _manage_service "$action" || _warn "sing-box ${action} 返回非零，继续处理其余服务"
    else
        [ "$action" != "status" ] && _info "sing-box 未部署, 跳过"
    fi

    # --- sing-box-cf (CF-A) ---
    if [ "$INIT_SYSTEM" == "systemd" ] && [ -f /etc/systemd/system/sing-box-cf.service ]; then
        _info "--- sing-box-cf (CF-A): ${action} ---"
        if [ "$action" == "status" ]; then
            systemctl status sing-box-cf --no-pager -l || true
        else
            systemctl "$action" sing-box-cf >/dev/null 2>&1 || systemctl "$action" sing-box-cf
        fi
    elif [ "$INIT_SYSTEM" == "openrc" ] && [ -f /etc/init.d/sing-box-cf ]; then
        _info "--- sing-box-cf (CF-A): ${action} ---"
        rc-service sing-box-cf "$action" || true
    else
        [ "$action" != "status" ] && _info "sing-box-cf (CF-A) 未部署, 跳过"
    fi

    # --- Argo 隧道简报 (按 PID 文件统计存活会话) ---
    if [ "$action" == "status" ] && [ -s "$ARGO_METADATA_FILE" ] && command -v jq &>/dev/null; then
        local _at_total=0 _at_temp=0 _at_fixed=0 _at_run=0 _at_port _at_type _at_pid _at_pf
        while IFS='|' read -r _at_port _at_type; do
            [ -n "$_at_port" ] || continue
            _at_total=$((_at_total + 1))
            if [ "$_at_type" == "fixed" ]; then
                _at_fixed=$((_at_fixed + 1))
            else
                _at_temp=$((_at_temp + 1))
            fi
            _at_pf=$(_argo_pid_file "$_at_port" 2>/dev/null)
            if [ -n "$_at_pf" ] && [ -f "$_at_pf" ]; then
                _at_pid=$(cat "$_at_pf" 2>/dev/null)
                _is_pid_running_cmd "$_at_pid" "$CLOUDFLARED_BIN" && _at_run=$((_at_run + 1))
            fi
        done < <(jq -r 'to_entries[] | "\(.value.local_port // "")|\(.value.type // "temp")"' "$ARGO_METADATA_FILE" 2>/dev/null)
        if [ "$_at_total" -gt 0 ]; then
            _info "Argo 隧道简报: ${_at_total} 个节点 (临时 ${_at_temp} / 固定 ${_at_fixed}), cloudflared 存活 ${_at_run} 条"
        else
            _info "Argo 隧道: 元数据为空"
        fi
    elif [ "$action" == "status" ]; then
        _info "Argo 隧道: 暂无节点"
    fi

    # --- Argo 临时隧道域名提醒 ---
    if [ "$action" == "restart" ] && [ -s "$ARGO_METADATA_FILE" ] \
        && command -v jq &>/dev/null \
        && jq -e '[.[]? | select((.type // "") == "temp")] | length > 0' "$ARGO_METADATA_FILE" &>/dev/null; then
        echo -e "${YELLOW}提醒: 检测到临时隧道节点 —— sing-box 重启不影响其随机域名（cloudflared 会话保持）；"
        echo -e "若 cloudflared 进程重启或整机重启，随机域名会更换，请到菜单 [2]→2 查看并刷新最新域名。${NC}"
    fi
}

# SX: 分支服务管理菜单 —— 重启/停止按目标拆分操作：
#   [1] sing-box 主服务 (直连节点 / CF-B 隧道节点内核)
#   [2] sing-box-cf (CF-A 服务)
#   [3] Argo 隧道 (重启: 临时→重建出新域名 / 固定→重启进程；停止: 杀 cloudflared)
_manage_service_action_target() {
    local target_type="$3"
    if [ "$target_type" == "direct" ]; then
        if [ -n "$SINGBOX_BIN" ] && [ -x "$SINGBOX_BIN" ] && [ -f "$CONFIG_FILE" ]; then
            _manage_service "$1" || _warn "sing-box ${1} 返回非零"
        else
            _warn "sing-box 核心未安装, 无法${2}"
        fi
    elif [ "$target_type" == "xray" ]; then
        if [ "$INIT_SYSTEM" == "systemd" ] && [ -f /etc/systemd/system/sing-box-cf.service ]; then
            _info "--- sing-box-cf (CF-A): ${1} ---"
            if [ "$1" == "status" ]; then
                systemctl status sing-box-cf --no-pager -l || true
            else
                systemctl "$1" sing-box-cf >/dev/null 2>&1 || systemctl "$1" sing-box-cf
            fi
        elif [ "$INIT_SYSTEM" == "openrc" ] && [ -f /etc/init.d/sing-box-cf ]; then
            _info "--- sing-box-cf (CF-A): ${1} ---"
            rc-service sing-box-cf "$1" || true
        else
            _warn "sing-box-cf (CF-A) 未部署, 无法${2}"
        fi
    elif [ "$target_type" == "argo" ]; then
        if [ ! -s "$ARGO_METADATA_FILE" ] || [ "$(jq 'length' "$ARGO_METADATA_FILE" 2>/dev/null)" -eq 0 ]; then
            _warn "暂无 Argo 隧道节点"
            return 0
        fi
        if [ "$1" == "restart" ]; then
            _restart_argo_tunnel_menu
        else
            _info "注意: 临时隧道的随机域名绑定 cloudflared 会话, 停止即失效, 之后需重新创建隧道获取新域名。"
            _stop_argo_menu
        fi
    fi
}

_service_action_menu() {
    local action="$1"
    local zh
    [ "$action" == "restart" ] && zh="重启" || zh="停止"
    while true; do
        clear
        # SX: sing-box-cf 只在老装机存在 (CF-A 已并入主服务) → 有才显示, 没有则 Argo 顺位为 [2]
        local _has_cf="false"
        if [ -f /etc/systemd/system/sing-box-cf.service ] || [ -f /etc/init.d/sing-box-cf ]; then
            _has_cf="true"
        fi
        echo -e "  ${CYAN}╔═══════════════════════════════════════╗"
        # SX: 标题居中 (框内 39 列, "服务重启"/"服务停止" 各 8 列 → 左 15 右 16)
        printf '  ║%15s服务%s%16s║\n' "" "$zh" ""
        echo -e "  ╚═══════════════════════════════════════╝${NC}"
        echo ""
        echo -e "  ${CYAN}【选择${zh}对象】${NC}"
        echo -e "    ${GREEN}[1]${NC} sing-box 主服务     (直连节点 / CF-B 隧道节点内核)"
        if [ "$_has_cf" = "true" ]; then
            echo -e "    ${GREEN}[2]${NC} sing-box-cf 旧服务  (旧装机残留, 现行 CF-A 随主服务)"
        fi
        local _argo_key=3
        [ "$_has_cf" = "true" ] || _argo_key=2
        if [ "$action" == "restart" ]; then
            echo -e "    ${GREEN}[${_argo_key}]${NC} Argo 隧道           (临时→重建 / 固定→重启进程)"
        else
            echo -e "    ${GREEN}[${_argo_key}]${NC} Argo 隧道           (停止后临时隧道域名失效, 需重建)"
        fi
        echo ""
        echo -e "  ───────────────────────────────────────"
        echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
        echo ""
        local _max_key=2
        [ "$_has_cf" = "true" ] && _max_key=3
        if ! read -p "  请输入选项 [0-${_max_key}]: " choice; then return; fi
        case $choice in
            1) _manage_service_action_target "$action" "$zh" "direct" ;;
            2) if [ "$_has_cf" = "true" ]; then
                   _manage_service_action_target "$action" "$zh" "xray"
               else
                   _manage_service_action_target "$action" "$zh" "argo"
               fi ;;
            3) if [ "$_has_cf" = "true" ]; then
                   _manage_service_action_target "$action" "$zh" "argo"
               else
                   _error "无效输入"
               fi ;;
            0) return ;;
            *) _error "无效输入" ;;
        esac
        echo ""
    done
}

# 智能包管理
_pkg_install() {
    local pkgs="$*"
    [ -z "$pkgs" ] && return 0
    if command -v apk &>/dev/null; then
        apk add --no-cache $pkgs >/dev/null 2>&1
    elif command -v apt-get &>/dev/null; then
        # 全新 LXC/容器上 apt 缓存可能为空，必须先 update
        if [ ! -d "/var/lib/apt/lists" ] || [ "$(ls -A /var/lib/apt/lists/ 2>/dev/null | wc -l)" -le 1 ]; then
            apt-get update -qq >/dev/null 2>&1
        fi
        # 128M Podman 中一次解析/解包整批依赖会把 apt 推到 cgroup 上限，常见结果是
        # 第一次 apt-get 被 OOM kill、第二次依靠部分安装状态侥幸成功。容器内改为逐包、
        # 禁用 recommends 和 dpkg PTY，主动压低峰值内存；普通 LXC/KVM 仍保留批量安装。
        if _is_podman_environment; then
            local pkg
            for pkg in $pkgs; do
                if dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q 'install ok installed'; then
                    continue
                fi
                if ! DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
                    -o Dpkg::Use-Pty=0 -o Acquire::Languages=none "$pkg" >/dev/null 2>&1; then
                    apt-get update -qq -o Acquire::Languages=none >/dev/null 2>&1 || return 1
                    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
                        -o Dpkg::Use-Pty=0 -o Acquire::Languages=none "$pkg" >/dev/null 2>&1 || return 1
                fi
            done
        else
            DEBIAN_FRONTEND=noninteractive apt-get install -y $pkgs >/dev/null 2>&1 || {
                # 兜底：如果安装失败，强制刷新索引后重试
                apt-get update -qq >/dev/null 2>&1
                DEBIAN_FRONTEND=noninteractive apt-get install -y $pkgs >/dev/null 2>&1
            }
        fi
    elif command -v yum &>/dev/null; then yum install -y $pkgs >/dev/null 2>&1
    elif command -v dnf &>/dev/null; then dnf install -y $pkgs >/dev/null 2>&1
    else
        return 1
    fi
}

# 原子修改 JSON/YAML 文件
_atomic_modify_json() {
    local file="$1" filter="$2"
    shift 2
    [ ! -f "$file" ] && return 1
    _with_state_lock _atomic_modify_json_locked "$file" "$filter" "$@"
}
_atomic_modify_json_locked() {
    local file="$1" filter="$2"
    shift 2
    local tmp
    tmp=$(mktemp "${file}.tmp.XXXXXX") || return 1
    if jq "$@" "$filter" "$file" > "$tmp" && jq empty "$tmp" >/dev/null 2>&1; then
        chmod 600 "$tmp" 2>/dev/null || true
        if ! mv -f "$tmp" "$file"; then
            _error "替换 JSON 失败: $file"
            rm -f "$tmp"
            return 1
        fi
    else
        _error "修改 JSON 失败: $file"
        rm -f "$tmp"
        return 1
    fi
}
_atomic_modify_yaml() {
    local file="$1" filter="$2"
    [ ! -f "$file" ] && return 1
    _with_state_lock _atomic_modify_yaml_locked "$file" "$filter"
}
_atomic_modify_yaml_locked() {
    local file="$1" filter="$2"
    local tmp
    tmp=$(mktemp "${file}.tmp.XXXXXX") || return 1
    cp "$file" "$tmp" || { rm -f "$tmp"; return 1; }
    if ${YQ_BINARY} eval "$filter" -i "$tmp" 2>/dev/null; then
        chmod 600 "$tmp" 2>/dev/null || true
        mv -f "$tmp" "$file" || { rm -f "$tmp"; return 1; }
    else
        _error "修改 YAML 失败: $file"
        rm -f "$tmp"
        return 1
    fi
}

# 新入站校验: jq 生成失败/凭据生成失败时 inbound_json 为空或 uuid/密码/psk/WS路径为空,
# 必须在写 config/YAML/元数据之前中止, 不能退化成 .inbounds += [] 静默报成功。
_validate_new_inbound_json() {
    local json="$1"
    [ -n "$json" ] || return 1
    printf '%s' "$json" | jq -e '
        (if type == "array" then . else [.] end) as $inbounds
        | ($inbounds | length) > 0
          and all($inbounds[];
            type == "object"
            and ((.tag // "") | length > 0)
            and (if has("password") then ((.password // "") | length > 0) else true end)
            and (if has("psk") then ((.psk // "") | length > 0) else true end)
            and (if (.users | type) == "array" then
                   ((.users | length) > 0 and all(.users[];
                     (if has("uuid") then ((.uuid // "") | length > 0) else true end)
                     and (if has("password") then ((.password // "") | length > 0) else true end)
                     and (if has("username") then ((.username // "") | length > 0) else true end)))
                 else true end)
            and (if (.transport.path // null) != null then ((.transport.path | length) > 1) else true end)
            and (if (.transport.service_name // null) != null then
                   ((.transport.service_name | length) > 0 and .transport.service_name != "grpc-")
                 else true end)
            and (if (.tls.reality.enabled // false) then
                   (((.tls.reality.private_key // "") | length > 0)
                    and (((.tls.reality.short_id[0] // "") | length) > 0))
                 else true end)
          )
    ' >/dev/null 2>&1
}

# 入站合并: 同 tag 时新条目覆盖旧条目 (旧 unique_by(.tag) 保留旧凭据、链接却是新值)。
# 入参为单个入站对象或入站数组 (ShadowTLS/HY2 跳跃); 校验不过直接报错不写任何文件。
_merge_new_inbounds() {
    local json="$1"
    if ! _validate_new_inbound_json "$json"; then
        _error "新入站生成失败或凭据为空 (UUID/密码/WS路径等)，已中止，未写入配置/YAML/元数据。"
        return 1
    fi
    _atomic_modify_json "$CONFIG_FILE" '
        ($new | if type == "array" then . else [.] end) as $new_inbounds
        | ($new_inbounds | map(.tag)) as $new_tags
        | .inbounds = ([.inbounds[]? | select((.tag as $t | $new_tags | index($t)) == null)] + $new_inbounds)
    ' --argjson new "$json"
}

# 精确替换名称/tag 中的端口 token: 只换被非数字包围的旧端口 (443 不误改 4433)。
_replace_port_token() {
    local text="$1" old="$2" new="$3"
    if [ "$old" = "$new" ]; then printf '%s' "$text"; return 0; fi
    printf '%s' "$text" \
        | sed -E "s/(^|[^0-9])${old}([^0-9]|$)/\\1${new}\\2/g" \
        | sed -E "s/(^|[^0-9])${old}([^0-9]|$)/\\1${new}\\2/g"
}

# 从旧分享链接里取客户端(暴露)端口, 供无 clientPort 元数据的存量 NAT 节点恢复。
_legacy_link_port() {
    local link="$1" authority port
    [ -n "$link" ] || return 1
    authority="${link#*://}"
    authority="${authority%%[/?#]*}"
    authority="${authority##*@}"
    if [[ "$authority" == \[*\]:* ]]; then
        port="${authority##*]:}"
    else
        case "$authority" in *:*) port="${authority##*:}" ;; *) return 1 ;; esac
    fi
    [[ "$port" =~ ^[0-9]+$ ]] || return 1
    printf '%s' "$port"
}

_ensure_relay_config_locked() {
    if [ ! -s "$RELAY_CONFIG_FILE" ]; then
        local tmp
        tmp=$(mktemp "${RELAY_CONFIG_FILE}.tmp.XXXXXX") || return 1
        printf '%s\n' '{"inbounds":[],"outbounds":[],"route":{"rules":[]}}' > "$tmp"
        chmod 600 "$tmp" 2>/dev/null || true
        mv -f "$tmp" "$RELAY_CONFIG_FILE" || { rm -f "$tmp"; return 1; }
    fi
    jq empty "$RELAY_CONFIG_FILE" >/dev/null 2>&1
}

_ensure_relay_config() {
    mkdir -p "$SINGBOX_DIR" || return 1
    _with_state_lock _ensure_relay_config_locked
}

# 服务始终同时加载 config.json 和 relay.json；所有校验必须复现真实启动参数。
_check_combined_config_files() {
    local binary="${1:-$SINGBOX_BIN}" main_config="${2:-$CONFIG_FILE}" relay_config="${3:-$RELAY_CONFIG_FILE}"
    [ -x "$binary" ] || { _error "sing-box 核心不可执行: $binary"; return 1; }
    [ -s "$main_config" ] || { _error "主配置不存在或为空: $main_config"; return 1; }
    [ -s "$relay_config" ] || { _error "中转配置不存在或为空: $relay_config"; return 1; }
    "$binary" check -c "$main_config" -c "$relay_config"
}

# 将菜单中的传统 DNS 地址表示转换为 sing-box 1.12+ typed server。
# 1.14 已移除 legacy address 字段；域名上游额外使用本地 bootstrap，避免自解析循环。
_build_dns_config_json() {
    local address="$1" strategy="$2" type server port path resolver="" server_json
    case "$strategy" in
        prefer_ipv4|prefer_ipv6|ipv4_only|ipv6_only) ;;
        *) return 1 ;;
    esac

    if [ "$address" = "local" ]; then
        jq -cn --arg strategy "$strategy" '{servers:[{type:"local",tag:"dns-local",prefer_go:true}],final:"dns-local",strategy:$strategy}'
        return $?
    elif [[ "$address" =~ ^https://(\[[^]]+\]|[^/:]+)(:([0-9]+))?(/.*)?$ ]]; then
        type="https"; server="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[3]:-443}"; path="${BASH_REMATCH[4]:-/dns-query}"
    elif [[ "$address" =~ ^tls://(\[[^]]+\]|[^/:]+)(:([0-9]+))?/?$ ]]; then
        type="tls"; server="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[3]:-853}"; path=""
    elif [[ "$address" =~ ^tcp://(\[[^]]+\]|[^/:]+)(:([0-9]+))?/?$ ]]; then
        type="tcp"; server="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[3]:-53}"; path=""
    elif [[ "$address" =~ ^udp://(\[[^]]+\]|[^/:]+)(:([0-9]+))?/?$ ]]; then
        type="udp"; server="${BASH_REMATCH[1]}"; port="${BASH_REMATCH[3]:-53}"; path=""
    elif [[ "$address" != *"://"* && "$address" != *[[:space:]]* ]]; then
        type="udp"; server="$address"; port="53"; path=""
    else
        return 1
    fi

    server="${server#[}"; server="${server%]}"
    [ -n "$server" ] && [[ "$port" =~ ^[0-9]+$ ]] && ((10#$port >= 1 && 10#$port <= 65535)) || return 1
    [[ "$server" =~ ^[0-9.]+$ || "$server" == *:* ]] || resolver="dns-bootstrap"

    server_json=$(jq -cn \
        --arg type "$type" --arg server "$server" --argjson port "$((10#$port))" \
        --arg path "$path" --arg resolver "$resolver" '
        {type:$type,tag:"dns-local",server:$server,server_port:$port}
        + (if $type == "https" then {path:$path} else {} end)
        + (if $resolver != "" then {domain_resolver:$resolver} else {} end)
    ') || return 1

    if [ -n "$resolver" ]; then
        jq -cn --argjson server "$server_json" --arg strategy "$strategy" \
            '{servers:[{type:"local",tag:"dns-bootstrap",prefer_go:true},$server],final:"dns-local",strategy:$strategy}'
    else
        jq -cn --argjson server "$server_json" --arg strategy "$strategy" \
            '{servers:[$server],final:"dns-local",strategy:$strategy}'
    fi
}

# --- 资源与环境管理 ---

# 时间管理：不放宽 SS2022 的 30 秒防重放校验，不要求容器修改系统时间。
_time_is_container() {
    # Incus 虚拟机也可能提供 /dev/lxd；不能仅凭该接口判定为容器。
    [ -e /run/.containerenv ] || [ -e /.dockerenv ] || [ -s /run/systemd/container ] && return 0
    if command -v systemd-detect-virt >/dev/null 2>&1 && systemd-detect-virt --container --quiet 2>/dev/null; then
        return 0
    fi
    grep -qaE 'container=|lxc|libpod|podman|docker' /proc/1/environ /proc/1/cgroup 2>/dev/null
}

# 只发起 SNTP 查询；Bash UDP + dd/od，避免为低内存容器安装 Python/守护进程。
# 随机 transmit nonce 必须被原样回显；检查服务器模式、闰秒状态及 stratum。
_time_probe_ntp() {
    local server="$1" port="${2:-123}" nonce escaped="" raw started finished i octet
    local -a bytes
    TIME_PROBE_EPOCH="" TIME_PROBE_OFFSET="" TIME_PROBE_SOURCE=""
    [[ "$port" =~ ^[0-9]+$ ]] && ((port > 0 && port <= 65535)) || return 1
    for i in timeout bash openssl dd od date; do command -v "$i" >/dev/null 2>&1 || return 1; done
    nonce=$(openssl rand -hex 8) || return 1
    [[ "$nonce" =~ ^[0-9a-f]{16}$ ]] || return 1
    for ((i=0; i<16; i+=2)); do escaped+="\\x${nonce:i:2}"; done
    started=$(date +%s) || return 1
    raw=$(timeout -s KILL 3 bash -c '
        exec 3<>"/dev/udp/$1/$2" || exit 1
        # UDP 必须一次写出完整的 48 字节；分次 printf/dd 会产生多个报文。
        packet="\\043"
        for ((i=0; i<39; i++)); do packet+="\\000"; done
        printf "%b" "$packet$3" >&3 || exit 1
        # BusyBox timeout 不保证杀掉整棵进程树；直接约束阻塞读取者。
        timeout -s KILL 2 dd bs=512 count=1 <&3 2>/dev/null | od -An -v -tu1
    ' bash "$server" "$port" "$escaped" 2>/dev/null) || return 1
    finished=$(date +%s) || return 1
    raw=${raw//$'\n'/ }
    read -r -a bytes <<< "$raw"
    [ "${#bytes[@]}" -ge 48 ] || return 1
    for octet in "${bytes[@]}"; do [[ "$octet" =~ ^[0-9]+$ ]] && ((octet <= 255)) || return 1; done
    (( (bytes[0] & 7) == 4 && (bytes[0] >> 6) != 3 && bytes[1] > 0 && bytes[1] < 16 )) || return 1
    for ((i=0; i<8; i++)); do
        (( bytes[24+i] == 16#${nonce:i*2:2} )) || return 1
    done
    TIME_PROBE_EPOCH=$((bytes[40]*16777216 + bytes[41]*65536 + bytes[42]*256 + bytes[43] - 2208988800))
    ((TIME_PROBE_EPOCH >= 1577836800 && finished >= started && finished-started <= 5)) || return 1
    TIME_PROBE_OFFSET=$((TIME_PROBE_EPOCH - (started+finished)/2))
    TIME_PROBE_SOURCE="$server:$port"
}

_time_has_ss2022() {
    local config
    for config in "$CONFIG_FILE" "${RELAY_CONFIG_FILE:-${SINGBOX_DIR}/relay.json}"; do
        [ -s "$config" ] || continue
        jq -e '[.inbounds[]?, .outbounds[]?] | any(.type == "shadowsocks" and ((.method // "") | startswith("2022-")))' "$config" >/dev/null 2>&1 && return 0
    done
    return 1
}

_time_prepare_ntp_config() {
    _with_state_lock _time_prepare_ntp_config_locked
}

_time_prepare_ntp_config_locked() {
    [ -s "$CONFIG_FILE" ] || return 0
    local current managed="" wanted server state_file="${SINGBOX_DIR}/time-sync.json"
    local status="unreachable" tmp old_present
    current=$(jq -cS '.ntp // null' "$CONFIG_FILE") || return 1
    old_present=$(jq -r 'has("ntp")' "$CONFIG_FILE") || return 1
    [ ! -s "$state_file" ] || managed=$(jq -cS '.managed_ntp // null' "$state_file" 2>/dev/null)
    # 仅迁移无配置、历史默认项或与 sidecar 完全一致的脚本管理项。
    # 用户自定义服务器、间隔、detour 和显式 enabled:false 不被覆盖。
    if [ "$current" != null ] && [ "$current" != "$managed" ] && ! jq -e '
        .ntp == {enabled:true,server:"time.apple.com",server_port:123,interval:"30m"}
        or .ntp == {enabled:true,server:"time.apple.com",server_port:123,interval:"1m",write_to_system:false,connect_timeout:"3s"}
    ' "$CONFIG_FILE" >/dev/null; then
        if _time_has_ss2022; then
            _info "保留用户自定义 NTP 配置；SS2022 需确认校时成功，主菜单 [11] 可诊断。"
            if ! jq -e '.ntp.enabled == true' "$CONFIG_FILE" >/dev/null; then
                _warn "内置 NTP 已由用户关闭：SS2022 仍依赖系统时间，不能自动补偿宿主机偏差。"
            fi
        fi
        return 0
    fi

    wanted='{"enabled":false}'
    for server in time.apple.com time.cloudflare.com time.google.com; do
        if _time_probe_ntp "$server" 123; then
            wanted=$(jq -cn --arg s "$server" '{enabled:true,server:$s,server_port:123,interval:"1m",write_to_system:false,connect_timeout:"3s"}') || return 1
            status="reachable"
            break
        fi
    done
    tmp=$(mktemp "${state_file}.tmp.XXXXXX") || return 1
    if ! jq -n --argjson ntp "$wanted" --arg status "$status" --arg offset "${TIME_PROBE_OFFSET:-}" --arg source "${TIME_PROBE_SOURCE:-}" --arg checked "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
        '{managed_ntp:$ntp,last_probe_status:$status,system_offset_seconds:$offset,source:$source,checked_at_system_utc:$checked}' > "$tmp" || ! chmod 600 "$tmp"; then
        rm -f -- "$tmp"
        return 1
    fi
    # SX: NTP 幂等防抖 —— 配置里已是脚本管理的启用形态(三源任一)时不改写,
    #     避免探测抖动导致 server/enabled 漂移 -> 每次进脚本都改配置 -> 重启 sing-box (隧道闪断)
    if ! jq -e '
        .ntp.enabled == true and
        (.ntp.server == "time.apple.com" or .ntp.server == "time.cloudflare.com" or .ntp.server == "time.google.com") and
        .ntp.server_port == 123 and .ntp.interval == "1m"
    ' "$CONFIG_FILE" >/dev/null 2>&1 \
       && [ "$current" != "$(printf '%s' "$wanted" | jq -cS .)" ]; then
        if ! _atomic_modify_json "$CONFIG_FILE" '.ntp = $ntp' --argjson ntp "$wanted"; then
            rm -f -- "$tmp"
            return 1
        fi
    fi
    if ! mv -f "$tmp" "$state_file"; then
        _atomic_modify_json "$CONFIG_FILE" 'if $present then .ntp=$ntp else del(.ntp) end' --argjson ntp "$current" --argjson present "$old_present" || _error "恢复原 NTP 配置失败"
        rm -f -- "$tmp"
        return 1
    fi
    if [ "$status" = reachable ]; then
        _info "核心 NTP: ${TIME_PROBE_SOURCE}，每 1 分钟补偿时间；系统偏差约 ${TIME_PROBE_OFFSET} 秒，不写系统时钟。"
    else
        _warn "三个 NTP 时间源均未通过有界探测，暂不启用脚本管理的内置 NTP，避免拖延其他节点启动。"
        _warn "下次启动/重启或 [11] 修复会重新探测；未校时不等于 SS2022 已可用。"
        _time_has_ss2022 && _warn "检测到 SS2022：系统偏差超过 30 秒时将被拒绝；请使用可达时间源或联系宿主机管理员。"
    fi
    return 0
}

_time_diagnostics() {
    local server port offset logs="" found=false
    _info "系统 UTC: $(date -u '+%Y-%m-%d %H:%M:%S')"
    if _time_is_container; then
        _info "容器模式：不修改系统/宿主机时间；sing-box 内置 NTP 仅补偿其协议时钟。"
    fi
    if [ -s "$CONFIG_FILE" ]; then
        jq -r '"核心 NTP: enabled=\(.ntp.enabled // false), server=\(.ntp.server // "未配置"), interval=\(.ntp.interval // "默认"), write_to_system=\(.ntp.write_to_system // false)"' "$CONFIG_FILE"
        server=$(jq -r '.ntp.server // "time.apple.com"' "$CONFIG_FILE")
        port=$(jq -r '.ntp.server_port // 123' "$CONFIG_FILE")
    else
        server=time.apple.com port=123
    fi
    if _time_probe_ntp "$server" "$port"; then
        found=true
    else
        _warn "配置时间源的直连探测失败（自定义 detour 需结合核心日志判断）。"
        for server in time.cloudflare.com time.google.com; do
            if _time_probe_ntp "$server" 123; then found=true; break; fi
        done
    fi
    if [ "$found" = true ]; then
        offset=$TIME_PROBE_OFFSET
        _info "NTP 参考: $TIME_PROBE_SOURCE；参考时间减系统时间约 ${offset} 秒（正值表示系统落后）。"
        if ((offset > 20 || offset < -20)); then
            _warn "系统时间偏差较大：Xray/未启用核心校时的 SS2022 有失败风险。"
        fi
    else
        _warn "无可用 NTP 应答，不能确认时间准确或 SS2022 可用。HTTPS Date 只能辅助诊断，不能直接补偿核心。"
    fi
    if [ "${INIT_SYSTEM:-}" = systemd ]; then
        logs=$(journalctl -u sing-box --since '2 hours ago' -n 1000 --no-pager 2>/dev/null | grep -E 'ntp:|bad timestamp' | tail -n 8)
    elif [ -r "${LOG_FILE:-/var/log/sing-box.log}" ]; then
        logs=$(tail -n 1000 "${LOG_FILE:-/var/log/sing-box.log}" | grep -E 'ntp:|bad timestamp' | tail -n 8)
    fi
    if [ -n "$logs" ]; then
        _info "近期核心日志（历史成功不代表当前仍准确）："
        printf '%s\n' "$logs"
    else
        _warn "未取得近期核心校时日志，不能仅凭服务运行判断校时成功。"
    fi
    _info "客户端也必须时间准确；sing-box 的补偿不会同步到独立 Xray 或客户端。"
    [ "$found" = true ]
}

# 自动调用（如 Argo）在容器内只提示，不安装校时软件、更不修改宿主机时间。
_sync_system_time() {
    if _time_is_container; then
        _warn "容器不执行系统校时；SS2022 使用 sing-box 内置 NTP，其他进程仍依赖宿主机时间。"
        return 0
    fi
    local caps sync_ok=false
    caps=$(awk '/^CapEff:/ {print $2}' /proc/self/status)
    if ! [[ "$caps" =~ ^[0-9a-fA-F]+$ ]] || (( (16#$caps & (1 << 25)) == 0 )); then
        _warn "缺少 CAP_SYS_TIME，不尝试修改系统时间。"
        return 1
    fi
    # 先复用运行中的持续校时服务；仅在需要时使用已有依赖安装路径。
    if command -v chronyc >/dev/null 2>&1 && timeout 5 chronyc tracking >/dev/null 2>&1; then
        timeout 8 chronyc makestep >/dev/null 2>&1 && sync_ok=true
    elif _pkg_install ntpdate >/dev/null 2>&1 && command -v ntpdate >/dev/null 2>&1; then
        timeout 10 ntpdate -u time.cloudflare.com >/dev/null 2>&1 && sync_ok=true
    elif [ "${INIT_SYSTEM:-}" = openrc ] && _pkg_install chrony >/dev/null 2>&1; then
        timeout 10 chronyd -q 'server time.cloudflare.com iburst' >/dev/null 2>&1 && sync_ok=true
    fi
    if [ "$sync_ok" != true ]; then
        _error "系统校时失败，不能宣称已同步；请检查权限、时间源及网络。"
        return 1
    fi
    if _time_probe_ntp time.cloudflare.com 123 && ((TIME_PROBE_OFFSET <= 5 && TIME_PROBE_OFFSET >= -5)); then
        _success "系统校时后复核通过：偏差约 ${TIME_PROBE_OFFSET} 秒。"
    else
        _warn "校时命令已执行，但复核未通过；建议配置持续校时服务并排查底层时钟。"
        return 1
    fi
}

_time_menu() {
    local choice confirm
    echo "1) 时间诊断（只读）"
    echo "2) 修复核心时间补偿并重启 sing-box"
    echo "3) 同步系统时间（非容器且有权限时）"
    echo "0) 返回"
    read -r -p "请选择 [0-3]: " choice
    case "$choice" in
        1) _time_diagnostics ;;
        2)
            [ -x "$SINGBOX_BIN" ] && [ -s "$CONFIG_FILE" ] || { _error "请先安装 sing-box 核心及配置"; return 1; }
            read -r -p "会短暂重启 sing-box；保留自定义/显式关闭的 NTP 配置，继续？(y/N): " confirm
            [[ "$confirm" = y || "$confirm" = Y ]] || return 0
            _manage_service restart || return 1
            _time_diagnostics
            ;;
        3) _sync_system_time ;;
        0) return 0 ;;
        *) _error "无效选项"; return 1 ;;
    esac
}

# Clash YAML 节点管理
_get_proxy_field() {
    local proxy_name="$1" field="$2"
    export PROXY_NAME="$proxy_name"
    ${YQ_BINARY} eval '.proxies[] | select(.name == env(PROXY_NAME)) | '"$field" "${CLASH_YAML_FILE}" 2>/dev/null | head -n 1
}
_add_node_to_yaml() {
    local proxy_json="$1"
    _with_state_lock _add_node_to_yaml_locked "$proxy_json"
}
_add_node_to_yaml_locked() {
    local proxy_json="$1"
    local proxy_name
    proxy_name=$(echo "$proxy_json" | jq -r .name)
    [ -n "$proxy_name" ] && [ "$proxy_name" != "null" ] || { _error "节点名称为空，拒绝写入共享 YAML。"; return 1; }
    export PROXY_NAME="$proxy_name"
    if ${YQ_BINARY} eval '.proxies[] | select(.name == env(PROXY_NAME)) | .name' "$CLASH_YAML_FILE" 2>/dev/null | grep -Fxq "$proxy_name"; then
        _error "共享 Clash YAML 已存在同名节点 [$proxy_name]；为避免跨模块覆盖，请更换名称。"
        return 1
    fi
    if ! ${YQ_BINARY} eval '.proxy-groups[] | select(.name == "节点选择") | .name' "$CLASH_YAML_FILE" 2>/dev/null | grep -Fxq '节点选择'; then
        _error "共享 Clash YAML 缺少 [节点选择] 分组，拒绝写入孤立代理。"
        return 1
    fi
    local yaml_backup
    yaml_backup=$(mktemp "${CLASH_YAML_FILE}.add.backup.XXXXXX") || return 1
    cp -p "$CLASH_YAML_FILE" "$yaml_backup" || { rm -f "$yaml_backup"; return 1; }
    _atomic_modify_yaml "$CLASH_YAML_FILE" ".proxies |= . + [${proxy_json}]" || { mv -f "$yaml_backup" "$CLASH_YAML_FILE"; return 1; }
    export PROXY_NAME="$proxy_name"
    if ! _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxy-groups[] | select(.name == "节点选择") | .proxies) = ((((.proxy-groups[] | select(.name == "节点选择") | .proxies) // []) + [env(PROXY_NAME)]) | unique)'; then
        mv -f "$yaml_backup" "$CLASH_YAML_FILE"
        return 1
    fi
    rm -f "$yaml_backup"
}
_remove_node_from_yaml() {
    local proxy_name="$1"
    _with_state_lock _remove_node_from_yaml_locked "$proxy_name"
}
_remove_node_from_yaml_locked() {
    local proxy_name="$1"
    export PROXY_NAME="$proxy_name"
    local yaml_backup
    yaml_backup=$(mktemp "${CLASH_YAML_FILE}.remove.backup.XXXXXX") || return 1
    cp -p "$CLASH_YAML_FILE" "$yaml_backup" || { rm -f "$yaml_backup"; return 1; }
    _atomic_modify_yaml "$CLASH_YAML_FILE" 'del(.proxies[] | select(.name == env(PROXY_NAME)))' || { mv -f "$yaml_backup" "$CLASH_YAML_FILE"; return 1; }
    if ! _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxy-groups[] | .proxies) |= (((. // []) | map(select(. != env(PROXY_NAME)))))'; then
        mv -f "$yaml_backup" "$CLASH_YAML_FILE"
        return 1
    fi
    rm -f "$yaml_backup"
}
_find_proxy_name() {
    local port="$1" type="$2" tag="$3" proxy_name=""
    if [ -n "$tag" ] && [ -f "$METADATA_FILE" ]; then
        local yaml_enabled
        yaml_enabled=$(jq -r --arg t "$tag" '.[$t].yaml // empty' "$METADATA_FILE" 2>/dev/null)
        [ "$yaml_enabled" = "false" ] && return 0
        proxy_name=$(jq -r --arg t "$tag" '.[$t].name // empty' "$METADATA_FILE" 2>/dev/null)
        [ -n "$proxy_name" ] && { echo "$proxy_name"; return 0; }
    fi
    local yaml_type="$type"
    case "$type" in
        shadowtls|shadowsocks) yaml_type="ss" ;;
        socks) yaml_type="socks5" ;;
    esac
    if [ -s "$CLASH_YAML_FILE" ] && [ -x "$YQ_BINARY" ]; then
        export LOOKUP_PORT="$port" LOOKUP_TYPE="$yaml_type"
        proxy_name=$(${YQ_BINARY} eval '.proxies[] | select(.port == (env(LOOKUP_PORT) | tonumber) and .type == env(LOOKUP_TYPE)) | .name' "$CLASH_YAML_FILE" 2>/dev/null | head -n 1)
        if [ -z "$proxy_name" ] || [ "$proxy_name" = "null" ]; then
            proxy_name=$(${YQ_BINARY} eval '.proxies[] | select(.port == (env(LOOKUP_PORT) | tonumber)) | .name' "$CLASH_YAML_FILE" 2>/dev/null | head -n 1)
        fi
    fi
    echo "$proxy_name"
}

# SX: 节点默认名查重 —— 重名时追加随机字母后缀 (如 Hysteria2-31000 -> Hysteria2-31000-dafaf)
# 检查范围: 主配置 inbound tag / metadata.json 显示名 / argo_metadata.json 显示名
_node_name_exists() {
    local n="$1"
    if [ -s "$CONFIG_FILE" ]; then
        jq -e --arg n "$n" '.inbounds[]? | select(.tag == $n)' "$CONFIG_FILE" >/dev/null 2>&1 && return 0
    fi
    if [ -s "$METADATA_FILE" ]; then
        jq -e --arg n "$n" 'to_entries[]? | select(.value.name == $n)' "$METADATA_FILE" >/dev/null 2>&1 && return 0
    fi
    if [ -s "$ARGO_METADATA_FILE" ]; then
        jq -e --arg n "$n" 'to_entries[]? | select(.value.name == $n)' "$ARGO_METADATA_FILE" >/dev/null 2>&1 && return 0
    fi
    return 1
}

# SX: 注意 local 链式赋值 (local a="$1" b="$a") 在部分 bash 中 b 拿不到 a —— 必须逐行声明
_unique_node_name() {
    local base="$1"
    local n="$base"
    local i
    for i in 1 2 3 4 5; do
        _node_name_exists "$n" || { printf '%s' "$n"; return 0; }
        n="${base}-$(head -c 256 /dev/urandom | tr -dc 'a-z' | head -c 5)"
    done
    printf '%s' "$n"
}

_is_argo_inbound_tag() {
    local tag="$1"
    [[ "$tag" == argo-* ]] && return 0
    [ -s "$ARGO_METADATA_FILE" ] && jq -e --arg tag "$tag" 'has($tag)' "$ARGO_METADATA_FILE" >/dev/null 2>&1
}

_is_shadowtls_inner_tag() {
    local tag="$1"
    [ -s "$CONFIG_FILE" ] || return 1
    jq -e --arg tag "$tag" '.inbounds[]? | select(.type == "shadowtls" and .detour == $tag)' "$CONFIG_FILE" >/dev/null 2>&1
}

# 仅列出主脚本可管理的外层节点：排除 Argo、HY2 hop、ShadowTLS 内层与 CF-A (cfa-*)。
# CF-A 入站由 [2]→CF-A / cf_lite 专线管理 (云端语义: 域名整站), 不进通用增删改流程。
_is_cfa_inbound_tag() { case "$1" in cfa-*) return 0 ;; *) return 1 ;; esac }

_list_main_primary_inbounds() {
    [ -s "$CONFIG_FILE" ] || return 0
    local node tag port
    while IFS= read -r node; do
        [ -n "$node" ] || continue
        tag=$(printf '%s' "$node" | jq -r '.tag // empty')
        port=$(printf '%s' "$node" | jq -r '.listen_port // empty')
        [ -n "$tag" ] && [ -n "$port" ] || continue
        [[ "$tag" == *"-hop-"* ]] && continue
        _is_argo_inbound_tag "$tag" && continue
        _is_shadowtls_inner_tag "$tag" && continue
        _is_cfa_inbound_tag "$tag" && continue
        printf '%s\n' "$node"
    done < <(jq -c '.inbounds[]?' "$CONFIG_FILE" 2>/dev/null)
}

_is_protected_yaml_name() {
    local name="$1"
    [ -n "$name" ] || return 1
    if [ -s "$ARGO_METADATA_FILE" ] && jq -e --arg name "$name" 'to_entries[]? | select(.value.name == $name)' "$ARGO_METADATA_FILE" >/dev/null 2>&1; then
        return 0
    fi
    if [ -s "/usr/local/etc/xray/metadata.json" ] && jq -e --arg name "$name" 'to_entries[]? | select(.value.name == $name)' /usr/local/etc/xray/metadata.json >/dev/null 2>&1; then
        return 0
    fi
    if [ -s "${SINGBOX_DIR}/relay_links.json" ] && jq -e --arg name "$name" 'to_entries[]? | select(.value.node_name == $name)' "${SINGBOX_DIR}/relay_links.json" >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

_validate_protected_yaml_metadata() {
    local metadata_path
    for metadata_path in \
        "$ARGO_METADATA_FILE" \
        "/usr/local/etc/xray/metadata.json" \
        "${SINGBOX_DIR}/relay_links.json"; do
        [ -e "$metadata_path" ] || continue
        if [ ! -f "$metadata_path" ] || [ ! -s "$metadata_path" ] \
            || ! jq -e 'type == "object"' "$metadata_path" >/dev/null 2>&1; then
            _error "共享 YAML 所有权元数据无效，拒绝执行破坏性操作: $metadata_path"
            return 1
        fi
    done
}

_safe_remove_main_credential() {
    local path="$1" resolved resolved_dir trusted_dir
    [ -f "$path" ] || return 0
    resolved=$(readlink -f "$path" 2>/dev/null) || return 1
    trusted_dir=$(readlink -f "$SINGBOX_DIR" 2>/dev/null) || return 1
    resolved_dir=$(dirname "$resolved")
    if [ "$resolved_dir" != "$trusted_dir" ]; then
        _warn "拒绝删除 sing-box 配置目录顶层以外的证书或私钥: $resolved"
        return 1
    fi
    case "${resolved##*/}" in
        *.pem|*.key) ;;
        *) _warn "拒绝删除非证书/私钥文件: $resolved"; return 1 ;;
    esac
    if grep -Fq -- "$resolved" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>/dev/null; then
        _warn "证书仍被保留节点引用，跳过删除: $resolved"
        return 0
    fi
    rm -f -- "$resolved"
}

_rollback_main_node_creation() {
    local tag="$1"
    [ -n "$tag" ] || return 1
    local node detour cert key hop hop_mode port
    node=$(jq -c --arg tag "$tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" 2>/dev/null | head -n 1)
    detour=$(printf '%s' "$node" | jq -r '.detour // empty' 2>/dev/null)
    cert=$(printf '%s' "$node" | jq -r '.tls.certificate_path // empty' 2>/dev/null)
    key=$(printf '%s' "$node" | jq -r '.tls.key_path // empty' 2>/dev/null)
    port=$(printf '%s' "$node" | jq -r '.listen_port // empty' 2>/dev/null)
    hop=$(jq -r --arg tag "$tag" '.[$tag].portHopping // empty' "$METADATA_FILE" 2>/dev/null)
    hop_mode=$(jq -r --arg tag "$tag" '.[$tag].portHoppingMode // empty' "$METADATA_FILE" 2>/dev/null)
    _atomic_modify_json "$CONFIG_FILE" '
        .inbounds |= map(select(.tag != $tag and .tag != $detour and (((.tag // "") | startswith($tag + "-hop-")) | not)))
    ' --arg tag "$tag" --arg detour "$detour" >/dev/null 2>&1 || true
    _atomic_modify_json "$METADATA_FILE" 'del(.[$tag], .[$detour])' --arg tag "$tag" --arg detour "$detour" >/dev/null 2>&1 || true
    if [ -n "$hop" ] && [ "$hop_mode" != "native" ]; then
        _nft_apply_redirect_rule delete "${hop%-*}" "${hop#*-}" "$port" "singboxlite-hy2-hop-${tag}" \
            || _warn "局部回滚未能删除端口跳跃规则，将由外层完整事务恢复。"
        _save_nftables_rules \
            || _warn "局部回滚未能持久化 nftables，将由外层完整事务恢复。"
    fi
    # 外层创建事务会按完整凭据快照统一恢复；局部回滚不得提前删除用户文件。
    if [ "${MAIN_CREATE_TX_ACTIVE:-0}" != "1" ]; then
        _safe_remove_main_credential "$cert"
        _safe_remove_main_credential "$key"
    fi
    _error "共享 YAML 写入失败，已回滚刚创建的运行配置。"
}

# 内存限额计算
_get_mem_limit() {
    local total_mem_mb=0 cgroup_limit="" candidate_mb=0
    local limit limit_file

    total_mem_mb=$(awk '/^MemTotal:/{print int($2 / 1024); exit}' /proc/meminfo 2>/dev/null)
    [[ "$total_mem_mb" =~ ^[0-9]+$ ]] || total_mem_mb=0

    # cgroup v2 的 memory.high 也可能比 memory.max 更早触发回收；取系统
    # 可见内存、memory.max 和 memory.high 中最小的有效值，兼容嵌套容器。
    if [ -r /sys/fs/cgroup/memory.max ]; then
        for limit_file in /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.high; do
            [ -r "$limit_file" ] || continue
            cgroup_limit=$(cat "$limit_file" 2>/dev/null)
            if [[ "$cgroup_limit" =~ ^[0-9]+$ ]] && [ "$cgroup_limit" -lt 9223372036854771712 ] 2>/dev/null; then
                candidate_mb=$((cgroup_limit / 1024 / 1024))
                if [ "$candidate_mb" -gt 0 ] && { [ "$total_mem_mb" -eq 0 ] || [ "$candidate_mb" -lt "$total_mem_mb" ]; }; then
                    total_mem_mb=$candidate_mb
                fi
            fi
        done
    elif [ -r /sys/fs/cgroup/memory/memory.limit_in_bytes ]; then
        cgroup_limit=$(cat /sys/fs/cgroup/memory/memory.limit_in_bytes 2>/dev/null)
        if [[ "$cgroup_limit" =~ ^[0-9]+$ ]] && [ "$cgroup_limit" -lt 9223372036854771712 ] 2>/dev/null; then
            candidate_mb=$((cgroup_limit / 1024 / 1024))
            if [ "$candidate_mb" -gt 0 ] && { [ "$total_mem_mb" -eq 0 ] || [ "$candidate_mb" -lt "$total_mem_mb" ]; }; then
                total_mem_mb=$candidate_mb
            fi
        fi
    fi

    [ "$total_mem_mb" -gt 0 ] || total_mem_mb=128

    if [ "$total_mem_mb" -le 128 ]; then
        # 128MB 机器保留更多空间给内核、TLS、socket 缓冲和测速客户端。
        limit=$((total_mem_mb * 5 / 16))
    elif [ "$total_mem_mb" -le 256 ]; then
        limit=$((total_mem_mb * 50 / 100))
    elif [ "$total_mem_mb" -le 512 ]; then
        limit=$((total_mem_mb * 65 / 100))
    else
        limit=$((total_mem_mb * 80 / 100))
    fi

    [ "$limit" -lt 32 ] && limit=32
    echo "$limit"
}

# 页缓存由内核按内存压力自动回收。容器中 /proc/sys/vm/drop_caches 可能
# 意外映射到宿主机全局开关，主动写入会影响整台宿主机，甚至触发容器重启。
_release_install_cache() {
    sync 2>/dev/null || true
    return 0
}

# GitHub API 限流兜底 (NAT 共享出口 IP 时 api.github.com 额度易被打光返回 403):
# 查最新版 tag 走 releases/latest 重定向, 资产 SHA256 走 expanded_assets 页面,
# 两者都不吃 API 额度; 解析不到摘要时调用方拒绝安装, 不降级无校验。
_github_latest_tag() {
    curl -sI --max-time 15 "https://github.com/$1/releases/latest" 2>/dev/null \
        | tr -d '\r' | sed -n 's|^[Ll]ocation:.*/releases/tag/||p' | head -n 1
}
_github_asset_digest() {
    curl -fsSL --max-time 30 "https://github.com/$1/releases/expanded_assets/$2" 2>/dev/null \
        | grep -F "digest for $3\"" | grep -o 'sha256:[0-9a-f]\{64\}' | head -n 1
}

# 安装 yq
_install_yq() {
    if [ ! -x "$YQ_BINARY" ] || ! "$YQ_BINARY" --version >/dev/null 2>&1; then
        _info "安装 yq..."
        local arch
        arch=$(uname -m)
        case $arch in
            x86_64|amd64) arch='amd64' ;;
            aarch64|arm64) arch='arm64' ;;
            armv7l|armv7|armhf) arch='arm' ;;
            *) _error "yq 不支持当前架构: $(uname -m)"; return 1 ;;
        esac
        local asset="yq_linux_${arch}"
        local release_json release_tag release_base
        release_json=$(curl -fsSL --max-time 15 https://api.github.com/repos/mikefarah/yq/releases/latest 2>/dev/null) || true
        release_tag=$(printf '%s' "$release_json" | jq -r '.tag_name // empty' 2>/dev/null)
        if [[ ! "$release_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            # API 限流兜底: 走 releases/latest 重定向拿 tag (下载/校验本来就不走 API)
            release_tag=$(_github_latest_tag mikefarah/yq)
        fi
        if [[ ! "$release_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            _error "无法解析 yq 官方 release tag。"
            return 1
        fi
        release_base="https://github.com/mikefarah/yq/releases/download/${release_tag}"

        local tmp_yq checksums_tmp order_tmp
        tmp_yq=$(mktemp "$(dirname "$YQ_BINARY")/.yq.new.XXXXXX") || return 1
        checksums_tmp=$(mktemp /tmp/singboxlite-yq-checksums.XXXXXX) || { rm -f -- "$tmp_yq"; return 1; }
        order_tmp=$(mktemp /tmp/singboxlite-yq-order.XXXXXX) || { rm -f -- "$tmp_yq" "$checksums_tmp"; return 1; }
        if ! wget -qO "$tmp_yq" "${release_base}/${asset}" \
            || ! wget -qO "$checksums_tmp" "${release_base}/checksums" \
            || ! wget -qO "$order_tmp" "${release_base}/checksums_hashes_order"; then
            rm -f -- "$tmp_yq" "$checksums_tmp" "$order_tmp"
            _error "yq 或官方校验文件下载失败。"
            return 1
        fi

        local sha_line sha_field expected_sha actual_sha
        sha_line=$(grep -n -x -m 1 'SHA-256' "$order_tmp" | cut -d: -f1)
        if ! [[ "$sha_line" =~ ^[0-9]+$ ]]; then
            rm -f -- "$tmp_yq" "$checksums_tmp" "$order_tmp"
            _error "yq 官方校验文件缺少 SHA-256 定义。"
            return 1
        fi
        sha_field=$((sha_line + 1))
        expected_sha=$(awk -v name="$asset" -v field="$sha_field" '
            $1 == name { count++; value=$field }
            END { if (count == 1) print tolower(value) }
        ' "$checksums_tmp")
        actual_sha=$(openssl dgst -sha256 "$tmp_yq" 2>/dev/null | awk '{print tolower($NF)}')
        if [[ ! "$expected_sha" =~ ^[0-9a-f]{64}$ ]] || [ "$actual_sha" != "$expected_sha" ]; then
            rm -f -- "$tmp_yq" "$checksums_tmp" "$order_tmp"
            _error "yq SHA-256 校验失败，拒绝安装。"
            return 1
        fi
        rm -f -- "$checksums_tmp" "$order_tmp"

        if ! chmod 755 "$tmp_yq" || ! "$tmp_yq" --version >/dev/null 2>&1 \
            || ! mv -f "$tmp_yq" "$YQ_BINARY"; then
            rm -f -- "$tmp_yq"
            _error "yq 下载或完整性自检失败。"
            return 1
        fi
    fi
}

# --- 核心变量定义 ---
export SINGBOX_DIR="/usr/local/etc/sing-box"
export SINGBOX_BIN="/usr/local/bin/sing-box"
export SINGBOX_FIXED_VERSION="1.13.21"
export SINGBOX_CORE_LOCK_FILE="${SINGBOX_DIR}/core-version.lock"
export YQ_BINARY="/usr/local/bin/yq"
export CONFIG_FILE="${SINGBOX_DIR}/config.json"
export RELAY_CONFIG_FILE="${SINGBOX_DIR}/relay.json"
export CLASH_YAML_FILE="${SINGBOX_DIR}/clash.yaml"
export METADATA_FILE="${SINGBOX_DIR}/metadata.json"
export ARGO_METADATA_FILE="${SINGBOX_DIR}/argo_metadata.json"
export LOG_FILE="/var/log/sing-box.log"
export ARGO_LOG_FILE="/var/log/singbox_argo.log"
export RUNTIME_DIR="/run/singboxlite"
export PID_FILE="${RUNTIME_DIR}/sing-box.pid"
export CLOUDFLARED_BIN="/usr/local/bin/cloudflared"
export XRAY_RUNTIME_DIR="${RUNTIME_DIR}"
export XRAY_PID_FILE="${XRAY_RUNTIME_DIR}/xray.pid"
export DEP_STATE_FILE="${SINGBOX_DIR}/dependencies.ok"
export DEP_STATE_VERSION="20260831-lowmem-1"
_detect_init_system
case "$INIT_SYSTEM" in
    openrc) export SERVICE_FILE="/etc/init.d/sing-box" ;;
    systemd) export SERVICE_FILE="/etc/systemd/system/sing-box.service" ;;
    *) export SERVICE_FILE="" ;;
esac

export -f _info _success _warn _warning _error _flock_wait _url_encode _url_decode _ws_path_with_early_data _cert_sha256_hex _tls_insecure_params _get_public_ip _node_ip_pref _node_ip_pref_file _public_ip_cached _public_ip_cache_file _probe_ip_family _resolve_server_ip _detect_init_system _sync_system_time _release_install_cache _atomic_modify_json _atomic_modify_json_locked _atomic_modify_yaml _atomic_modify_yaml_locked _with_state_lock _manage_service _pkg_install _get_proxy_field _add_node_to_yaml _add_node_to_yaml_locked _remove_node_from_yaml _remove_node_from_yaml_locked _find_proxy_name _nft_ensure_base _nft_delete_rules_by_comment _nft_port_expr _nft_apply_redirect_rule _nft_can_redirect _save_nftables_rules _remove_nftables_rules

export -f _time_is_container _time_probe_ntp _time_has_ss2022 _time_prepare_ntp_config _time_prepare_ntp_config_locked _time_diagnostics _time_menu

server_ip=""
_server_ip_family=""
BATCH_MODE=false
VIEW_LINKS_TMP=""
_cleanup_main_temp_files() {
    [ -z "${VIEW_LINKS_TMP:-}" ] || rm -f -- "$VIEW_LINKS_TMP"
}
trap _cleanup_main_temp_files EXIT
# 依赖安装
_install_dependencies() {
    local force="${1:-false}"
    if [ "$force" != "true" ] && [ -s "$DEP_STATE_FILE" ] && grep -qx "$DEP_STATE_VERSION" "$DEP_STATE_FILE" 2>/dev/null; then
        local missing_cached=""
        for cmd in bash jq curl wget openssl tar unzip flock; do
            if ! command -v "$cmd" &>/dev/null; then
                missing_cached="$missing_cached $cmd"
            fi
        done
        if ! _is_podman_environment && ! command -v nft &>/dev/null; then
            missing_cached="$missing_cached nftables"
        fi
        if [ -z "$missing_cached" ] && [ -x "$YQ_BINARY" ]; then
            return 0
        fi
        [ ! -x "$YQ_BINARY" ] && missing_cached="$missing_cached yq"
        _warn "依赖缓存存在，但关键工具缺失:${missing_cached}，将执行一次修复安装。"
    fi

    # 核心依赖：脚本运行的绝对前提，必须全部装上
    local lock_pkg="util-linux"
    command -v apk &>/dev/null && lock_pkg="util-linux-misc"
    local core_pkgs="bash curl jq openssl wget tar unzip ca-certificates ${lock_pkg}"
    # 可选依赖：部分功能需要，即使装失败也不致命
    local optional_pkgs="procps nftables socat iproute2 cron lsof"

    # Podman 的网络能力由容器运行时决定，即使安装 nftables 也无法写入
    # 主机 netfilter；在容器中跳过整组可选包，只保留脚本核心依赖。
    if _is_podman_environment; then
        optional_pkgs=""
        _info "检测到 Podman 容器：跳过 nftables 等可选依赖，使用 sing-box 用户态转发"
    fi
    
    # 针对不同发行版的 cron 包名适配
    if command -v apk &>/dev/null; then
        optional_pkgs="${optional_pkgs/cron/dcron}"
    elif ! command -v apt-get &>/dev/null && ! command -v yum &>/dev/null && ! command -v dnf &>/dev/null; then
        optional_pkgs="${optional_pkgs/cron/cronie}"
    fi

    _info "正在安装核心依赖..."
    _pkg_install $core_pkgs
    if ! command -v flock &>/dev/null; then
        # Alpine 版本间拆包名称有差异；其余发行版均由 util-linux 提供。
        _pkg_install util-linux 2>/dev/null || true
    fi
    
    if [ -n "$optional_pkgs" ]; then
        _info "正在安装可选依赖..."
        _pkg_install $optional_pkgs 2>/dev/null || {
            # 可选依赖批量安装失败时逐个尝试
            _warn "部分可选依赖批量安装遇到冲突，正在逐个重试..."
            for pkg in $optional_pkgs; do
                _pkg_install "$pkg" 2>/dev/null || true
            done
        }
    fi
    
    _install_yq

    # [修复] Alpine 上 dcron 安装后需手动启动 cron 守护进程
    if command -v apk &>/dev/null; then
        if command -v crond &>/dev/null; then
            # BusyBox 自带 crond 并不代表系统存在 dcron 的 OpenRC 服务；
            # 定时任务守护进程属于可选能力，不能让核心安装继承失败状态。
            rc-service dcron start 2>/dev/null || true
            rc-update add dcron default 2>/dev/null || true
        fi
    fi

    # 关键依赖验证：如果核心工具缺失则无法继续
    local missing=""
    for cmd in bash jq curl wget openssl tar unzip flock; do
        if ! command -v "$cmd" &>/dev/null; then
            missing="$missing $cmd"
        fi
    done
    if [ ! -x "$YQ_BINARY" ]; then
        missing="$missing yq"
    fi
    if [ -n "$missing" ]; then
        _error "以下关键依赖安装失败:${missing}"
        _error "请使用系统包管理器手动安装这些工具（如 apk add / apt-get install / yum install）"
        exit 1
    fi

    mkdir -p "$SINGBOX_DIR"
    printf '%s\n' "$DEP_STATE_VERSION" > "$DEP_STATE_FILE"
}

# 确保 nftables 可用，并检测实际 netfilter 写入能力
_ensure_nftables() {
    if ! command -v nft &>/dev/null; then
        _info "未检测到 nftables，尝试安装..."
        _pkg_install nftables
        if ! command -v nft &>/dev/null; then
            _error "nftables 安装失败。"
            return 1
        fi
        _success "nftables 安装成功。"
    fi

    if ! _nft_can_redirect 65530 65531; then
        _warn "nftables 命令存在，但当前环境无 netfilter 写权限（容器/LXC 无特权模式）。"
        _warn "端口转发将自动使用 sing-box 引擎代替。"
        return 2
    fi

    return 0
}

_singbox_core_is_locked() {
    [ -s "$SINGBOX_CORE_LOCK_FILE" ]
}

_write_singbox_core_lock() {
    local tmp
    mkdir -p "$SINGBOX_DIR" || return 1
    tmp=$(mktemp "${SINGBOX_CORE_LOCK_FILE}.tmp.XXXXXX") || return 1
    if ! printf '%s\n' "$SINGBOX_FIXED_VERSION" > "$tmp" \
        || ! chmod 600 "$tmp" \
        || ! mv -f "$tmp" "$SINGBOX_CORE_LOCK_FILE"; then
        rm -f -- "$tmp"
        return 1
    fi
}

_install_sing_box() {
    local requested_version="${1:-latest}"
    local api_url requested_label
    case "$requested_version" in
        latest)
            api_url="https://api.github.com/repos/SagerNet/sing-box/releases/latest"
            requested_label="最新稳定版"
            ;;
        "$SINGBOX_FIXED_VERSION")
            api_url="https://api.github.com/repos/SagerNet/sing-box/releases/tags/v${SINGBOX_FIXED_VERSION}"
            requested_label="固定版 v${SINGBOX_FIXED_VERSION}"
            ;;
        *)
            _error "不允许安装未授权的 sing-box 版本: ${requested_version}"
            return 1
            ;;
    esac
    _info "正在安装 ${requested_label} sing-box..."
    local arch=$(uname -m)
    local arch_tag
    case $arch in
        x86_64|amd64) arch_tag='amd64' ;;
        aarch64|arm64) arch_tag='arm64' ;;
        armv7l) arch_tag='armv7' ;;
        *) _error "不支持的架构：$arch"; return 1 ;;
    esac
    
    # 检测 C 库类型：Alpine 等系统使用 musl，需要下载对应版本
    local libc_suffix=""
    if ldd --version 2>&1 | grep -qi musl || [ -f /etc/alpine-release ]; then
        _info "检测到 musl libc (Alpine 等系统)，将下载 musl 版本..."
        libc_suffix="-musl"
    fi
    
    local search_pattern="linux-${arch_tag}${libc_suffix}.tar.gz"
    local asset_info release_tag release_draft release_prerelease
    local asset_count asset_name download_url asset_digest release_version expected_asset_name
    asset_info=$(curl -fsSL --retry 3 --connect-timeout 10 "$api_url" | jq -r --arg pattern "$search_pattern" '
        [.assets[] | select(.name | endswith($pattern))] as $matches
        | [(.tag_name // ""),
           (if (.draft | type) == "boolean" then .draft else true end),
           (if (.prerelease | type) == "boolean" then .prerelease else true end),
           ($matches | length), ($matches[0].name // ""),
           ($matches[0].browser_download_url // ""), ($matches[0].digest // "")]
        | @tsv
    ') || asset_info=""
    IFS=$'\t' read -r release_tag release_draft release_prerelease asset_count asset_name download_url asset_digest <<< "$asset_info"
    if [[ ! "$release_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] \
        || [ "$release_draft" != "false" ] || [ "$release_prerelease" != "false" ] \
        || [ "$asset_count" != "1" ] \
        || [[ ! "$asset_digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
        # API 限流兜底: latest 走重定向拿 tag (本身指向正式版, 跳过 draft/prerelease 检查),
        # 固定版直接拼 tag; SHA256 从 expanded_assets 页面解析, 解析不到仍拒绝安装。
        if [ "$requested_version" = "latest" ]; then
            release_tag=$(_github_latest_tag SagerNet/sing-box)
        else
            release_tag="v${requested_version}"
        fi
        if [[ "$release_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            asset_name="sing-box-${release_tag#v}-linux-${arch_tag}${libc_suffix}.tar.gz"
            download_url="https://github.com/SagerNet/sing-box/releases/download/${release_tag}/${asset_name}"
            asset_digest=$(_github_asset_digest SagerNet/sing-box "$release_tag" "$asset_name")
            asset_count=1
            release_draft=false
            release_prerelease=false
            _warn "GitHub API 不可用（可能限流），已改走官方 release 页面解析 sing-box ${release_tag}。"
        fi
    fi
    if [[ ! "$release_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] \
        || [ "$release_draft" != "false" ] || [ "$release_prerelease" != "false" ]; then
        _error "sing-box 官方发布元数据无效或不是稳定版，已拒绝安装。"
        return 1
    fi
    release_version="${release_tag#v}"
    if [ "$requested_version" != "latest" ] && [ "$release_version" != "$requested_version" ]; then
        _error "固定版响应不匹配：请求 v${requested_version}，实际为 ${release_tag}。"
        return 1
    fi
    if [ "$asset_count" != "1" ]; then
        _error "sing-box 官方发布中目标资产数量异常 (${asset_count:-无法解析})，已拒绝安装。"
        return 1
    fi
    expected_asset_name="sing-box-${release_version}-linux-${arch_tag}${libc_suffix}.tar.gz"
    if [ "$asset_name" != "$expected_asset_name" ] || [ -z "$download_url" ] \
        || [[ "$download_url" != "https://github.com/SagerNet/sing-box/releases/download/${release_tag}/${expected_asset_name}" ]]; then
        _error "无法获取可信的 sing-box 下载链接 (搜索: ${search_pattern})。"
        return 1
    fi
    if [[ ! "$asset_digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
        _error "sing-box 官方资产缺少有效的 API SHA-256 摘要，已拒绝替换核心。"
        return 1
    fi

    local temp_dir extracted_bin expected actual staged_bin extracted_version
    mkdir -p /var/tmp || { _error "创建安装临时目录失败。"; return 1; }
    # 上一次安装若被 OOM/SIGKILL 终止，退出清理不会执行。只清理本脚本
    # 使用的精确目录，避免残留的 90MB 二进制继续挤占容器内存配额。
    local stale_dir stale_pid
    for stale_dir in /var/tmp/.singbox-install.*; do
        [ -d "$stale_dir" ] || continue
        stale_pid=""
        [ -s "${stale_dir}/.active" ] && stale_pid=$(cat "${stale_dir}/.active" 2>/dev/null)
        if [ -n "$stale_pid" ] && kill -0 "$stale_pid" 2>/dev/null; then
            continue
        fi
        rm -rf -- "$stale_dir"
    done
    temp_dir=$(mktemp -d /var/tmp/.singbox-install.XXXXXX) || { _error "创建临时目录失败。"; return 1; }
    printf '%s\n' "$$" > "${temp_dir}/.active"

    # 先落盘、校验 SHA-256 通过后才解压: 边下载边解压会在校验前就把
    # 未验证的 tar 内容写到磁盘 (路径穿越/符号链接窗口)。
    local archive_file="${temp_dir}/${expected_asset_name}"
    _info "正在下载 sing-box 安装包..."
    if ! wget -qO "$archive_file" "$download_url"; then
        _error "sing-box 安装包下载失败。"
        rm -rf "$temp_dir"
        return 1
    fi
    expected="${asset_digest#sha256:}"
    if command -v sha256sum &>/dev/null; then
        actual=$(sha256sum "$archive_file" 2>/dev/null | awk '{print $1}')
    else
        actual=$(openssl dgst -sha256 "$archive_file" 2>/dev/null | awk '{print $NF}')
    fi
    if [ -z "$expected" ] || [ -z "$actual" ] || [ "${expected,,}" != "${actual,,}" ]; then
        _error "sing-box 安装包 SHA-256 校验失败，已拒绝解压和替换核心。"
        rm -rf "$temp_dir"
        return 1
    fi
    _info "sing-box 安装包 SHA-256 校验通过，正在解压..."
    if ! tar -xzf "$archive_file" -C "$temp_dir"; then
        _error "sing-box 安装包解压失败。"
        rm -rf "$temp_dir"
        return 1
    fi
    rm -f -- "$archive_file"

    extracted_bin=$(find "$temp_dir" -name sing-box -type f 2>/dev/null | head -n 1)
    if [ -z "$extracted_bin" ]; then
        _error "解压后未找到 sing-box 二进制文件。"
        rm -rf "$temp_dir"
        return 1
    fi
    chmod 755 "$extracted_bin" || { rm -rf "$temp_dir"; return 1; }
    if ! "$extracted_bin" version >/dev/null 2>&1; then
        _error "下载的 sing-box 核心无法执行，已拒绝安装。"
        rm -rf "$temp_dir"
        return 1
    fi
    extracted_version=$("$extracted_bin" version 2>/dev/null | sed -n 's/^sing-box version \([^[:space:]]*\).*/\1/p' | head -n 1)
    if [ "$extracted_version" != "$release_version" ]; then
        _error "下载核心版本与官方发布不匹配：期望 v${release_version}，实际 v${extracted_version:-未知}。"
        rm -rf "$temp_dir"
        return 1
    fi

    # 在触碰旧核心之前，用新核心校验真实的双配置组合。
    if [ -s "$CONFIG_FILE" ]; then
        local validation_relay="$RELAY_CONFIG_FILE"
        if [ ! -s "$validation_relay" ]; then
            validation_relay="${temp_dir}/relay.json"
            printf '%s\n' '{"inbounds":[],"outbounds":[],"route":{"rules":[]}}' > "$validation_relay"
        fi
        local validation_result
        if ! validation_result=$(_check_combined_config_files "$extracted_bin" "$CONFIG_FILE" "$validation_relay" 2>&1); then
            _error "新核心无法加载当前 config.json + relay.json，已取消更新："
            echo "$validation_result"
            rm -rf "$temp_dir"
            return 1
        fi
    fi

    mkdir -p "$(dirname "$SINGBOX_BIN")" || { rm -rf "$temp_dir"; return 1; }
    staged_bin=$(mktemp "$(dirname "$SINGBOX_BIN")/.sing-box.new.XXXXXX") || { rm -rf "$temp_dir"; return 1; }
    rm -f -- "$staged_bin"
    if ! mv -f -- "$extracted_bin" "$staged_bin"; then
        # /var/tmp 与安装目录通常位于同一文件系统；跨文件系统时再退回
        # cp，保证原子替换流程仍可用。
        if ! cp -- "$extracted_bin" "$staged_bin"; then
            rm -f -- "$staged_bin"; rm -rf -- "$temp_dir"; return 1
        fi
    fi
    chmod 755 "$staged_bin" || { rm -f -- "$staged_bin"; rm -rf -- "$temp_dir"; return 1; }

    SINGBOX_UPDATE_BACKUP=""
    SINGBOX_UPDATE_HAD_OLD="false"
    if [ -f "$SINGBOX_BIN" ]; then
        SINGBOX_UPDATE_HAD_OLD="true"
        SINGBOX_UPDATE_BACKUP="$(dirname "$SINGBOX_BIN")/.sing-box.rollback.$$"
        cp -p "$SINGBOX_BIN" "$SINGBOX_UPDATE_BACKUP" || {
            rm -f "$staged_bin"; rm -rf "$temp_dir"; return 1;
        }
    fi
    if ! mv -f "$staged_bin" "$SINGBOX_BIN"; then
        rm -f "$staged_bin" "$SINGBOX_UPDATE_BACKUP"
        rm -rf "$temp_dir"
        return 1
    fi

    rm -rf "$temp_dir"
    _release_install_cache
    SINGBOX_STAGED_VERSION="$release_version"
    _success "sing-box v${release_version} 已安全暂存: ${SINGBOX_BIN}"
}

_rollback_singbox_binary() {
    if [ "${SINGBOX_UPDATE_HAD_OLD:-false}" = "true" ] && [ -s "${SINGBOX_UPDATE_BACKUP:-}" ]; then
        mv -f "$SINGBOX_UPDATE_BACKUP" "$SINGBOX_BIN" && chmod 755 "$SINGBOX_BIN"
    elif [ "${SINGBOX_UPDATE_HAD_OLD:-false}" != "true" ]; then
        rm -f "$SINGBOX_BIN"
    fi
    SINGBOX_UPDATE_BACKUP=""
}

_commit_singbox_binary() {
    [ -n "${SINGBOX_UPDATE_BACKUP:-}" ] && rm -f "$SINGBOX_UPDATE_BACKUP"
    SINGBOX_UPDATE_BACKUP=""
}

_install_cloudflared() {
    if [ -x "${CLOUDFLARED_BIN}" ] && "${CLOUDFLARED_BIN}" --version >/dev/null 2>&1; then
        _info "cloudflared 已安装: $(${CLOUDFLARED_BIN} --version 2>&1 | head -n1)"
        return 0
    fi
    
    _info "正在安装依据环境所需的组件 (ca-certificates)..."
    _pkg_install ca-certificates # 关键修复：Alpine 等精简系统必须有证书才能进行 TLS 握手
    
    _info "正在安装 cloudflared..."
    local arch=$(uname -m)
    local arch_tag
    case $arch in
        x86_64|amd64) arch_tag='amd64' ;;
        aarch64|arm64) arch_tag='arm64' ;;
        armv7l) arch_tag='arm' ;;
        *) _error "不支持的架构：$arch"; return 1 ;;
    esac
    
    local asset_name="cloudflared-linux-${arch_tag}"
    local asset_count asset_info download_url asset_digest expected actual
    asset_info=$(curl -fsSL --retry 3 --connect-timeout 10 https://api.github.com/repos/cloudflare/cloudflared/releases/latest | jq -r --arg name "$asset_name" '
        [.assets[] | select(.name == $name)] as $matches
        | [($matches | length), ($matches[0].browser_download_url // ""), ($matches[0].digest // "")]
        | @tsv
    ') || asset_info=""
    IFS=$'\t' read -r asset_count download_url asset_digest <<< "$asset_info"
    if [ "$asset_count" != "1" ] || [[ ! "$asset_digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
        # API 限流兜底: 重定向拿 tag + expanded_assets 页面解析 SHA256, 解析不到仍拒绝安装。
        local cf_tag
        cf_tag=$(_github_latest_tag cloudflare/cloudflared)
        if [[ "$cf_tag" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            download_url="https://github.com/cloudflare/cloudflared/releases/download/${cf_tag}/${asset_name}"
            asset_digest=$(_github_asset_digest cloudflare/cloudflared "$cf_tag" "$asset_name")
            asset_count=1
            _warn "GitHub API 不可用（可能限流），已改走官方 release 页面解析 cloudflared ${cf_tag}。"
        fi
    fi
    if [ "$asset_count" != "1" ]; then
        _error "cloudflared 官方发布中目标资产数量异常 (${asset_count:-无法解析})。"
        return 1
    fi
    if [[ "$download_url" != https://github.com/cloudflare/cloudflared/releases/download/* ]] \
        || [[ ! "$asset_digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
        _error "cloudflared 官方资产缺少可信下载地址或 API SHA-256 摘要，已拒绝安装。"
        return 1
    fi

    mkdir -p "$(dirname "$CLOUDFLARED_BIN")" || return 1
    local tmp_cloudflared
    tmp_cloudflared=$(mktemp "$(dirname "$CLOUDFLARED_BIN")/.cloudflared.new.XXXXXX") || return 1
    if ! wget -qO "$tmp_cloudflared" "$download_url"; then
        rm -f "$tmp_cloudflared"
        _error "cloudflared 下载失败!"
        return 1
    fi
    expected="${asset_digest#sha256:}"
    if command -v sha256sum &>/dev/null; then
        actual=$(sha256sum "$tmp_cloudflared" | awk '{print $1}')
    else
        actual=$(openssl dgst -sha256 "$tmp_cloudflared" 2>/dev/null | awk '{print $NF}')
    fi
    if [ -z "$actual" ] || [ "${actual,,}" != "$expected" ]; then
        rm -f -- "$tmp_cloudflared"
        _error "cloudflared SHA-256 校验失败，已拒绝安装。"
        return 1
    fi
    chmod 755 "$tmp_cloudflared" || { rm -f "$tmp_cloudflared"; return 1; }
    if ! "$tmp_cloudflared" --version >/dev/null 2>&1; then
        rm -f "$tmp_cloudflared"
        _error "下载的 cloudflared 无法执行，已拒绝安装。"
        return 1
    fi
    mv -f "$tmp_cloudflared" "$CLOUDFLARED_BIN" || { rm -f "$tmp_cloudflared"; return 1; }
    
    _success "cloudflared 安装成功: $(${CLOUDFLARED_BIN} --version 2>&1 | head -n1)"
}

# --- Argo Tunnel 功能 ---

_prepare_argo_runtime_dir() {
    if [ -L "$RUNTIME_DIR" ]; then
        _error "Argo 运行目录不能是符号链接: $RUNTIME_DIR"
        return 1
    fi
    mkdir -p "$RUNTIME_DIR" || return 1
    chmod 700 "$RUNTIME_DIR" 2>/dev/null || return 1
}

_argo_pid_file() {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || return 1
    printf '%s/argo-%s.pid\n' "$RUNTIME_DIR" "$port"
}

_argo_log_file() {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || return 1
    printf '/var/log/singbox_argo_%s.log\n' "$port"
}

_migrate_legacy_argo_state() {
    local port="$1" pid_file legacy_pid_file legacy_log_file legacy_pid=""
    pid_file=$(_argo_pid_file "$port") || return 1
    _prepare_argo_runtime_dir || return 1
    legacy_pid_file="/tmp/singbox_argo_${port}.pid"
    legacy_log_file="/tmp/singbox_argo_${port}.log"

    if _is_pid_file_running_cmd "$pid_file" "$CLOUDFLARED_BIN"; then
        rm -f -- "$legacy_pid_file" "$legacy_log_file"
        return 0
    fi
    rm -f -- "$pid_file"

    # /tmp 旧 PID 只有在不是符号链接且 cmdline 确认为 cloudflared 时才迁移。
    if [ -s "$legacy_pid_file" ] && [ ! -L "$legacy_pid_file" ]; then
        legacy_pid=$(cat "$legacy_pid_file" 2>/dev/null)
        if _is_pid_running_cmd "$legacy_pid" "$CLOUDFLARED_BIN"; then
            printf '%s\n' "$legacy_pid" > "$pid_file" || return 1
            chmod 600 "$pid_file" 2>/dev/null || { rm -f -- "$pid_file"; return 1; }
        fi
    fi
    rm -f -- "$legacy_pid_file" "$legacy_log_file"
}

_argo_domain_resolves() {
    local domain="$1" remote_ip="" dns_json=""
    [[ "$domain" =~ ^[A-Za-z0-9-]+\.trycloudflare\.com$ ]] || return 1

    if command -v getent >/dev/null 2>&1; then
        getent ahostsv4 "$domain" >/dev/null 2>&1 && return 0
        getent hosts "$domain" >/dev/null 2>&1 && return 0
    fi
    if command -v nslookup >/dev/null 2>&1; then
        nslookup "$domain" >/dev/null 2>&1 && return 0
    fi

    # 系统递归解析器可能缓存刚创建域名的 NXDOMAIN。Quick Tunnel 属于
    # Cloudflare 服务，额外用其 DoH 端点核验公开记录，避免本机负缓存误判。
    if command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1; then
        dns_json=$(curl -fsS --connect-timeout 5 --max-time 10 \
            -H 'accept: application/dns-json' --get \
            --data-urlencode "name=${domain}" --data-urlencode 'type=A' \
            'https://1.1.1.1/dns-query' 2>/dev/null || true)
        printf '%s' "$dns_json" | jq -e '
            (.Status == 0) and any(.Answer[]?; (.type == 1 or .type == 28) and ((.data // "") | length > 0))
        ' >/dev/null 2>&1 && return 0
    fi

    # 精简容器可能同时缺少 getent/nslookup。curl 即使收到后端协议错误，
    # 只要已经解析并连接到边缘节点，也会填充 remote_ip。
    remote_ip=$(curl -ksS --connect-timeout 5 --max-time 8 -o /dev/null \
        -w '%{remote_ip}' "https://${domain}/" 2>/dev/null || true)
    [ -n "$remote_ip" ]
}

_start_argo_tunnel() {
    local target_port="$1"
    local protocol="$2"
    local token="$3" # 可选，用于固定隧道
    local retry_count="${4:-0}"
    
    # 基于端口生成独立的受保护 PID 和日志路径，并迁移旧 /tmp 状态。
    local pid_file log_file
    pid_file=$(_argo_pid_file "$target_port") || { _error "无效的 Argo 内部端口: $target_port"; return 1; }
    log_file=$(_argo_log_file "$target_port") || return 1
    _migrate_legacy_argo_state "$target_port" || return 1
    
    _info "正在启动 Argo 隧道 (端口: $target_port)..." >&2
    
    # 检查该端口对应的隧道是否已在运行
    if [ -f "$pid_file" ]; then
        local old_pid
        old_pid=$(cat "$pid_file" 2>/dev/null)
        if _is_pid_running_cmd "$old_pid" "$CLOUDFLARED_BIN"; then
            _warning "检测到端口 $target_port 的 Argo 隧道已在运行 (PID: $old_pid)" >&2
            return 0
        fi
    fi
    
    # 清理旧日志和同步时间
    rm -f -- "$pid_file" "$log_file"
    : > "$log_file" || return 1
    chmod 600 "$log_file" 2>/dev/null || return 1
    _sync_system_time
    
    if [ -n "$token" ]; then
        # --- Token 固定隧道模式 ---
        _info "启动固定隧道 (Token 模式)..." >&2
        
        # 强制锁定 protocol http2 (h2)，防止 QUIC (UDP) 被阻断导致连接失败
        # 增加 --no-autoupdate 防止在精简系统上因自更新导致的意外进程挂起
        # SX: 同样必须关掉锁 fd (见临时隧道段注释)。
        nohup "${CLOUDFLARED_BIN}" tunnel --protocol http2 --no-autoupdate run --token "$token" > "${log_file}" 2>&1 8>&- 9>&- 219>&- &
            
        local cf_pid=$!
        printf '%s\n' "$cf_pid" > "${pid_file}"
        chmod 600 "$pid_file" 2>/dev/null || true
        
        sleep 5
        if ! _is_pid_running_cmd "$cf_pid" "$CLOUDFLARED_BIN"; then
             _error "cloudflared 进程已退出！" >&2
             _error "Token 可能无效，或者网络连接被拒绝。" >&2
             echo "--- 错误日志 (最后 20 行) ---" >&2
             cat "${log_file}" | tail -20 >&2
             echo "-----------------------------"
             rm -f -- "$pid_file"
             return 1
        fi
        _enable_argo_watchdog
        _success "Argo 固定隧道 (端口: $target_port) 启动成功!" >&2
        return 0
    else
        # --- URL 临时隧道模式 ---
        _info "启动临时隧道，指向 127.0.0.1:${target_port}..." >&2
        
        # 优化：强制指定 http2 协议并禁用自动更新
        # SX: must close in-progress lock fd (8/9/219), otherwise the cloudflared daemon will
        #     inherit fd 9 (the .singboxlite.lock file descriptor) and hold the state lock forever, making all subsequent _with_state_lock timeout.
        nohup "${CLOUDFLARED_BIN}" tunnel --protocol http2 --no-autoupdate --url "http://127.0.0.1:${target_port}" \
            --logfile "${log_file}" \
            > /dev/null 2>&1 8>&- 9>&- 219>&- &
        
        local cf_pid=$!
        printf '%s\n' "$cf_pid" > "${pid_file}"
        chmod 600 "$pid_file" 2>/dev/null || true
        
        # 等待隧道启动并获取域名
        _info "等待隧道建立 (最多30秒)..." >&2
        
        local tunnel_domain=""
        local wait_count=0
        local max_wait=30
        
        while [ $wait_count -lt $max_wait ]; do
            sleep 2
            wait_count=$((wait_count + 2))
            
            # 检查进程是否还在运行
            if ! _is_pid_running_cmd "$cf_pid" "$CLOUDFLARED_BIN"; then
                _error "cloudflared 进程已退出，请检查日志: ${log_file}" >&2
                cat "${log_file}" 2>/dev/null | tail -20 >&2
                return 1
            fi
            
            # 优化域名提取正则表达式，确保无论日志格式如何变化都能准确抓取
            if [ -f "${log_file}" ]; then
                tunnel_domain=$(grep -oE 'https?://[a-zA-Z0-9-]+\.trycloudflare\.com' "${log_file}" 2>/dev/null | head -n 1 | sed -E 's|https?://||')
                if [ -n "$tunnel_domain" ]; then
                    break
                fi
            fi
            echo -n "." >&2
        done
        echo "" >&2
        
        if [ -n "$tunnel_domain" ]; then
            _info "域名已获取，正在等待 DNS 发布 (最多90秒)..." >&2
            local dns_wait=0 dns_ready=false
            while [ "$dns_wait" -lt 90 ]; do
                if _argo_domain_resolves "$tunnel_domain"; then
                    dns_ready=true
                    break
                fi
                if ! _is_pid_running_cmd "$cf_pid" "$CLOUDFLARED_BIN"; then
                    break
                fi
                sleep 5
                dns_wait=$((dns_wait + 5))
            done

            if [ "$dns_ready" != true ]; then
                _warn "Cloudflare 已分配临时域名，但 DNS 尚未发布，正在清理本次隧道。" >&2
                _is_pid_running_cmd "$cf_pid" "$CLOUDFLARED_BIN" && kill "$cf_pid" 2>/dev/null
                wait "$cf_pid" 2>/dev/null || true
                rm -f -- "$pid_file" "$log_file"
                if [ "$retry_count" -lt 1 ]; then
                    _warn "正在自动重新申请一次临时域名..." >&2
                    _start_argo_tunnel "$target_port" "$protocol" "" "$((retry_count + 1))"
                    return $?
                fi
                _error "Cloudflare 临时域名连续两次未完成 DNS 发布，请稍后重试。" >&2
                return 1
            fi

            _info "域名已发布，正在进行稳定性测试 (5秒)..." >&2
            sleep 5
            if ! _is_pid_running_cmd "$cf_pid" "$CLOUDFLARED_BIN"; then
                 _error "稳定性测试失败：cloudflared 进程异常退出。" >&2
                 cat "${log_file}" 2>/dev/null | tail -n 10 >&2
                 return 1
            fi

            _enable_argo_watchdog
            _success "Argo 临时隧道建立成功: ${tunnel_domain}" >&2
            echo "$tunnel_domain"
            return 0
        else
            _error "获取临时域名超时。请检查网络。日志最后几行：" >&2
            cat "${log_file}" 2>/dev/null | tail -n 5 >&2
            _is_pid_running_cmd "$cf_pid" "$CLOUDFLARED_BIN" && kill "$cf_pid" 2>/dev/null
            rm -f "${pid_file}"
            return 1
        fi
    fi
}

_stop_argo_tunnel() {
    local target_port="$1"
    local pid_file log_file
    pid_file=$(_argo_pid_file "$target_port") || return 1
    log_file=$(_argo_log_file "$target_port") || return 1
    _migrate_legacy_argo_state "$target_port" || return 1

    if [ -f "$pid_file" ]; then
        local pid
        pid=$(cat "$pid_file" 2>/dev/null)
        if _is_pid_running_cmd "$pid" "$CLOUDFLARED_BIN"; then
            kill "$pid" 2>/dev/null
            _success "Argo 隧道 (端口: $target_port) 已停止"
        fi
    fi
    rm -f -- "$pid_file" "$log_file" "/tmp/singbox_argo_${target_port}.pid" "/tmp/singbox_argo_${target_port}.log"
}

_stop_all_argo_tunnels() {
    _info "正在停止所有 Argo 隧道..."
    local stopped_any=false
    local stop_failed=0
    local pid_file filename port

    # 优先按元数据停止，可兼容尚未迁移的旧 /tmp PID。
    if [ -s "$ARGO_METADATA_FILE" ]; then
        while IFS= read -r port; do
            [[ "$port" =~ ^[0-9]+$ ]] || continue
            _stop_argo_tunnel "$port" || stop_failed=1
            stopped_any=true
        done < <(jq -r '.[].local_port // empty' "$ARGO_METADATA_FILE" 2>/dev/null)
    fi

    for pid_file in "$RUNTIME_DIR"/argo-*.pid; do
        [ -e "$pid_file" ] || continue
        filename=$(basename "$pid_file")
        port=${filename#argo-}
        port=${port%.pid}
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        _stop_argo_tunnel "$port" || stop_failed=1
        stopped_any=true
    done
    for pid_file in /tmp/singbox_argo_*.pid; do
        [ -e "$pid_file" ] || continue
        filename=$(basename "$pid_file")
        port=${filename#singbox_argo_}
        port=${port%.pid}
        [[ "$port" =~ ^[0-9]+$ ]] || { rm -f -- "$pid_file"; continue; }
        _stop_argo_tunnel "$port" || stop_failed=1
        stopped_any=true
    done
    if [ "$stopped_any" = false ]; then
        _warn "未找到本脚本记录的 Argo PID 文件，未执行全局 cloudflared 清理。"
    fi
    return "$stop_failed"
}

# ============================================================
# 统一 Argo 节点创建函数 (消除 VLESS/Trojan 重复代码)
# 参数: $1 = 协议类型 ("vless" 或 "trojan")
# ============================================================
_add_argo_node() {
    local protocol="$1"
    local protocol_label=""
    local proto_name=""
    case "$protocol" in
        vless) protocol_label="VLESS-WS"; proto_name="Vless" ;;
        trojan) protocol_label="Trojan-WS"; proto_name="Trojan" ;;
        *) _error "不支持的 Argo 协议: $protocol"; return 1 ;;
    esac

    _info "--- 创建 ${protocol_label} + Argo 隧道节点 ---"

    # 安装 cloudflared
    _install_cloudflared || return 1

    # === [公共] 内部端口分配 ===
    # SX: auto = 一键临时全自动 (仅 VLESS), 全程零提问直接出节点
    local auto_temp="${2:-}"
    if [ "$auto_temp" == "auto" ] && [ "$protocol" != "vless" ]; then
        _error "全自动临时模式仅支持 VLESS-WS"
        return 1
    fi
    if [ "$auto_temp" == "auto" ]; then
        input_port=""
        _info "全自动临时模式: 自动分配内部端口。"
    else
        read -p "请输入 Argo 内部监听端口 (回车随机生成): " input_port
    fi
    local port="$input_port"

    while true; do
        if [[ -n "$port" && "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1024 ] && [ "$port" -le 65535 ]; then
            _check_port_conflict "$port" "tcp" && port="" && continue
            _info "已使用监听端口: ${port}"
            break
        else
            [ -n "$port" ] && _warning "端口格式无效，将重新生成..."
            # 使用内建算法生成随机端口 (10000-60000)，移除 shuf 依赖
            port=$(( $(od -An -tu2 -N2 /dev/urandom | tr -d ' ') % 50001 + 10000 ))
            _info "正在尝试分配随机内部端口: ${port}..."
        fi
    done

    # === [公共] WebSocket 路径 ===
    if [ "$auto_temp" == "auto" ]; then
        ws_path=""
    else
        # SX: 随机自动生成 (等效回车), 不再提问
        ws_path=""
    fi
    if [ -z "$ws_path" ]; then
        ws_path="/"$(${SINGBOX_BIN} generate rand --hex 8)
        _info "已生成随机路径: ${ws_path}"
    else
        [[ ! "$ws_path" == /* ]] && ws_path="/${ws_path}"
    fi

    # === [协议特定] Trojan 密码输入 ===
    local password=""
    if [ "$protocol" == "trojan" ]; then
        # SX: 随机自动生成 (等效回车), 不再提问
        password=""
        if [ -z "$password" ]; then
            password=$(${SINGBOX_BIN} generate rand --hex 16)
            _info "已生成随机密码: ${password}"
        fi
    fi

    # === [公共] 隧道模式选择 ===
    # SX: auto = 一键临时全自动, 直接固定临时模式零提问
    if [ "$auto_temp" == "auto" ]; then
        tunnel_mode="1"
        _info "全自动临时模式: 使用 [临时隧道] (cloudflared 直连)。"
    else
        echo ""
        echo "请选择隧道模式:"
        echo "  1. 临时隧道 (无需配置, 随机域名, 不稳定，重启失效)"
        echo "  2. 固定隧道 (需 Token, 自定义域名, 稳定持久，重启不失效)"
        # SX: 默认改固定隧道 —— 临时隧道走三合一一键即可, 手动进来基本都为套固定隧道
        read -p "请选择 [1/2] (默认: 2): " tunnel_mode
        tunnel_mode=${tunnel_mode:-2}
    fi

    local token=""
    local tunnel_domain=""
    local argo_type="temp"

    if [ "$tunnel_mode" == "2" ]; then
        argo_type="fixed"
        _info "您选择了 [固定隧道] 模式。"
        echo ""
        _info "请粘贴 Cloudflare Tunnel Token (支持直接粘贴CF网页端所给出的任何安装命令):"
        read -p "Token: " input_token
        # 自动提取 Token
        token=$(echo "$input_token" | grep -oE 'ey[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+' | head -1)
        if [ -z "$token" ]; then
             token=$(echo "$input_token" | grep -oE 'ey[A-Za-z0-9_-]{20,}' | head -1)
        fi
        if [ -z "$token" ]; then
             token="$input_token"
        fi

        if [ -z "$token" ]; then _error "Token 不能为空"; return 1; fi
        _info "已识别 Token (前20位): ${token:0:20}..."

        echo ""
        _info "请输入该 Tunnel 绑定的域名 (用于生成客户端配置):"
        read -p "域名 (例如 tunnel.example.com): " input_domain
        if [ -z "$input_domain" ]; then _error "域名不能为空"; return 1; fi
        tunnel_domain="$input_domain"

        echo ""
        _info "【重要提示】请务必去 Cloudflare Dashboard 配置该 Tunnel 的 Public Hostname:"
        _info "  Public Hostname: ${tunnel_domain}"
        _info "  Service: http://localhost:${port}"
        echo ""
        echo ""
    else
        _info "您选择了 [临时隧道] 模式。"
    fi

    # === [公共] 节点名称 ===
    # SX: 统一 CF-B 前缀 (临时/固定同格式 CF-B-端口), 重名自动加随机字母
    local default_name="CF-B-${port}"

    echo ""
    if [ "$auto_temp" == "auto" ]; then
        local name="$(_unique_node_name "$default_name")"
    else
        custom_name=""  # SX: 节点名自动取默认, 不再询问
        local name=$(_unique_node_name "${custom_name:-$default_name}")
    fi

    # === [协议特定] 生成凭据、tag 和 Inbound ===
    local tag="argo-${protocol}-ws-${port}"
    local uuid=""
    local inbound_json=""

    if [ "$protocol" == "vless" ]; then
        uuid=$(${SINGBOX_BIN} generate uuid)
        inbound_json=$(jq -n \
            --arg t "$tag" \
            --arg p "$port" \
            --arg u "$uuid" \
            --arg wsp "$ws_path" \
            --argjson ed "$WS_EARLY_DATA_SIZE" \
            --arg edh "$WS_EARLY_DATA_HEADER" \
            '{
                "type": "vless",
                "tag": $t,
                "listen": "127.0.0.1",
                "listen_port": ($p|tonumber),
                "users": [{"uuid": $u, "flow": ""}],
                "transport": {
                    "type": "ws",
                    "path": $wsp,
                    "max_early_data": $ed,
                    "early_data_header_name": $edh
                }
            }')
    elif [ "$protocol" == "trojan" ]; then
        inbound_json=$(jq -n \
            --arg t "$tag" \
            --arg p "$port" \
            --arg pw "$password" \
            --arg wsp "$ws_path" \
            --argjson ed "$WS_EARLY_DATA_SIZE" \
            --arg edh "$WS_EARLY_DATA_HEADER" \
            '{
                "type": "trojan",
                "tag": $t,
                "listen": "127.0.0.1",
                "listen_port": ($p|tonumber),
                "users": [{"password": $pw}],
                "transport": {
                    "type": "ws",
                    "path": $wsp,
                    "max_early_data": $ed,
                    "early_data_header_name": $edh
                }
            }')
    fi

    _merge_new_inbounds "$inbound_json" || return 1

    # === [公共] 重启 + 启动隧道 ===
    _manage_service "restart"
    sleep 2

    if [ "$argo_type" == "fixed" ]; then
        if ! _start_argo_tunnel "$port" "${protocol}-ws" "$token"; then
             _atomic_modify_json "$CONFIG_FILE" 'del(.inbounds[] | select(.tag == $tag))' --arg tag "$tag"
             _manage_service "restart"
             return 1
        fi
    else
        local real_domain=$(_start_argo_tunnel "$port" "${protocol}-ws")
        if [ -z "$real_domain" ] || [ "$real_domain" == "" ]; then
            _error "隧道启动失败，正在回滚配置..."
            _atomic_modify_json "$CONFIG_FILE" 'del(.inbounds[] | select(.tag == $tag))' --arg tag "$tag"
            _manage_service "restart"
            return 1
        fi
        tunnel_domain="$real_domain"
    fi

    # === [协议特定] 保存元数据 ===
    local credential_key="" credential_val=""
    if [ "$protocol" == "vless" ]; then
        credential_key="uuid"; credential_val="$uuid"
    else
        credential_key="password"; credential_val="$password"
    fi

    local argo_meta=$(jq -n \
        --arg tag "$tag" \
        --arg name "$name" \
        --arg domain "$tunnel_domain" \
        --arg port "$port" \
        --arg cred_val "$credential_val" \
        --arg cred_key "$credential_key" \
        --arg path "$ws_path" \
        --arg protocol "${protocol}-ws" \
        --arg type "$argo_type" \
        --arg token "$token" \
        --arg created "$(date '+%Y-%m-%d %H:%M:%S')" \
        '{($tag): {name: $name, domain: $domain, local_port: ($port|tonumber), ($cred_key): $cred_val, path: $path, protocol: $protocol, type: $type, token: $token, created_at: $created}}')

    if [ ! -f "$ARGO_METADATA_FILE" ]; then
        echo '{}' > "$ARGO_METADATA_FILE"
    fi
    _atomic_modify_json "$ARGO_METADATA_FILE" '. + $meta' --argjson meta "$argo_meta" || return 1

    # === [协议特定] Clash 配置 + 分享链接 ===
    local proxy_json=""
    if [ "$protocol" == "vless" ]; then
        proxy_json=$(jq -n \
            --arg n "$name" \
            --arg s "$tunnel_domain" \
            --arg u "$uuid" \
            --arg wsp "$ws_path" \
            --argjson ed "$WS_EARLY_DATA_SIZE" \
            --arg edh "$WS_EARLY_DATA_HEADER" \
            '{
                "name": $n,
                "type": "vless",
                "server": $s,
                "port": 443,
                "uuid": $u,
                "tls": true,
                "udp": true,
                "skip-cert-verify": false,
                "network": "ws",
                "servername": $s,
                "ws-opts": {
                    "path": $wsp,
                    "max-early-data": $ed,
                    "early-data-header-name": $edh,
                    "headers": {
                        "Host": $s
                    }
                }
            }')
    elif [ "$protocol" == "trojan" ]; then
        proxy_json=$(jq -n \
            --arg n "$name" \
            --arg s "$tunnel_domain" \
            --arg pw "$password" \
            --arg wsp "$ws_path" \
            --argjson ed "$WS_EARLY_DATA_SIZE" \
            --arg edh "$WS_EARLY_DATA_HEADER" \
            '{
                "name": $n,
                "type": "trojan",
                "server": $s,
                "port": 443,
                "password": $pw,
                "udp": true,
                "skip-cert-verify": false,
                "network": "ws",
                "sni": $s,
                "ws-opts": {
                    "path": $wsp,
                    "max-early-data": $ed,
                    "early-data-header-name": $edh,
                    "headers": {
                        "Host": $s
                    }
                }
            }')
    fi

    if ! _add_node_to_yaml "$proxy_json"; then
        _stop_argo_tunnel "$port"
        _atomic_modify_json "$CONFIG_FILE" 'del(.inbounds[] | select(.tag == $tag))' --arg tag "$tag" >/dev/null 2>&1 || true
        _atomic_modify_json "$ARGO_METADATA_FILE" 'del(.[$tag])' --arg tag "$tag" >/dev/null 2>&1 || true
        return 1
    fi

    # === [公共] 启用守护 + 显示结果 ===
    # 守护是 Argo 节点的完整性条件；失败时回滚本次节点，避免产生
    # 表面创建成功但重启后无法自愈的半成品状态。
    if ! _enable_argo_watchdog; then
        _stop_argo_tunnel "$port"
        _atomic_modify_json "$CONFIG_FILE" 'del(.inbounds[] | select(.tag == $tag))' --arg tag "$tag" >/dev/null 2>&1 || true
        _atomic_modify_json "$ARGO_METADATA_FILE" 'del(.[$tag])' --arg tag "$tag" >/dev/null 2>&1 || true
        _remove_node_from_yaml "$name" >/dev/null 2>&1 || true
        _manage_service "restart" >/dev/null 2>&1 || true
        return 1
    fi

    echo ""
    _success "${protocol_label} + Argo 节点创建成功!"
    echo "-------------------------------------------"
    echo -e "节点名称: ${GREEN}${name}${NC}"
    echo -e "隧道类型: ${CYAN}${argo_type}${NC}"
    echo -e "隧道域名: ${CYAN}${tunnel_domain}${NC}"
    echo -e "本地端口: ${port}"
    echo "-------------------------------------------"
    
    # 使用统一链接生成器进行展示与持久化
    if [ "$protocol" == "vless" ]; then
        _show_node_link "vless-ws" "$name" "$tunnel_domain" "443" "$tag" "$uuid" "$ws_path"
    else
        _show_node_link "trojan-ws" "$name" "$tunnel_domain" "443" "$tag" "$password" "$ws_path"
    fi
    
    echo "-------------------------------------------"
    if [ "$argo_type" == "temp" ]; then
        _warning "注意: 临时隧道每次重启域名会变化！"
    fi
}

# 保留原始函数名作为薄包装器，确保向后兼容
_add_argo_vless_ws() { _add_argo_node "vless"; }

_add_argo_trojan_ws() { _add_argo_node "trojan"; }

_view_argo_nodes() {
    _info "--- Argo 隧道节点信息 ---"
    
    if [ ! -f "$ARGO_METADATA_FILE" ] || [ "$(jq 'length' "$ARGO_METADATA_FILE")" -eq 0 ]; then
        _warning "没有 Argo 隧道节点。"
        return
    fi
    
    echo "==================================================="
    # 遍历并显示
    jq -r 'to_entries[] | "\(.key)|\(.value.name)|\(.value.type)|\(.value.protocol)|\(.value.local_port)|\(.value.domain)|\(.value.uuid // "")|\(.value.path // "")|\(.value.password // "")"' "$ARGO_METADATA_FILE" | \
    while IFS='|' read -r tag name argo_type protocol port domain uuid path password; do
        echo -e "节点: ${GREEN}${name}${NC}"
        echo -e "  协议: ${protocol}"
        echo -e "  端口: ${port}"
        
        # 检查状态
        local pid_file
        _migrate_legacy_argo_state "$port" >/dev/null 2>&1 || true
        pid_file=$(_argo_pid_file "$port")
        local state="${RED}已停止${NC}"
        local running_domain=""
        
        # [M4] 一次读取 PID 到变量，避免重复 cat
        local pid=""
        if [ -f "$pid_file" ]; then pid=$(cat "$pid_file" 2>/dev/null); fi
        if _is_pid_running_cmd "$pid" "$CLOUDFLARED_BIN"; then
             state="${GREEN}运行中${NC} (PID: $pid)"
             # 如果是临时的，尝试从 log 读最新域名
             if [ "$argo_type" == "temp" ] || [ -z "$domain" ] || [ "$domain" == "null" ]; then
                  local log_file
                  log_file=$(_argo_log_file "$port")
                  local temp_domain=$(grep -o 'https://[a-zA-Z0-9-]*\.trycloudflare\.com' "$log_file" 2>/dev/null | tail -1 | sed 's|https://||')
                   [ -n "$temp_domain" ] && domain="$temp_domain"
             fi
             running_domain="$domain"
        fi
        
        if [ -n "$domain" ] && [ "$domain" != "null" ]; then
             local link=""
             
             # [新架构] 优先使用持久化链接
             link=$(jq -r --arg t "$tag" '.[$t].share_link // empty' "$ARGO_METADATA_FILE")
             
              if [ -z "$link" ] || [ "$link" == "null" ]; then
                  local safe_name=$(_url_encode "$name")
                  local ed_path=$(_ws_path_with_early_data "$path")
                  local safe_path=$(_url_encode "$ed_path")
                  
                  if [[ "$protocol" == "vless-ws" ]]; then
                      link="vless://${uuid}@${domain}:443?encryption=none&security=tls&type=ws&host=${domain}&path=${safe_path}&sni=${domain}#${safe_name}"
                 elif [[ "$protocol" == "trojan-ws" ]]; then
                     local safe_pw=$(_url_encode "$password")
                     link="trojan://${safe_pw}@${domain}:443?security=tls&type=ws&host=${domain}&path=${safe_path}&sni=${domain}#${safe_name}"
                 fi
             fi

             if [ -n "$link" ]; then
                  echo -e "  ${YELLOW}链接:${NC} $link"
             fi
        fi
         echo "-------------------------------------------"
    done
    
    # SX: 旧的 "[9] 重启隧道" 提示已移除 —— sx 侧重启走 [6] 分支 (Argo 隧道重启→临时重建贴新链接), 无对应编号
    echo "==================================================="
}

_delete_argo_node() {
    if [ ! -f "$ARGO_METADATA_FILE" ] || [ "$(jq 'length' "$ARGO_METADATA_FILE")" -eq 0 ]; then
        _warning "没有 Argo 隧道节点可删除。"
        return
    fi
    
    _info "--- 删除 Argo 隧道节点 ---"
    
    # SX: 支持无头直调 —— 传入端口参数时直接定位节点, 不走交互选择
    local target_port="${1:-}"
    # 读取所有节点到数组
    local i=1
    local keys=()
    local names=()
    local ports=()
    
    # 必须使用 while read 处理 process substitution 避免子 shell 问题
    while IFS='|' read -r key name port; do
        keys+=("$key")
        names+=("$name")
        ports+=("$port")
        [ -z "$target_port" ] && echo -e " ${CYAN}$i)${NC} ${name} (端口: $port)"
        ((i++))
    done < <(jq -r 'to_entries[] | "\(.key)|\(.value.name)|\(.value.local_port)"' "$ARGO_METADATA_FILE")
    
    if [ ${#keys[@]} -eq 0 ]; then
         _warning "读取元数据失败。"
         return
    fi

    local idx=-1
    if [ -n "$target_port" ]; then
        local _k
        for _k in "${!ports[@]}"; do
            [ "${ports[$_k]}" = "$target_port" ] && idx="$_k" && break
        done
        if [ "$idx" -lt 0 ]; then
            _error "未找到端口为 ${target_port} 的 Argo 节点。"
            return
        fi
    else
        echo " 0) 返回"
        read -p "请选择要删除的节点: " choice
        
        if [[ ! "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 0 ] || [ "$choice" -gt "${#keys[@]}" ]; then
            _error "无效输入"
            return
        fi
        
        if [ "$choice" -eq 0 ]; then return; fi
        
        idx=$((10#$choice - 1))
    fi
    local selected_key="${keys[$idx]}"
    local selected_name="${names[$idx]}"
    local selected_port="${ports[$idx]}"
    
    _info "正在删除节点: ${selected_name} (端口: ${selected_port})..."
    local delete_failed=0
    
    # 1. 停止该节点的隧道进程
    _stop_argo_tunnel "$selected_port" || { _error "停止 Argo 隧道进程失败。"; delete_failed=1; }
    
    # 2. 从 sing-box 配置文件中移除 inbound
    _atomic_modify_json "$CONFIG_FILE" 'del(.inbounds[] | select(.tag == $tag))' --arg tag "$selected_key" || { _error "从主配置移除 Argo 入站失败。"; delete_failed=1; }
    
    # 3. 删除 Argo 元数据
    _atomic_modify_json "$ARGO_METADATA_FILE" 'del(.[$tag])' --arg tag "$selected_key" || { _error "删除 Argo 元数据失败。"; delete_failed=1; }
    
    # 4. 删除 Clash 配置
    _remove_node_from_yaml "$selected_name" || { _error "删除 Clash YAML 条目失败。"; delete_failed=1; }
    
    # 5. 检查是否还有节点，如果没有则禁用守护进程
    if [ "$(jq 'length' "$ARGO_METADATA_FILE" 2>/dev/null || echo 1)" -eq 0 ]; then
        _disable_argo_watchdog || delete_failed=1
    fi

    # 6. 重启 sing-box
    _manage_service "restart" || { _error "删除后重启 sing-box 失败。"; delete_failed=1; }
    
    if [ "$delete_failed" -ne 0 ]; then
        _error "节点 ${selected_name} 删除未完全成功，请检查上方报错与残留。"
        return 1
    fi
    _success "节点 ${selected_name} 已删除！"
}

_stop_argo_menu() {
    _info "--- 停止 Argo 隧道进程 (保留配置) ---"
    # 复用选择逻辑
    local i=1
    local keys=()
    local names=()
    local ports=()
    
    while IFS='|' read -r key name port; do
        keys+=("$key")
        names+=("$name")
        ports+=("$port")
        echo -e " ${CYAN}$i)${NC} ${name} (端口: $port)"
        ((i++))
    done < <(jq -r 'to_entries[] | "\(.key)|\(.value.name)|\(.value.local_port)"' "$ARGO_METADATA_FILE")
    
    echo " a) 停止所有运行中的隧道"
    echo " 0) 返回"
    read -p "请选择: " choice
    
    if [ "$choice" == "a" ]; then
        _stop_all_argo_tunnels
        _success "所有隧道已停止指令发送。"
        return
    fi
    
    if [[ ! "$choice" =~ ^[0-9]+$ ]] || [ "$choice" -lt 0 ] || [ "$choice" -gt "${#keys[@]}" ]; then
        _error "无效输入"
        return
    fi
    if [ "$choice" -eq 0 ]; then return; fi
    
    local idx=$((10#$choice - 1))
    local selected_port="${ports[$idx]}"
    
    _stop_argo_tunnel "$selected_port"
}

_restart_argo_tunnel_menu() {
    _info "--- 重启 Argo 隧道 ---"
    
     if [ ! -f "$ARGO_METADATA_FILE" ] || [ "$(jq 'length' "$ARGO_METADATA_FILE")" -eq 0 ]; then
        _warning "没有 Argo 隧道节点。"
        return
    fi

    # 选择逻辑
    local i=1
    local keys=()
    local names=()
    local ports=()
    local protocols=()
    local types=()
    local tokens=()
    
    while IFS='|' read -r key name port proto type token; do
        keys+=("$key")
        names+=("$name")
        ports+=("$port")
        protocols+=("$proto")
        types+=("$type")
        tokens+=("$token")
        echo -e " ${CYAN}$i)${NC} ${name} (端口: $port)"
        ((i++))
    done < <(jq -r 'to_entries[] | "\(.key)|\(.value.name)|\(.value.local_port)|\(.value.protocol)|\(.value.type)|\(.value.token)"' "$ARGO_METADATA_FILE")
    
    echo " a) 重启所有节点"
    echo " 0) 返回"
    read -p "请选择: " choice
    
    local selected_indices=()
    if [ "$choice" == "a" ]; then
        # 生成所有索引
        for ((j=0; j<${#keys[@]}; j++)); do selected_indices+=("$j"); done
    elif [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -gt 0 ] && [ "$choice" -le "${#keys[@]}" ]; then
        selected_indices+=($((10#$choice - 1)))
    else
        if [ "$choice" -ne 0 ]; then _error "无效输入"; fi
        return
    fi

    # 增强参数提取，为同步链接做准备
    local names=() ports=() protocols=() types=() tokens=() tags=() uuids=() passwords=() paths=()
    while IFS='|' read -r key name port proto type token uuid pw path; do
        tags+=("$key")
        names+=("$name")
        ports+=("$port")
        protocols+=("$proto")
        types+=("$type")
        tokens+=("$token")
        uuids+=("$uuid")
        passwords+=("$pw")
        paths+=("$path")
    done < <(jq -r 'to_entries[] | "\(.key)|\(.value.name)|\(.value.local_port)|\(.value.protocol)|\(.value.type)|\(.value.token // "")|\(.value.uuid // "")|\(.value.password // "")|\(.value.path // "")"' "$ARGO_METADATA_FILE")

    for i in "${!selected_indices[@]}"; do
        local idx="${selected_indices[$i]}"
        local tag="${tags[$idx]}"
        local name="${names[$idx]}"
        local port="${ports[$idx]}"
        local proto_full="${protocols[$idx]}"
        local type="${types[$idx]}"
        local token="${tokens[$idx]}"
        local uuid="${uuids[$idx]}"
        local password="${passwords[$idx]}"
        local ws_path="${paths[$idx]}"
        
        # 提取 protocol 简写用于 _start_argo_tunnel (vless/trojan)
        local proto_short="vless"
        [[ "$proto_full" == "trojan-ws" ]] && proto_short="trojan"

        _info "正在重启: $name (端口: $port)..."
        
        # 停止
        _stop_argo_tunnel "$port"
        sleep 1
        
        # 启动
        local new_domain=""
        if [ "$type" == "fixed" ]; then
            if _start_argo_tunnel "$port" "$proto_short-ws" "$token"; then
                 new_domain=$(jq -r --arg tag "$tag" '.[$tag].domain // empty' "$ARGO_METADATA_FILE")
            else
                 _error "固定隧道重启失败: $name"
            fi
        else
            new_domain=$(_start_argo_tunnel "$port" "$proto_short-ws")
            if [ -n "$new_domain" ]; then
                 _atomic_modify_json "$ARGO_METADATA_FILE" '.[$tag].domain = $domain' \
                     --arg tag "$tag" --arg domain "$new_domain"
                 _success "更新临时域名: $new_domain"
                 
                 # [同步链接] 临时域名变动，立即重新持久化链接并当场贴出完整分享链接
                 if [[ "$proto_full" == "vless-ws" ]]; then
                     _show_node_link "vless-ws" "$name" "$new_domain" "443" "$tag" "$uuid" "$ws_path"
                 else
                     _show_node_link "trojan-ws" "$name" "$new_domain" "443" "$tag" "$password" "$ws_path"
                 fi
            else
                 _error "临时隧道重启失败: $name"
            fi
        fi
    done
    _success "操作完成。"
    _pause_back   # SX: 重启结果(临时新域名/新链接)输出后停留, 不被上级菜单 clear 瞬擦
}

# --- Argo 守护进程逻辑 ---

_argo_keepalive() {
    # keepalive 使用受保护运行目录中的 flock，避免可预测 /tmp 锁和并发重启。
    _prepare_argo_runtime_dir || return 1
    command -v flock >/dev/null 2>&1 || { _error "缺少 flock，Argo 守护任务已拒绝无锁运行。"; return 1; }
    exec 7>"${RUNTIME_DIR}/argo-keepalive.lock" || return 1
    flock -n 7 || { exec 7>&-; return 0; }

    # --- 性能优化: 日志轮转 (10MB) ---
    local max_size=$((10 * 1024 * 1024))
    local log_size
    for log in "$LOG_FILE" "$ARGO_LOG_FILE"; do
        log_size=0
        [ -f "$log" ] && log_size=$(wc -c < "$log" 2>/dev/null || echo 0)
        if [[ "$log_size" =~ ^[0-9]+$ ]] && [ "$log_size" -ge "$max_size" ]; then
            local log_tmp
            log_tmp=$(mktemp "${log}.tmp.XXXXXX") || continue
            if tail -n 1000 "$log" > "$log_tmp"; then
                chmod 600 "$log_tmp" 2>/dev/null || true
                mv -f "$log_tmp" "$log"
            else
                rm -f "$log_tmp"
            fi
        fi
    done

    # 如果元数据文件不存在或为空，不需要守护
    if [ ! -f "$ARGO_METADATA_FILE" ] || [ "$(jq 'length' "$ARGO_METADATA_FILE" 2>/dev/null)" -eq 0 ]; then
        flock -u 7 2>/dev/null || true
        exec 7>&-
        return
    fi

    # 遍历所有节点。这里不能使用 TSV 配合 IFS=$'\t'：临时隧道的 token
    # 必然为空，而 Bash 会折叠连续的空白 IFS 字符，导致 protocol/name/uuid
    # 整体左移，守护重启后甚至会把 UUID 误写成节点名称。逐条读取紧凑 JSON
    # 可同时正确保留空字段以及名称、路径中的空格和分隔符。
    local entry tag port type token protocol name uuid password path
    while IFS= read -r entry; do
        [ -z "$entry" ] && continue
        tag=$(jq -r '.key // empty' <<< "$entry")
        port=$(jq -r '.value.local_port // empty' <<< "$entry")
        type=$(jq -r '.value.type // ""' <<< "$entry")
        token=$(jq -r '.value.token // ""' <<< "$entry")
        protocol=$(jq -r '.value.protocol // "vless-ws"' <<< "$entry")
        name=$(jq -r '.value.name // ""' <<< "$entry")
        uuid=$(jq -r '.value.uuid // ""' <<< "$entry")
        password=$(jq -r '.value.password // ""' <<< "$entry")
        path=$(jq -r '.value.path // ""' <<< "$entry")
        [ -z "$tag" ] && continue
        [[ "$port" =~ ^[0-9]+$ ]] || {
            logger "sing-box-watchdog: Ignoring invalid Argo metadata entry: $tag"
            continue
        }
        
        local pid_file
        _migrate_legacy_argo_state "$port" >/dev/null 2>&1 || true
        pid_file=$(_argo_pid_file "$port")
        local is_running=false
        
        if [ -f "$pid_file" ]; then
            local pid=$(cat "$pid_file" 2>/dev/null)
            if _is_pid_running_cmd "$pid" "$CLOUDFLARED_BIN"; then
                is_running=true
            fi
        fi
        
        if [ "$is_running" = false ]; then
            logger "sing-box-watchdog: Detected dead tunnel for $tag (Port: $port). Restarting..."
            
            # 提取 protocol 简写用于 _start_argo_tunnel (vless/trojan)
            local proto_short="vless"
            [[ "$protocol" == "trojan-ws" ]] && proto_short="trojan"

            if [ "$type" == "fixed" ] && [ -n "$token" ]; then
                 if _start_argo_tunnel "$port" "$proto_short-ws" "$token"; then
                     logger "sing-box-watchdog: Fixed tunnel $tag restarted successfully."
                 else
                     logger "sing-box-watchdog: Failed to restart fixed tunnel $tag."
                 fi
            else
                 # 临时隧道
                 local new_domain=$(_start_argo_tunnel "$port" "$proto_short-ws")
                 if [ -n "$new_domain" ]; then
                      # 更新元数据
                      _atomic_modify_json "$ARGO_METADATA_FILE" '.[$tag].domain = $domain' \
                          --arg tag "$tag" --arg domain "$new_domain"
                      logger "sing-box-watchdog: Temp tunnel $tag restarted with new domain: $new_domain"
                      
                      # [同步链接] 临时域名变动，静默更新持久化链接
                      if [[ "$protocol" == "vless-ws" ]]; then
                          _show_node_link "vless-ws" "$name" "$new_domain" "443" "$tag" "$uuid" "$path" >/dev/null
                      else
                          _show_node_link "trojan-ws" "$name" "$new_domain" "443" "$tag" "$password" "$path" >/dev/null
                      fi
                 else
                      logger "sing-box-watchdog: Failed to restart temp tunnel $tag."
                 fi
            fi
        fi
    done < <(jq -c 'to_entries[]' "$ARGO_METADATA_FILE" 2>/dev/null)
    flock -u 7 2>/dev/null || true
    exec 7>&-
}

_ensure_cron_service() {
    local purpose="${1:-后台任务}"
    local cron_pkg="cron"
    local services=(cron crond cronie)
    local service_name started=false

    if command -v apk &>/dev/null; then
        cron_pkg="dcron"
        services=(dcron crond)
    elif ! command -v apt-get &>/dev/null; then
        cron_pkg="cronie"
        services=(crond cronie)
    fi

    if ! command -v crontab &>/dev/null; then
        _info "正在按需安装${purpose}依赖: ${cron_pkg}..."
        if ! _pkg_install "$cron_pkg" || ! command -v crontab &>/dev/null; then
            _error "安装${purpose}依赖失败。"
            return 1
        fi
    fi

    case "${INIT_SYSTEM:-}" in
        systemd)
            for service_name in "${services[@]}"; do
                if systemctl enable --now "${service_name}.service" >/dev/null 2>&1; then
                    started=true
                    break
                fi
            done
            ;;
        openrc)
            for service_name in "${services[@]}"; do
                if rc-service "$service_name" start >/dev/null 2>&1; then
                    rc-update add "$service_name" default >/dev/null 2>&1 || true
                    started=true
                    break
                fi
            done
            ;;
        *)
            if command -v service &>/dev/null; then
                for service_name in "${services[@]}"; do
                    if service "$service_name" start >/dev/null 2>&1; then
                        started=true
                        break
                    fi
                done
            fi
            ;;
    esac

    if [ "$started" != true ]; then
        _error "Cron 服务启动失败，无法启用${purpose}。"
        return 1
    fi
}

_ensure_argo_cron() {
    _ensure_cron_service "Argo 守护"
}

_enable_argo_watchdog() {
    # Podman 低内存安装会跳过可选包；仅在使用 Argo 时按需安装 cron。
    local job="* * * * * bash ${SELF_SCRIPT_PATH} keepalive >/dev/null 2>&1"

    _ensure_argo_cron || return 1
    if crontab -l 2>/dev/null | grep -Fq "$job"; then
        return 0
    fi

    _info "正在添加后台守护进程 (Watchdog)..."
    if (crontab -l 2>/dev/null; echo "$job") | crontab -; then
        _success "守护进程已启用！(每分钟检查并自动修复失效隧道)"
        return 0
    fi

    _error "添加 Crontab 失败，未创建不受守护的隧道节点。"
    return 1
}

_disable_argo_watchdog() {
    # 主脚本与 s 入口共用 Argo 元数据, 两者写入的看门狗行需一起移除
    local job="bash ${SELF_SCRIPT_PATH} keepalive"
    local others='bash (/usr/local/etc/sx-cf-lite/(singbox|singbox-lite_tunnel)\.sh|/tmp/sb-argo\.[^[:space:]]*) keepalive'

    if crontab -l 2>/dev/null | grep -Fq "$job" \
        || crontab -l 2>/dev/null | grep -qE "$others"; then
        _info "正在移除后台守护进程..."
        crontab -l 2>/dev/null | grep -Fv "$job" | grep -vE "$others" | crontab -
        local -a _cron_status=("${PIPESTATUS[@]}")
        if [ "${_cron_status[3]:-1}" -ne 0 ]; then
            _error "移除守护进程 crontab 失败。"
            return 1
        fi
        _success "守护进程已移除。"
    fi
}

_uninstall_argo() {
    _warning "！！！警告！！！"
    _warning "本操作将删除所有 Argo 隧道节点和 cloudflared 程序。"
    echo ""
    echo "即将删除的内容："
    echo -e "  ${RED}-${NC} cloudflared 程序: ${CLOUDFLARED_BIN}"
    echo -e "  ${RED}-${NC} 所有 Argo 日志文件和元数据文件"
    
    if [ -f "$ARGO_METADATA_FILE" ]; then
        local argo_count=$(jq 'length' "$ARGO_METADATA_FILE" 2>/dev/null || echo "0")
        echo -e "  ${RED}-${NC} Argo 节点数量: ${argo_count} 个"
    fi
    
    echo ""
    read -p "$(echo -e ${YELLOW}"确定要卸载 Argo 服务吗? (y/N): "${NC})" confirm
    
    if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
        _info "卸载已取消。"
        return
    fi
    
    _info "正在卸载 Argo 服务..."
    local uninstall_failed=0
    
    # 1. 停止所有隧道进程
    _stop_all_argo_tunnels || { _error "停止 Argo 隧道进程有失败。"; uninstall_failed=1; }
    
    # 2. 删除 sing-box 中的 Argo inbound 配置
    if [ -f "$ARGO_METADATA_FILE" ]; then
        # 先保存键数组；不要依赖空白拆词，也不要把键直接拼进 jq 程序。
        local tags=()
        mapfile -t tags < <(jq -r 'keys[]' "$ARGO_METADATA_FILE" 2>/dev/null)
        local tag node_name
        for tag in "${tags[@]}"; do
             if [ -n "$tag" ]; then
                _info "正在删除 Argo 隧道: $tag ..."
                node_name=$(jq -r --arg tag "$tag" '.[$tag].name // empty' "$ARGO_METADATA_FILE" 2>/dev/null)
                _atomic_modify_json "$ARGO_METADATA_FILE" 'del(.[$tag])' --arg tag "$tag" 2>/dev/null || { _error "删除 Argo 元数据失败: $tag"; uninstall_failed=1; }
                _atomic_modify_json "$CONFIG_FILE" 'del(.inbounds[] | select(.tag == $tag))' --arg tag "$tag" || { _error "从主配置移除 Argo 入站失败: $tag"; uninstall_failed=1; }
                
                if [ -n "$node_name" ] && [ "$node_name" != "null" ]; then
                    _remove_node_from_yaml "$node_name" || { _error "删除 Clash YAML 条目失败: $node_name"; uninstall_failed=1; }
                fi
             fi
        done
    fi
    
    # 3. 移除守护进程
    _disable_argo_watchdog || uninstall_failed=1

    # 4. 删除 cloudflared 和相关文件及服务
    _info "正在清理 cloudflared 文件及服务..."
    
    if command -v systemctl &>/dev/null; then
        systemctl stop cloudflared >/dev/null 2>&1
        systemctl disable cloudflared >/dev/null 2>&1
    fi
    
    _stop_all_argo_tunnels 2>/dev/null || uninstall_failed=1
    
    # 删除所有 PID/LOG 文件；旧 /tmp PID 已由 _stop_all_argo_tunnels 校验后处理。
    rm -f "$RUNTIME_DIR"/argo-*.pid /var/log/singbox_argo_*.log || uninstall_failed=1
    rm -f /tmp/singbox_argo_*.pid /tmp/singbox_argo_*.log || uninstall_failed=1
    rm -f "${CLOUDFLARED_BIN}" "${ARGO_METADATA_FILE}" || uninstall_failed=1
    rm -rf "/etc/cloudflared" || uninstall_failed=1
    
    # 4. 重启 sing-box
    _manage_service "restart" || { _error "卸载后重启 sing-box 失败。"; uninstall_failed=1; }
    
    if [ "$uninstall_failed" -ne 0 ]; then
        _error "Argo 卸载未完全成功，请检查上方报错与残留。"
        return 1
    fi
    _success "Argo 服务已完全卸载！"
    _success "已释放 cloudflared 占用的空间。"
}

_view_argo_logs() {
    if [ ! -f "$ARGO_METADATA_FILE" ] || [ "$(jq 'length' "$ARGO_METADATA_FILE" 2>/dev/null)" -eq 0 ]; then
        _warning "当前没有任何 Argo 隧道节点。"
        return
    fi

    _info "--- 选择要查看日志的 Argo 隧道 ---"
    local tags=()
    mapfile -t tags < <(jq -r 'keys[]' "$ARGO_METADATA_FILE")
    local i=1
    local tag_list=()
    local tag name port
    for tag in "${tags[@]}"; do
        name=$(jq -r --arg tag "$tag" '.[$tag].name // empty' "$ARGO_METADATA_FILE")
        port=$(jq -r --arg tag "$tag" '.[$tag].local_port // empty' "$ARGO_METADATA_FILE")
        echo "  ${i}) ${name} (端口: ${port})"
        tag_list[$i]=$tag
        ((i++))
    done
    echo "  0) 返回上级菜单"
    read -p "请输入选项: " log_choice
    [[ "$log_choice" == "0" || -z "$log_choice" ]] && return
    [[ "$log_choice" =~ ^[0-9]+$ ]] || { _error "无效选项"; return; }
    log_choice=$((10#$log_choice))

    local selected_tag=${tag_list[$log_choice]}
    if [ -n "$selected_tag" ]; then
        port=$(jq -r --arg tag "$selected_tag" '.[$tag].local_port // empty' "$ARGO_METADATA_FILE")
        local log_file
        log_file=$(_argo_log_file "$port")
        if [ -f "$log_file" ]; then
            _info "正在查看隧道日志 [${selected_tag}]，按 Ctrl+C 退出。"
            tail -f "$log_file"
        else
            _error "日志文件不存在: ${log_file}"
        fi
    else
        _error "无效选项"
    fi
}

_sync_argo_early_data() {
    local config_updated=false
    local links_updated=false
    local yaml_updated=false

    export WS_ED="$WS_EARLY_DATA_SIZE"
    export WS_EDH="$WS_EARLY_DATA_HEADER"

    if [ -s "$CONFIG_FILE" ] && jq -e 'any(.inbounds[]?; ((.tag // "" | startswith("argo-")) and ((.transport.type // "") == "ws") and (((.transport.max_early_data // 0) != (env.WS_ED | tonumber)) or ((.transport.early_data_header_name // "") != env.WS_EDH))))' "$CONFIG_FILE" >/dev/null 2>&1; then
        _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select((.tag // "" | startswith("argo-")) and ((.transport.type // "") == "ws")) | .transport.max_early_data) = (env.WS_ED | tonumber) | (.inbounds[] | select((.tag // "" | startswith("argo-")) and ((.transport.type // "") == "ws")) | .transport.early_data_header_name) = env.WS_EDH' || return 1
        config_updated=true
    fi

    if [ -s "$ARGO_METADATA_FILE" ]; then
        # SX: jq -c 逐条解析, 绕开 bash read 对 TSV 连续空字段的塌缩 —— vless 节点 password 恒为空,
        #     旧写法 "@tsv + read" 遇 "uuid\t\t路径\t链接" 的连续空字段会折叠: password 误领路径,
        #     path 误领整条 share_link, 分享链接被 path= 吞链成嵌套套娃 (旧病根, vless 必现)
        local entry tag protocol name domain uuid password path share_link
        while IFS= read -r entry; do
            [ -z "$entry" ] && continue
            tag=$(jq -r '.key // empty' <<< "$entry") || true
            [ -z "$tag" ] && continue
            protocol=$(jq -r '.value.protocol // "vless-ws"' <<< "$entry") || true
            name=$(jq -r '.value.name // ""' <<< "$entry") || true
            domain=$(jq -r '.value.domain // ""' <<< "$entry") || true
            uuid=$(jq -r '.value.uuid // ""' <<< "$entry") || true
            password=$(jq -r '.value.password // ""' <<< "$entry") || true
            path=$(jq -r '.value.path // ""' <<< "$entry") || true
            share_link=$(jq -r '.value.share_link // ""' <<< "$entry") || true
            [[ "$protocol" != "vless-ws" && "$protocol" != "trojan-ws" ]] && continue
            [[ -z "$domain" || "$domain" == "null" ]] && continue

            if [ -s "$CLASH_YAML_FILE" ] && [ -x "$YQ_BINARY" ] && [ -n "$name" ] && [ "$name" != "null" ]; then
                export PROXY_NAME="$name"
                local yaml_needs_update
                yaml_needs_update=$(${YQ_BINARY} eval '.proxies[] | select(.name == env(PROXY_NAME) and .network == "ws" and (((.["ws-opts"]["max-early-data"] // "") | tostring) != strenv(WS_ED) or (.["ws-opts"]["early-data-header-name"] // "") != env(WS_EDH))) | .name' "$CLASH_YAML_FILE" 2>/dev/null | head -n 1)
                if [ -n "$yaml_needs_update" ] && [ "$yaml_needs_update" != "null" ]; then
                    _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(PROXY_NAME) and .network == "ws") | .["ws-opts"]["max-early-data"]) = (env(WS_ED) | tonumber) | (.proxies[] | select(.name == env(PROXY_NAME) and .network == "ws") | .["ws-opts"]["early-data-header-name"]) = env(WS_EDH)' >/dev/null 2>&1 && yaml_updated=true
                fi
            fi

            # SX: 良构(纯链接形态)且已含 ed 的链接直接跳过; 嵌套 / /?ed 损伤 / 缺 ed 的进入重生自愈
            if [ -n "$share_link" ]; then
                case "$share_link" in
                    vless://*|trojan://*) ;;
                    *) share_link="" ;;
                esac
            fi
            if [ -n "$share_link" ] && [[ "$share_link" != *"path=vless%3A"* && "$share_link" != *"path=trojan%3A"* && "$share_link" != *"path=%2F%3Fed"* ]] && [[ "$share_link" == *"ed%3D${WS_EARLY_DATA_SIZE}"* || "$share_link" == *"ed=${WS_EARLY_DATA_SIZE}"* ]]; then
                continue
            fi

            # SX: path 被污染为完整链接(含 :// 或 #)时拒绝重生, 杜绝 path= 吞链 + #别名后沉ed 套娃
            case "$path" in
                *"://"*|*"#"*) continue ;;
            esac

            if [[ "$protocol" == "vless-ws" && -n "$uuid" && "$uuid" != "null" ]]; then
                _show_node_link "vless-ws" "$name" "$domain" "443" "$tag" "$uuid" "$path" >/dev/null
                links_updated=true
            elif [[ "$protocol" == "trojan-ws" && -n "$password" && "$password" != "null" ]]; then
                _show_node_link "trojan-ws" "$name" "$domain" "443" "$tag" "$password" "$path" >/dev/null
                links_updated=true
            fi
        done < <(jq -c 'to_entries[]' "$ARGO_METADATA_FILE" 2>/dev/null)
    fi

    if [ "$config_updated" = true ]; then
        _info "已为既有 Argo WS 节点补齐 Early Data 配置，正在重启 sing-box..."
        _manage_service restart
    elif [ "$links_updated" = true ] || [ "$yaml_updated" = true ]; then
        _info "已同步既有 Argo WS 节点的 Early Data 客户端配置。"
    fi
}

_argo_menu() {
    _sync_argo_early_data
    while true; do
        clear
        echo -e "${CYAN}"
        echo '  ╔═══════════════════════════════════════╗'
        echo '  ║           Argo 隧道节点管理           ║'
        echo '  ╚═══════════════════════════════════════╝'
        echo -e "${NC}"
        
        echo -e "  ${CYAN}【创建节点】${NC}"
        echo -e "    ${GREEN}[1]${NC} 创建 VLESS-WS + Argo 节点"
        echo -e "    ${GREEN}[2]${NC} 创建 Trojan-WS + Argo 节点"
        echo ""
        
        echo -e "  ${CYAN}【节点管理】${NC}"
        echo -e "    ${GREEN}[3]${NC} 查看 Argo 节点信息"
        echo -e "    ${GREEN}[4]${NC} 查看 Argo 隧道日志"
        echo -e "    ${GREEN}[5]${NC} 删除 Argo 节点"
        echo ""
        
        echo -e "  ${CYAN}【隧道控制】${NC}"
        echo -e "    ${RED}[6]${NC} 卸载 Argo 服务"
        echo -e "    ${GREEN}[7]${NC} 重启 Argo 隧道"
        echo ""
        
        echo -e "  ─────────────────────────────────────────"
        echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
        echo ""
        
        if ! read -p "  请输入选项 [0-7]: " choice; then return; fi

        case $choice in
            # 各分支输出后统一停留 (_pause_back), 防菜单循环 clear 瞬擦结果
            1) _add_argo_vless_ws; _pause_back ;;
            2) _add_argo_trojan_ws; _pause_back ;;
            3) _view_argo_nodes; _pause_back ;;
            4) _view_argo_logs ;;
            5) _delete_argo_node; _pause_back ;;
            6) _uninstall_argo; _pause_back ;;
            7) _restart_argo_tunnel_menu ;;   # SX: 函数尾部自带 _pause_back
            0) break ;;
            *) _error "无效选项" ;;
        esac
        echo ""
    done
}

# --- 服务与配置管理 ---

_create_systemd_service() {
    local mem_limit_mb=$(_get_mem_limit)
    
    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=sing-box service
Documentation=https://sing-box.sagernet.org
After=network.target nss-lookup.target

[Service]
Environment="GOMEMLIMIT=${mem_limit_mb}MiB"
ExecStart=${SINGBOX_BIN} run -c ${CONFIG_FILE} -c ${SINGBOX_DIR}/relay.json
Restart=on-failure
RestartSec=3s
LimitNOFILE=infinity

[Install]
WantedBy=multi-user.target
EOF
}

_create_openrc_service() {
    # 确保日志文件存在
    touch "${LOG_FILE}"
    local mem_limit_mb=$(_get_mem_limit)
    
    cat > "$SERVICE_FILE" <<EOF
#!/sbin/openrc-run

description="sing-box service"
export GOMEMLIMIT="${mem_limit_mb}MiB"
command="${SINGBOX_BIN}"
command_args="run -c ${CONFIG_FILE} -c ${SINGBOX_DIR}/relay.json"
# 使用 supervise-daemon 实现守护和重启
supervisor="supervise-daemon"
respawn_delay=3
respawn_max=0

pidfile="${PID_FILE}"
# supervise-daemon 自动将 stdout/stderr 重定向功能需要 openrc 版本支持
# 如果不支持，日志可能不会输出到文件，但服务能正常运行
output_log="${LOG_FILE}"
error_log="${LOG_FILE}"

start_pre() {
    checkpath -d -m 0700 ${RUNTIME_DIR}
}

depend() {
    need net
    after firewall
}
EOF
    chmod +x "$SERVICE_FILE"
}

_create_service_files() {
    
    _info "正在创建 ${INIT_SYSTEM} 服务文件..."
    if [ "$INIT_SYSTEM" == "systemd" ]; then
        _create_systemd_service
        systemctl daemon-reload
        systemctl enable sing-box
    elif [ "$INIT_SYSTEM" == "openrc" ]; then
        touch "$LOG_FILE"
        _create_openrc_service
        rc-update add sing-box default
    elif [ "$INIT_SYSTEM" == "direct" ]; then
        touch "$LOG_FILE"
        _info "当前容器没有 systemd/openrc，将使用 direct 后台模式管理 sing-box。"
        return 0
    fi
    _success "${INIT_SYSTEM} 服务创建并启用成功。"
}

# 每 48 小时清空一次本脚本产生的运行日志，避免小磁盘被持续写满。
_cleanup_runtime_logs() {
    local state_file="${SINGBOX_DIR}/.last_log_cleanup"
    local now last
    now=$(date +%s 2>/dev/null) || return 1
    last=$(cat "$state_file" 2>/dev/null)

    # 首次启用时立即清理一次，先释放可能已经被占满的磁盘空间。
    if ! [[ "$last" =~ ^[0-9]+$ ]]; then
        last=0
    fi
    [ $((now - last)) -lt 172800 ] && return 0

    local log
    for log in "$LOG_FILE" "$ARGO_LOG_FILE" /var/log/xray.log /var/log/singbox_argo_*.log; do
        [ -f "$log" ] && : > "$log"
    done
    printf '%s\n' "$now" > "$state_file"
}

_setup_log_cleanup() {
    command -v crontab >/dev/null 2>&1 || {
        _warning "未找到 crontab，无法启用每 2 天自动清理日志。"
        return 1
    }

    local tag="# sing-box-log-cleanup"
    local job="17 * * * * bash ${SELF_SCRIPT_PATH} cleanup-logs >/dev/null 2>&1 ${tag}"
    local current
    current=$(crontab -l 2>/dev/null || true)
    if ! printf '%s\n' "$current" | grep -Fq "$tag"; then
        { printf '%s\n' "$current"; printf '%s\n' "$job"; } | sed '/^$/d' | crontab - || return 1
    fi
    _cleanup_runtime_logs
}

_remove_log_cleanup() {
    local tag="# sing-box-log-cleanup"
    if command -v crontab >/dev/null 2>&1 && crontab -l 2>/dev/null | grep -Fq "$tag"; then
        crontab -l 2>/dev/null | grep -Fv "$tag" | crontab -
    fi
    rm -f "${SINGBOX_DIR}/.last_log_cleanup"
}


# 注意: _manage_service 已在上方定义，此处不再重复定义

_view_log() {
    if [ "$INIT_SYSTEM" == "systemd" ]; then
        _info "按 Ctrl+C 退出日志查看。"
        journalctl -u sing-box -f --no-pager
    else # 适用于 openrc 和 direct 模式
        if [ ! -f "$LOG_FILE" ]; then
            _warning "日志文件 ${LOG_FILE} 不存在。"
            return
        fi
        _info "按 Ctrl+C 退出日志查看 (日志文件: ${LOG_FILE})。"
        tail -f "$LOG_FILE"
    fi
}

_remove_scheduled_restart_components() {
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl disable --now sing-box-restart.timer >/dev/null 2>&1 || true
    fi
    if command -v rc-service >/dev/null 2>&1; then
        rc-service sing-box-timer stop >/dev/null 2>&1 || true
    fi
    if command -v rc-update >/dev/null 2>&1; then
        rc-update del sing-box-timer default >/dev/null 2>&1 || true
    fi

    rm -f /etc/systemd/system/sing-box-restart.timer \
        /etc/systemd/system/sing-box-restart.service \
        /etc/init.d/sing-box-timer /usr/local/bin/sb-timer.sh

    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl reset-failed sing-box-restart.service sing-box-restart.timer >/dev/null 2>&1 || true
    fi
}

_uninstall() {
    _warning "！！！警告！！！"
    _warning "本操作将停止并禁用 [主脚本] 服务 (sing-box)，"
    _warning "删除所有相关文件 (包括二进制、组件脚本、别名及配置文件)。"
    
    echo ""
    echo "即将删除以下内容："
    echo -e "  ${RED}-${NC} 主配置与脚本目录: ${SINGBOX_DIR}"
    echo -e "  ${RED}-${NC} sing-box 二进制: ${SINGBOX_BIN}"
    echo -e "  ${RED}-${NC} yq 二进制: ${YQ_BINARY}"
    [ -f "${CLOUDFLARED_BIN}" ] && echo -e "  ${RED}-${NC} cloudflared 二进制: ${CLOUDFLARED_BIN}"
    [ -f "/usr/local/bin/xray" ] && echo -e "  ${RED}-${NC} Xray 核心及配置: /usr/local/etc/xray/"
    # CF-A 清理不再依赖 state.json (v34 失败现场 state 不存在但 CF 资源已写入)
    echo -e "  ${RED}-${NC} CF-A 节点云端资源 (DNS/Origin Rules/Origin 证书): 自动清理 (含无 state 残留)"
    # 中转/WARP 相关一并清理 (注销 WARP 云端账户)
    [ -s "${SINGBOX_DIR}/relay.json" ] && echo -e "  ${RED}-${NC} 中转配置与节点 (relay.json/元数据/nftables/cron): 本地清理"
    [ -s "${SINGBOX_DIR}/warp.json" ] && echo -e "  ${RED}-${NC} WARP 出口 (含云端账户注销): 清理"
    echo -e "  ${RED}-${NC} 系统别名: /usr/local/bin/sx (兼容清理旧版 sb)"
    echo -e "  ${RED}-${NC} 系统改动还原: TCP 时间戳 sysctl / nftables 表 / cloudflared 证书"
    echo -e "  ${RED}-${NC} 单机中转服务: sing-box-relay (若存在)"
    echo -e "  ${RED}-${NC} 管理脚本: ${SELF_SCRIPT_PATH}"
    echo ""
    
    read -p "$(echo -e ${YELLOW}"确定要执行卸载吗? (y/N): "${NC})" confirm_main
    [[ "$confirm_main" != "y" && "$confirm_main" != "Y" ]] && _info "卸载已取消。" && return

    # SX: CF-B (Argo) 云端资源 —— 优先调用 tunnel 版现成无头清理 (隧道/CNAME 云侧)
    local tn_un=""
    # SX: 联动清理 —— 先无头清掉中转层与 WARP (规则链/nft hop 孤儿/孤儿证书/WARP 云端注销),
    #     否则 SINGBOX_DIR 整删只留配置尸体, nft hop 残留和老进程监听都要靠下面泛清碰运气
    local _ar_un=""
    [ -f "${SINGBOX_DIR}/advanced_relay.sh" ] && _ar_un="${SINGBOX_DIR}/advanced_relay.sh"
    [ -z "$_ar_un" ] && [ -f "${SCRIPT_DIR}/advanced_relay.sh" ] && _ar_un="${SCRIPT_DIR}/advanced_relay.sh"
    if [ -n "$_ar_un" ]; then
        _info "最终步骤之 [一锅端]: 清理中转层与 WARP (本地规则链/nft/证书 + 云端注销)..."
        bash "$_ar_un" full-purge || _warning "中转/WARP 联动清理有报错, 不影响卸载继续。"
    fi
    [ -f "${SINGBOX_DIR}/singbox-lite_tunnel.sh" ] && tn_un="${SINGBOX_DIR}/singbox-lite_tunnel.sh"
    [ -f "${SINGBOX_DIR}/singbox-lite_tunnel.sh" ] && tn_un="${SINGBOX_DIR}/singbox-lite_tunnel.sh"
    [ -z "$tn_un" ] && [ -f "${SCRIPT_DIR}/singbox-lite_tunnel.sh" ] && tn_un="${SCRIPT_DIR}/singbox-lite_tunnel.sh"
    if [ -n "$tn_un" ]; then
        # SX: 卸载前先自动一锅端 —— 清理全部 Argo 节点云端资源 (隧道/DNS/CNAME) 并停本地隧道
        _info "最终步骤之 [一锅端]: 清理 CF-B (Argo) 全部节点云端资源..."
        if bash "$tn_un" cleanup-argo; then
            _success "Argo 云端与本地隧道清理完成。"
        else
            _warning "Argo 清理有报错, 稍后可到 CF 控制台核对遗留资源。"
        fi
    fi

    # 1. Argo 必须在删除元数据前停止，否则会失去受控 PID 到端口的映射，
    # 留下仍在运行的 cloudflared 进程。
    _disable_argo_watchdog 2>/dev/null || true
    _stop_all_argo_tunnels 2>/dev/null || true

    # 2. 停止主服务，并清理服务定义与定时重启组件。
    _manage_service "stop" >/dev/null 2>&1 || true
    _remove_scheduled_restart_components
    if [ "$INIT_SYSTEM" == "systemd" ]; then
        systemctl disable --now sing-box >/dev/null 2>&1 || true
    elif [ "$INIT_SYSTEM" == "openrc" ]; then
        rc-service sing-box stop >/dev/null 2>&1 || true
        rc-update del sing-box default >/dev/null 2>&1 || true
    fi
    # SX: 单机中转模式会生成独立服务 sing-box-relay, 一并停用删除
    if [ "$INIT_SYSTEM" == "systemd" ]; then
        systemctl disable --now sing-box-relay >/dev/null 2>&1 || true
    elif [ "$INIT_SYSTEM" == "openrc" ]; then
        rc-service sing-box-relay stop >/dev/null 2>&1 || true
        rc-update del sing-box-relay default >/dev/null 2>&1 || true
    fi
    rm -f /etc/systemd/system/sing-box.service /etc/init.d/sing-box \
          /etc/systemd/system/sing-box-relay.service /etc/init.d/sing-box-relay "$PID_FILE"
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl reset-failed sing-box.service >/dev/null 2>&1 || true
    fi

    # 3. 仍在配置和元数据存在时清理 cron 与 nftables 状态。
    _info "正在清理运行规则与配置文件..."
    _remove_log_cleanup
    local pf_meta="${SINGBOX_DIR}/relay_pf.json"
    [ ! -f "$pf_meta" ] && pf_meta="${SINGBOX_DIR}/pf_metadata.json"
    if [ -f "$pf_meta" ] && command -v jq &>/dev/null; then
        if crontab -l 2>/dev/null | grep -qF "# pf-dns-auto-refresh"; then
            crontab -l 2>/dev/null | grep -vF "# pf-dns-auto-refresh" | crontab -
        fi
    fi
    _remove_nftables_rules

    # SX: 还原 [S] TCP 时间戳开关做过的系统改动 (sysctl.d 文件 + sysctl.conf 标记块)
    if [ -f /etc/sysctl.d/99-sx-tcp-timestamps.conf ] || grep -qF 'sx-cf-lite tcp_timestamps' /etc/sysctl.conf 2>/dev/null; then
        _info "还原 TCP 时间戳 (sysctl) 改动..."
        rm -f /etc/sysctl.d/99-sx-tcp-timestamps.conf
        if grep -qF 'sx-cf-lite tcp_timestamps' /etc/sysctl.conf 2>/dev/null; then
            awk '/# >>> sx-cf-lite tcp_timestamps >>>/{skip=1;next}
                 /# <<< sx-cf-lite tcp_timestamps <<</{skip=0;next}
                 skip!=1' /etc/sysctl.conf > /tmp/sx_sysctl_uninstall.$$ 2>/dev/null \
                && mv -f /tmp/sx_sysctl_uninstall.$$ /etc/sysctl.conf
        fi
        sysctl -w net.ipv4.tcp_timestamps=1 >/dev/null 2>&1 || true
    fi

    # SX: 还原 [K] 内核网络调优做过的改动 (三份 sysctl.d + 按原值备份还原)
    if [ -f /etc/sysctl.d/99-sx-net-qdisc.conf ] \
        || [ -f /etc/sysctl.d/99-sx-net-buffer.conf ] \
        || [ -f /etc/sysctl.d/99-sx-net-udp.conf ] \
        || [ -d /etc/sx-net-tune ] \
        || grep -qF '# >>> sx-cf-lite net-tuning >>>' /etc/sysctl.conf 2>/dev/null; then
        _info "还原内核网络调优 (sysctl) 改动..."
        # 优先用启用时记录的原值; 备份丢了就退回内核常见默认值, 免得卸载后 BBR 还挂着
        for _nt_k in net.core.default_qdisc net.ipv4.tcp_congestion_control \
                     net.core.rmem_default net.core.wmem_default \
                     net.core.rmem_max net.core.wmem_max \
                     net.ipv4.tcp_rmem net.ipv4.tcp_wmem \
                     net.ipv4.udp_rmem_min net.ipv4.udp_wmem_min \
                     net.core.netdev_max_backlog net.core.somaxconn \
                     net.ipv4.tcp_max_syn_backlog \
                     net.ipv4.tcp_slow_start_after_idle net.ipv4.tcp_mtu_probing; do
            _nt_v=$(sed -n "s/^${_nt_k}=//p" /etc/sx-net-tune/orig.env 2>/dev/null | head -n1)
            if [ -z "$_nt_v" ]; then
                case "$_nt_k" in
                    net.core.default_qdisc)              _nt_v=fq_codel ;;
                    net.ipv4.tcp_congestion_control)     _nt_v=cubic ;;
                    net.core.rmem_default|net.core.wmem_default|net.core.rmem_max|net.core.wmem_max) _nt_v=212992 ;;
                    net.ipv4.tcp_rmem)                   _nt_v="4096 131072 6291456" ;;
                    net.ipv4.tcp_wmem)                   _nt_v="4096 16384 4194304" ;;
                    net.ipv4.udp_rmem_min|net.ipv4.udp_wmem_min) _nt_v=4096 ;;
                    net.core.netdev_max_backlog)         _nt_v=1000 ;;
                    net.core.somaxconn)                  _nt_v=4096 ;;
                    net.ipv4.tcp_max_syn_backlog)        _nt_v=1024 ;;
                    net.ipv4.tcp_slow_start_after_idle)  _nt_v=1 ;;
                    net.ipv4.tcp_mtu_probing)            _nt_v=0 ;;
                    *)                                   _nt_v="" ;;
                esac
            fi
            [ -n "$_nt_v" ] || continue
            sysctl -w "${_nt_k}=${_nt_v}" >/dev/null 2>&1 || true
        done
        rm -f /etc/sysctl.d/99-sx-net-qdisc.conf \
              /etc/sysctl.d/99-sx-net-buffer.conf \
              /etc/sysctl.d/99-sx-net-udp.conf
        # Alpine/openrc 只读 /etc/sysctl.conf, 标记块也要一起删
        if [ -f /etc/sysctl.conf ] && grep -qF '# >>> sx-cf-lite net-tuning >>>' /etc/sysctl.conf 2>/dev/null; then
            awk '/# >>> sx-cf-lite net-tuning >>>/{skip=1;next}
                 /# <<< sx-cf-lite net-tuning <<</{skip=0;next}
                 skip!=1' /etc/sysctl.conf > /tmp/sx_net_uninstall.$$ 2>/dev/null \
                && mv -f /tmp/sx_net_uninstall.$$ /etc/sysctl.conf
        fi
        rm -rf /etc/sx-net-tune
    fi

    rm -f "${CLOUDFLARED_BIN}" "$RUNTIME_DIR"/argo-*.pid "$RUNTIME_DIR"/argo-keepalive.lock
    rm -f /tmp/singbox_argo_*.pid /tmp/singbox_argo_*.log
    rm -f "${ARGO_LOG_FILE}" /var/log/singbox_argo_*.log
    rm -rf /etc/cloudflared
    # SX: cloudflared tunnel login 的账户证书 (cert.pem) 留在这里, 含账户 API 凭据, 必须清
    rm -rf "${HOME:-/root}/.cloudflared"

    # 4. 即使核心文件已部分丢失，也清理残留的 Xray 服务与状态。
    if [ -f "/usr/local/bin/xray" ] || [ -d "/usr/local/etc/xray" ] \
        || [ -f /etc/systemd/system/xray.service ] || [ -f /etc/init.d/xray ]; then
        _info "正在清理 Xray 核心..."
    fi
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl disable --now xray >/dev/null 2>&1 || true
    fi
    if command -v rc-service >/dev/null 2>&1; then rc-service xray stop >/dev/null 2>&1 || true; fi
    if command -v rc-update >/dev/null 2>&1; then rc-update del xray default >/dev/null 2>&1 || true; fi
    rm -f /etc/systemd/system/xray.service /etc/init.d/xray /usr/local/bin/xray "$XRAY_PID_FILE"
    rm -rf /usr/local/etc/xray
    rm -f /var/log/xray.log
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl reset-failed xray.service >/dev/null 2>&1 || true
    fi

    # SX: 先清 CF 云端解析, 再清本地 —— 必须在删 /etc/sing-box-cf-lite 之前,
    #     只申请过证书 (没建过 CF-A/CF-B) 时凭据只存在那个目录里。
    #     全程不询问: 能删的直接删, 删不掉的记进 _CERT_CLEANUP_SKIPPED, 最后统一提示
    _cert_cloud_cleanup || true
    _cert_cleanup_for_uninstall || true

    # SX: CF-A (Cloudflare-OriginRules) 云端资源清扫 — 无头调用 cf_lite.sh delete
    # 不再依赖 state.json —— v34 创建失败时 state 不存在但 CF 资源已写入,
    # cf_lite delete 现在会在 state 缺失时按本地痕迹 (origin 证书 CN/订阅快照) 清理
    local _cf_script=""
    [ -f "${SINGBOX_DIR}/cf_lite.sh" ] && _cf_script="${SINGBOX_DIR}/cf_lite.sh"
    [ -z "$_cf_script" ] && [ -f "${SCRIPT_DIR}/cf_lite.sh" ] && _cf_script="${SCRIPT_DIR}/cf_lite.sh"
    if [ -n "$_cf_script" ]; then
        _info "清理 CF-A 云端资源 (DNS/Origin Rules/Origin 证书, 含无 state 残留)..."
        bash "$_cf_script" delete >/dev/null 2>&1 || _warning "CF-A 云端清理未完全成功, 可稍后到 CF 后台检查。"
    fi
    rm -f /etc/systemd/system/sing-box-cf.service /etc/init.d/sing-box-cf /var/log/sing-box-cf.log
    rm -rf /usr/local/etc/sing-box-cf /etc/sing-box-cf-lite

    # 中转/WARP 相关清理 —— 注销 WARP 云端账户 + 本地状态。
    # (relay.json/中转元数据随 SINGBOX_DIR 删除; nftables 端口跳跃与 pf-dns cron 已在上方清理)
    local _wst="${SINGBOX_DIR}/warp.json"
    if [ -s "$_wst" ]; then
        _info "注销 WARP 云端账户 (中转出口)..."
        local _accid _atok
        _accid=$(jq -r '.account_id // empty' "$_wst" 2>/dev/null)
        _atok=$(jq -r '.token // empty' "$_wst" 2>/dev/null)
        if [ -n "$_accid" ]; then
            if curl -sS -m 20 -X DELETE -H "Authorization: Bearer ${_atok}" -H "User-Agent: okhttp/3.12.1" \
                "https://api.cloudflareclient.com/v0a2158/reg/${_accid}" >/dev/null 2>&1; then
                _success "WARP 云端账户已注销。"
            else
                _warning "WARP 账户注销失败 (不影响本地清理, 可忽略)。"
            fi
        fi
    fi

    # SX: 证书子域名解析不在这里删 —— 清单已在上面抄到 _cert_left_domains,
    #     最后统一提示, 卸载流程不碰任何 CF 云端资源

    rm -rf "${SINGBOX_DIR}"
    rm -f "${LOG_FILE}"

    # 5. 清理组件脚本与别名 (双重清理，防止目录合并后的物理残留)
    _info "正在清理周边环境..."
    # SX: 组件清单补上 cf_lite.sh 和 singbox-lite_tunnel.sh
    rm -f "${SINGBOX_DIR}/parser.sh" "${SINGBOX_DIR}/advanced_relay.sh" "${SINGBOX_DIR}/xray_manager.sh" "${SINGBOX_DIR}/cf_lite.sh" "${SINGBOX_DIR}/singbox-lite_tunnel.sh"
    rm -f "${SCRIPT_DIR}/parser.sh" "${SCRIPT_DIR}/advanced_relay.sh" "${SCRIPT_DIR}/xray_manager.sh" "${SCRIPT_DIR}/cf_lite.sh" "${SCRIPT_DIR}/singbox-lite_tunnel.sh"
    rm -f "/usr/local/bin/sx" "/usr/local/bin/sb" "/usr/local/bin/x" "/usr/local/bin/s"
    # SX: 五件套安装目录本尊清扫 (仅限 install.sh 的标准安装位, 不误伤手动放置的目录)
    case "${SCRIPT_DIR}" in
        */sx-cf-lite) rm -rf "${SCRIPT_DIR}" 2>/dev/null || true ;;
    esac
    
    # 6. 处理主程序 (考虑与线路机共用)
    local relay_script="/root/relay-install.sh"
    if [ -f "$relay_script" ]; then
        _warn "检测到 [线路机] 脚本存在，为保持其运行，将 [保留] sing-box 主程序。"
    else
        _info "正在删除 sing-box 主程序..."
        rm -f "${SINGBOX_BIN}" "${YQ_BINARY}"
    fi

    rmdir "$RUNTIME_DIR" >/dev/null 2>&1 || true

    # SX: 最后统一提示 —— 只列没能自动清掉的那几条, 全部清干净就什么都不打
    if [ -n "${_CERT_CLEANUP_SKIPPED:-}" ]; then
        echo ""
        _warn "以下子域名的 Cloudflare 解析未能自动清理:"
        printf '%s' "$_CERT_CLEANUP_SKIPPED" | while IFS= read -r _d; do
            [ -n "$_d" ] && _warn "    - ${_d}"
        done
        _info "如需清理, 请到 Cloudflare 后台手动删除对应 A/AAAA 记录。"
    fi

    _success "清理完成。脚本已自毁。再见！"
    [ -f "${SELF_SCRIPT_PATH}" ] && rm -f "${SELF_SCRIPT_PATH}"
    exit 0
}

_initialize_config_files() {
    mkdir -p ${SINGBOX_DIR}
    if [ ! -s "$CONFIG_FILE" ]; then
        # 初始化包含完整 dns 配置和路由策略的基础文件，以支持中转第三方域名节点
        cat > "$CONFIG_FILE" << 'EOF'
{
  "ntp": {
    "enabled": true,
    "server": "time.apple.com",
    "server_port": 123,
    "interval": "1m",
    "write_to_system": false,
    "connect_timeout": "3s"
  },
  "dns": {
    "servers": [
      {
        "type": "local",
        "tag": "dns-local",
        "prefer_go": true
      }
    ],
    "final": "dns-local",
    "strategy": "prefer_ipv4"
  },
  "inbounds": [],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "route": {
    "rules": [],
    "final": "direct",
    "default_domain_resolver": {
      "server": "dns-local",
      "strategy": "prefer_ipv4"
    }
  }
}
EOF
    fi
    [ -s "$METADATA_FILE" ] || echo "{}" > "$METADATA_FILE"
    
    # [关键修复] 初始化 relay.json - 服务启动命令会加载这个文件
    # 必须确保在服务运行前此文件物理存在，否则 sing-box 会 Fatal 退出
    local RELAY_JSON="${SINGBOX_DIR}/relay.json"
    if [ ! -s "$RELAY_JSON" ]; then
        echo '{"inbounds":[],"outbounds":[],"route":{"rules":[]}}' > "$RELAY_JSON"
        _info "已初始化中转配置文件: $RELAY_JSON"
    fi
    if [ ! -s "$CLASH_YAML_FILE" ]; then
        _info "正在创建全新的 clash.yaml 配置文件..."
        cat > "$CLASH_YAML_FILE" << 'EOF'
port: 7890
socks-port: 7891
mixed-port: 7892
allow-lan: false
bind-address: '*'
mode: rule
log-level: info
ipv6: true
find-process-mode: strict
external-controller: '127.0.0.1:9090'
profile:
  store-selected: true
  store-fake-ip: true
unified-delay: true
tcp-concurrent: true
ntp:
  enable: true
  write-to-system: false
  server: ntp.aliyun.com
  port: 123
  interval: 30
dns:
  enable: true
  respect-rules: true
  use-system-hosts: true
  prefer-h3: false
  listen: '0.0.0.0:1053'
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  use-hosts: true
  fake-ip-filter:
    - +.lan
    - +.local
    - localhost.ptlogin2.qq.com
    - +.msftconnecttest.com
    - +.msftncsi.com
  nameserver:
    - 1.1.1.1
    - 8.8.8.8
    - 'https://1.1.1.1/dns-query'
    - 'https://dns.quad9.net/dns-query'
  default-nameserver:
    - 1.1.1.1
    - 8.8.8.8
  proxy-server-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  fallback:
    - 'https://1.0.0.1/dns-query'
    - 'https://9.9.9.10/dns-query'
  fallback-filter:
    geoip: true
    geoip-code: CN
    ipcidr:
      - 240.0.0.0/4
tun:
  enable: true
  stack: system
  auto-route: true
  auto-detect-interface: true
  strict-route: false
  dns-hijack:
    - 'any:53'
  device: SakuraiTunnel
  endpoint-independent-nat: true
proxies: []
proxy-groups:
  - name: 节点选择
    type: select
    proxies: []
rules:
  - GEOIP,PRIVATE,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - MATCH,节点选择
EOF
    fi
}

_init_relay_config() {
    # 确保中转配置文件存在 (隔离配置)
    if [ ! -s "$RELAY_CONFIG_FILE" ]; then
        _ensure_relay_config || return 1
        _info "已初始化中转配置文件"
    fi
}

_cleanup_legacy_config() {
    # 检查并清理 config.json 中残留的旧版中转配置 (tag 以 relay-out- 开头的 outbound)
    # 这些残留会导致路由冲突，使主脚本节点误走中转线路
    local needs_restart=false
    
    if jq -e '.outbounds[] | select(.tag | startswith("relay-out-"))' "$CONFIG_FILE" >/dev/null 2>&1; then
        _warn "检测到旧版中转残留配置，正在清理..."
        if ! cp -p "$CONFIG_FILE" "${CONFIG_FILE}.bak_legacy"; then
            _error "无法创建旧版中转配置清理快照，已取消清理。"
            return 1
        fi
        chmod 600 "${CONFIG_FILE}.bak_legacy" 2>/dev/null || true
        _atomic_modify_json "$CONFIG_FILE" '
            .outbounds = ((.outbounds // []) | map(select(((.tag // "") | startswith("relay-out-")) | not)))
            | .route = (.route // {"rules":[]})
            | .route.rules = ((.route.rules // []) | map(select(((.outbound // "") | startswith("relay-out-")) | not)))
            | if any(.outbounds[]?; .tag == "direct") then . else .outbounds = [{"type":"direct","tag":"direct"}] + .outbounds end
        ' || return 1
        
        _success "配置清理完成。相关中转已被迁移至独立配置文件 (relay.json)。"
        needs_restart=true
    fi
    
    # [关键修复] 确保 route.final 设置为 "direct"
    # 这是核心修复：当 config.json 和 relay.json 合并时，relay-out-* outbound 会被插入到 outbounds 列表前面
    # 如果没有 route.final，sing-box 会使用列表中的第一个 outbound 作为默认出口，导致主节点流量走中转
    if ! jq -e '.route.final == "direct"' "$CONFIG_FILE" >/dev/null 2>&1; then
        _warn "检测到 route.final 未设置或不正确，正在修复..."
        
        _atomic_modify_json "$CONFIG_FILE" 'if .route then .route.final = "direct" else .route = {"rules":[],"final":"direct"} end' || return 1
        
        _success "route.final 已设置为 direct，主节点流量将走本机 IP。"
        needs_restart=true
    fi
    
    if [ "$needs_restart" = true ]; then
        return 0
    fi
    return 1
}

_check_and_fix_dns() {
    # 热修复：1.补充缺失的 DNS 模块，2.将容易引起出站路由绑定死循环（连接被秒重置）的 auto_detect_interface 清除
    # 3. 为未设置策略的旧配置补充 prefer_ipv4，4.让 local DNS 避开 Linux 上可能阻塞的 systemd-resolved D-Bus 路径
    # 保留用户在 DNS 菜单中明确选择的地址和解析策略。
    if [ ! -f "$CONFIG_FILE" ]; then return; fi
    
    local has_dns legacy_dns has_auto_detect dns_strategy has_default_resolver local_dns_needs_prefer_go
    has_dns=$(jq 'has("dns")' "$CONFIG_FILE" 2>/dev/null)
    legacy_dns=$(jq 'any(.dns.servers[]?; has("address") or ((.type // "") == "")) or any(.dns.rules[]?; has("outbound"))' "$CONFIG_FILE" 2>/dev/null)
    has_auto_detect=$(jq 'try .route.auto_detect_interface catch false' "$CONFIG_FILE" 2>/dev/null)
    dns_strategy=$(jq -r '.dns.strategy // ""' "$CONFIG_FILE" 2>/dev/null)
    has_default_resolver=$(jq '(.route.default_domain_resolver // null) != null' "$CONFIG_FILE" 2>/dev/null)
    local_dns_needs_prefer_go=$(jq 'any(.dns.servers[]?; ((.type // "") == "local") and ((.prefer_go // false) != true))' "$CONFIG_FILE" 2>/dev/null)
    local needs_restart=false
    
    if [ "$has_dns" == "false" ] || [ "$legacy_dns" == "true" ] || [ "$has_auto_detect" == "true" ] || [ -z "$dns_strategy" ] || [ "$has_default_resolver" != "true" ] || [ "$local_dns_needs_prefer_go" == "true" ]; then
        _warn "检测到 DNS/路由配置需要兼容性修复，正在自动处理..."
        
        local backup_file
        backup_file=$(mktemp "${CONFIG_FILE}.dnsfix.backup.XXXXXX") || return 1
        cp -p "$CONFIG_FILE" "$backup_file" || { rm -f "$backup_file"; return 1; }
        local legacy_address="local" new_dns replace_dns="false"
        if [ "$legacy_dns" = "true" ]; then
            legacy_address=$(jq -r '.dns.servers[0].address // "local"' "$CONFIG_FILE" 2>/dev/null)
            replace_dns="true"
        elif [ "$has_dns" = "false" ]; then
            replace_dns="true"
        fi
        case "$dns_strategy" in prefer_ipv4|prefer_ipv6|ipv4_only|ipv6_only) ;; *) dns_strategy="prefer_ipv4" ;; esac
        new_dns=$(_build_dns_config_json "$legacy_address" "$dns_strategy") || {
            _error "无法迁移旧 DNS 地址：${legacy_address}"
            rm -f "$backup_file"
            return 1
        }
        if _atomic_modify_json "$CONFIG_FILE" '
            if $replace_dns then .dns = $dns else . end
            | .dns.servers |= map(if ((.type // "") == "local") then . + {prefer_go:true} else . end)
            | .route = (.route // {"rules":[]})
            | .route.default_domain_resolver = {"server":"dns-local","strategy":$strategy}
            | del(.route.auto_detect_interface)
        ' --argjson replace_dns "$replace_dns" --argjson dns "$new_dns" --arg strategy "$dns_strategy"; then
            local check_result
            if ! check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
                _error "DNS 热修复未通过组合配置校验，已回滚："
                echo "$check_result"
                mv -f "$backup_file" "$CONFIG_FILE"
                return 1
            fi
            rm -f "$backup_file"
            _success "DNS 与路由参数热修复完成！"
            needs_restart=true
        else
            _error "高级修复应用失败，已恢复原配置。"
            mv -f "$backup_file" "$CONFIG_FILE"
        fi
    fi

    if [ -f "$CLASH_YAML_FILE" ] && [ -x "$YQ_BINARY" ]; then
        local clash_ipv6=$(${YQ_BINARY} eval '.ipv6 // false' "$CLASH_YAML_FILE" 2>/dev/null)
        local clash_dns_ipv6=$(${YQ_BINARY} eval '.dns.ipv6 // false' "$CLASH_YAML_FILE" 2>/dev/null)
        if [ "$clash_ipv6" != "true" ] || [ "$clash_dns_ipv6" != "true" ]; then
            if _atomic_modify_yaml "$CLASH_YAML_FILE" '.ipv6 = true | .dns.ipv6 = true' >/dev/null 2>&1; then
                _success "已开启 clash.yaml 的 IPv6 与 DNS IPv6 支持。"
            else
                _warn "clash.yaml IPv6 自动修复失败，请手动检查 YAML 格式。"
            fi
        fi
    fi
    
    if [ "$needs_restart" == "true" ]; then
        return 0
    fi
    return 1
}

_generate_self_signed_cert() {
    local domain="$1"
    local cert_path="$2"
    local key_path="$3"

    _info "正在为 ${domain} 生成支持 SAN 的高级自签名证书..."
    
    # 创建临时配置文件用于生成 SAN
    local openssl_config=$(mktemp)
    cat > "$openssl_config" <<EOF
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_req
prompt = no
[req_distinguished_name]
CN = ${domain}
[v3_req]
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names
[alt_names]
DNS.1 = ${domain}
DNS.2 = *.${domain}
EOF

    # 使用 RSA 2048 生成证书 (CF 回源兼容性更佳)
    openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
        -keyout "$key_path" -out "$cert_path" \
        -config "$openssl_config" >/dev/null 2>&1
    
    local status=$?
    rm -f "$openssl_config"

    if [ $status -ne 0 ]; then
        _error "为 ${domain} 生成证书失败！"
        rm -f "$cert_path" "$key_path"
        return 1
    fi
    _success "证书 ${cert_path} (含 SAN) 已成功生成。"
    return 0
}

# 注意: _atomic_modify_json, _atomic_modify_yaml, _get_proxy_field, _add_node_to_yaml, _remove_node_from_yaml
# 均在上方统一定义，此处不再重复定义以避免不一致

# ── SX: 自动证书 (Cloudflare DNS-01 + acme.sh) ─────────────────────
# 证书落位: ${CERT_STORE_DIR}/<域名>.pem / .key
# 索引: ${CERT_INDEX_FILE} (只存域名/路径/Zone/Record; API 凭据由 acme.sh 存在 ~/.acme.sh/<域名>/)
# 续期: acme.sh cron --cron; 续期后由 --reloadcmd 调 cert-reload.sh 重启主服务

_cert_ensure_layout() {
    mkdir -p "$CERT_STORE_DIR" || return 1
    chmod 700 "$CERT_STORE_DIR" 2>/dev/null || true
    if [ ! -s "$CERT_INDEX_FILE" ]; then
        printf '{}\n' > "$CERT_INDEX_FILE" || return 1
        chmod 600 "$CERT_INDEX_FILE" 2>/dev/null || true
    fi
    return 0
}

_cert_index_count() {
    _cert_ensure_layout >/dev/null 2>&1 || { printf '0'; return; }
    jq -r 'if type == "object" then (to_entries | length) else 0 end' "$CERT_INDEX_FILE" 2>/dev/null || printf '0'
}

_cert_list_index() {
    _cert_ensure_layout >/dev/null 2>&1 || return 1
    jq -r 'to_entries[]? | [.key, (.value.cert_path // ""), (.value.key_path // ""), (.value.email // ""), (.value.zone_id // ""), (.value.record_id // "")] | @tsv' "$CERT_INDEX_FILE" 2>/dev/null
}

_cert_not_after() {
    [ -s "$1" ] || { printf '?'; return; }
    openssl x509 -in "$1" -noout -enddate 2>/dev/null | cut -d= -f2
}

_cert_state_label() {
    local cert="$1"
    if [ ! -s "$cert" ]; then printf '文件缺失'; return; fi
    if ! openssl x509 -in "$cert" -noout >/dev/null 2>&1; then printf '格式错误'; return; fi
    if ! openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1; then
        printf '已过期'
    elif openssl x509 -in "$cert" -noout -checkend 2592000 >/dev/null 2>&1; then
        printf '有效'
    else
        printf '30天内到期'
    fi
}

_cert_normalize_domain() {
    local d="$1"
    d=$(printf '%s' "$d" | tr '[:upper:]' '[:lower:]' | tr -d '\r' | \
        sed 's/^[[:space:]]*//; s/[[:space:]]*$//; s#^https\?://##; s#/.*$##; s/\.$//')
    [ -n "$d" ] || return 1
    [ "${#d}" -le 253 ] || return 1
    [[ "$d" == *.* ]] || return 1
    [[ "$d" == *"*"* ]] && return 1
    [[ "$d" == *..* ]] && return 1
    [[ "$d" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || return 1
    [[ "$d" =~ (^|\.)- ]] && return 1
    [[ "$d" =~ -(\.|$) ]] && return 1
    printf '%s' "$d"
}

_cert_valid_email() {
    [[ "$1" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]]
}

# SX: 读取 CF-A (cf_lite) / CF-B (tunnel) 已保存的凭据 —— 输出 "邮箱<TAB>Global API Key"
# 三处文件与两个 CF 子脚本的互读路径保持一致, 邮箱和 Key 必须取自同一个文件
_cert_cf_saved_cred() {
    local f email="" key=""
    for f in "/etc/sing-box-cf-lite/cf_account.json" \
             "${SINGBOX_DIR}/cf_account.json" \
             "/etc/xray-cf-lite/cf_account.json"; do
        [ -s "$f" ] || continue
        email=$(jq -r '.email // ""' "$f" 2>/dev/null | head -n1)
        key=$(jq -r '.api_key // ""' "$f" 2>/dev/null | head -n1)
        if _cert_valid_email "$email" && [ -n "$key" ]; then
            printf '%s\t%s' "$email" "$key"
            return 0
        fi
    done
    return 1
}

# SX: 反向同步 —— 证书流程输入的 Global API Key 回写 CF-A/CF-B 的凭据文件, 三处一次输入互通
# 安全约束: 只更新邮箱一致的已有文件 (刷新 Key), 邮箱不同则不动, 避免把别的账号的 Key 写进去
_cert_cf_persist_key() {
    local email="$1" key="$2" f fe tmp created=0 updated=0
    for f in "/etc/sing-box-cf-lite/cf_account.json" "${SINGBOX_DIR}/cf_account.json"; do
        [ -s "$f" ] || continue
        fe=$(jq -r '.email // ""' "$f" 2>/dev/null | head -n1)
        if [ "$fe" != "$email" ]; then
            _warn "已存在 ${f} (账号 ${fe:-未知}), 与本次邮箱不同, 未覆盖。" >&2
            continue
        fi
        tmp="${f}.tmp.$$"
        if jq --arg k "$key" '.api_key = $k' "$f" > "$tmp" 2>/dev/null; then
            chmod 600 "$tmp" 2>/dev/null || true
            if mv -f "$tmp" "$f" 2>/dev/null; then
                updated=$((updated + 1))
            else
                rm -f "$tmp" 2>/dev/null
            fi
        else
            rm -f "$tmp" 2>/dev/null
        fi
    done
    # 两处都还没有凭据文件时, 落到 CF-A 的规范路径 (CF-B 会自动跨脚本读取)
    if [ "$updated" -eq 0 ] \
        && [ ! -s "/etc/sing-box-cf-lite/cf_account.json" ] \
        && [ ! -s "${SINGBOX_DIR}/cf_account.json" ]; then
        mkdir -p "/etc/sing-box-cf-lite" 2>/dev/null && chmod 700 "/etc/sing-box-cf-lite" 2>/dev/null || true
        tmp=$(mktemp) || return 1
        if jq -n --arg e "$email" --arg k "$key" '{email:$e,api_key:$k}' > "$tmp" 2>/dev/null \
            && chmod 600 "$tmp" 2>/dev/null \
            && mv -f "$tmp" "/etc/sing-box-cf-lite/cf_account.json" 2>/dev/null; then
            created=1
        else
            rm -f "$tmp" 2>/dev/null
        fi
    fi
    [ $((updated + created)) -gt 0 ]
}

_cert_valid_ip() {
    local ip="$1" o
    if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        for o in ${ip//./ }; do
            [ "$o" -le 255 ] 2>/dev/null || return 1
        done
        return 0
    fi
    [[ "$ip" == *:* ]] && [[ "$ip" =~ ^[0-9A-Fa-f:]+$ ]]
}

# Cloudflare API: 凭据只写进临时 curl 配置 (600), 不出现在进程参数里
_CERT_CF_AUTH_TYPE=""
_CERT_CF_TOKEN=""
_CERT_CF_KEY=""
_CERT_CF_EMAIL=""

_cert_cf_api() {
    local method="$1" endpoint="$2" data="${3:-}" cfg rc
    cfg=$(mktemp) || return 1
    chmod 600 "$cfg" 2>/dev/null || true
    {
        printf 'silent\nshow-error\nmax-time = 30\n'
        if [ "$_CERT_CF_AUTH_TYPE" = "token" ]; then
            printf 'header = "Authorization: Bearer %s"\n' "$_CERT_CF_TOKEN"
        else
            printf 'header = "X-Auth-Email: %s"\n' "$_CERT_CF_EMAIL"
            printf 'header = "X-Auth-Key: %s"\n' "$_CERT_CF_KEY"
        fi
        printf 'header = "Content-Type: application/json"\n'
    } > "$cfg" || { rm -f "$cfg"; return 1; }
    if [ -n "$data" ]; then
        printf '%s' "$data" | curl --config "$cfg" -X "$method" --data-binary @- "${CF_API_BASE}${endpoint}"
    else
        curl --config "$cfg" -X "$method" "${CF_API_BASE}${endpoint}"
    fi
    rc=$?
    rm -f "$cfg"
    return $rc
}

_cert_cf_error() {
    printf '%s' "$1" | jq -r '.errors[]? | "  CF \(.code): \(.message)"' 2>/dev/null
}

_cert_cf_verify() {
    local resp
    if [ "$_CERT_CF_AUTH_TYPE" = "token" ]; then
        resp=$(_cert_cf_api GET "/user/tokens/verify" 2>/dev/null) || return 1
        if printf '%s' "$resp" | jq -e '.success == true and (.result.status // "") == "active"' >/dev/null 2>&1; then
            return 0
        fi
    fi
    resp=$(_cert_cf_api GET "/zones?per_page=1" 2>/dev/null) || return 1
    if printf '%s' "$resp" | jq -e '.success == true' >/dev/null 2>&1; then
        return 0
    fi
    _cert_cf_error "$resp"
    return 1
}

_cert_cf_find_zone() {
    local domain="$1" page=1 total=1 resp best_id="" best_name="" zid zname
    while [ "$page" -le 20 ]; do
        resp=$(_cert_cf_api GET "/zones?per_page=50&page=${page}") || return 1
        if ! printf '%s' "$resp" | jq -e '.success == true' >/dev/null 2>&1; then
            _cert_cf_error "$resp" >&2
            return 1
        fi
        while IFS=$'\t' read -r zid zname; do
            [ -n "$zid" ] && [ -n "$zname" ] || continue
            case "$domain" in
                "$zname"|*".$zname")
                    if [ "${#zname}" -gt "${#best_name}" ]; then
                        best_id="$zid"
                        best_name="$zname"
                    fi
                    ;;
            esac
        done < <(printf '%s' "$resp" | jq -r '.result[]? | [.id, .name] | @tsv')
        total=$(printf '%s' "$resp" | jq -r '.result_info.total_pages // 1')
        [[ "$total" =~ ^[0-9]+$ ]] || total=1
        [ "$page" -ge "$total" ] && break
        page=$((page + 1))
    done
    [ -n "$best_id" ] || return 1
    printf '%s|%s' "$best_id" "$best_name"
}

_cert_cf_upsert_dns() {
    local zone_id="$1" domain="$2" ip="$3" rtype="A" resp existing_id="" record_count="" types="" rid confirm
    [[ "$ip" == *:* ]] && rtype="AAAA"
    resp=$(_cert_cf_api GET "/zones/${zone_id}/dns_records?name=${domain}&per_page=100") || return 1
    if ! printf '%s' "$resp" | jq -e '.success == true' >/dev/null 2>&1; then
        _cert_cf_error "$resp" >&2
        return 1
    fi
    record_count=$(printf '%s' "$resp" | jq -r '.result | length')
    if [ "${record_count:-0}" -gt 0 ]; then
        existing_id=$(printf '%s' "$resp" | jq -r --arg t "$rtype" '[.result[]? | select(.type == $t)][0].id // empty')
        if [ -z "$existing_id" ]; then
            types=$(printf '%s' "$resp" | jq -r '[.result[].type] | unique | join("/")')
            # 注意: 本函数用 stdout 返回 record_id, 提示/警告必须走 stderr
            _warn "该域名已存在 ${types} 记录，与 ${rtype} 冲突。" >&2
            read -r -p "  删除这些记录并改为 ${rtype}? (y/N): " confirm
            if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
                _error "已取消，未修改 DNS。"
                return 1
            fi
            while IFS= read -r rid; do
                [ -n "$rid" ] || continue
                _cert_cf_api DELETE "/zones/${zone_id}/dns_records/${rid}" >/dev/null || {
                    _error "删除旧 DNS 记录失败: ${rid}"
                    return 1
                }
            done < <(printf '%s' "$resp" | jq -r '.result[]?.id')
        fi
    fi
    local payload
    payload=$(jq -n --arg t "$rtype" --arg n "$domain" --arg c "$ip" \
        '{type:$t, name:$n, content:$c, ttl:1, proxied:false, comment:"sx-cf-lite managed certificate"}')
    if [ -n "$existing_id" ]; then
        resp=$(_cert_cf_api PUT "/zones/${zone_id}/dns_records/${existing_id}" "$payload") || return 1
    else
        resp=$(_cert_cf_api POST "/zones/${zone_id}/dns_records" "$payload") || return 1
    fi
    if ! printf '%s' "$resp" | jq -e '.success == true' >/dev/null 2>&1; then
        _cert_cf_error "$resp" >&2
        return 1
    fi
    printf '%s' "$resp" | jq -r '.result.id // empty'
}

_cert_acme_bin() {
    printf '%s/acme.sh' "$ACME_HOME"
}

_cert_ensure_acme() {
    local email="$1" acme log
    acme="$(_cert_acme_bin)"
    if [ ! -x "$acme" ]; then
        command -v curl >/dev/null 2>&1 || { _error "缺少 curl，无法安装 acme.sh。"; return 1; }
        _info "正在安装 acme.sh ..."
        log=$(mktemp) || return 1
        if ! curl -fsSL https://get.acme.sh | sh -s email="$email" >"$log" 2>&1; then
            _error "acme.sh 安装失败:"
            tail -n 20 "$log" >&2
            rm -f "$log"
            return 1
        fi
        rm -f "$log"
    fi
    [ -x "$acme" ] || { _error "未找到 acme.sh: ${acme}"; return 1; }
    "$acme" --set-default-ca --server letsencrypt >/dev/null 2>&1 || true
    printf '%s' "$acme"
}

_cert_write_reload_script() {
    mkdir -p "$SINGBOX_DIR" || return 1
    cat > "$CERT_RELOAD_SCRIPT" <<'EOF'
#!/bin/sh
# 由 sx-cf-lite 生成: 证书续期后重载 sing-box
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl try-restart sing-box >/dev/null 2>&1 || true
elif command -v rc-service >/dev/null 2>&1; then
    if rc-service sing-box status 2>/dev/null | grep -q started; then
        rc-service sing-box restart >/dev/null 2>&1 || true
    fi
fi
exit 0
EOF
    chmod 700 "$CERT_RELOAD_SCRIPT" 2>/dev/null || true
}

_cert_ensure_acme_cron() {
    local acme="$1" job
    _ensure_cron_service "证书自动续期" || return 1
    job="17 3 * * * \"${acme}\" --cron --home \"${ACME_HOME}\" >/dev/null 2>&1 # sx-cf-lite acme renew"
    if crontab -l 2>/dev/null | grep -Fq 'sx-cf-lite acme renew'; then
        return 0
    fi
    if { crontab -l 2>/dev/null; printf '%s\n' "$job"; } | crontab -; then
        _success "已启用证书自动续期 (每天 03:17 检查)"
        return 0
    fi
    _warn "自动续期 cron 写入失败，请手动执行: ${acme} --cron"
    return 1
}

_cert_acme_issue() {
    local acme="$1" domain="$2" email="$3" cert_path="$4" key_path="$5" rc
    _cert_write_reload_script || return 1
    export CF_Token="" CF_Key="" CF_Email="" CF_Account_ID=""
    if [ "$_CERT_CF_AUTH_TYPE" = "token" ]; then
        export CF_Token="$_CERT_CF_TOKEN"
    else
        export CF_Key="$_CERT_CF_KEY"
        export CF_Email="$email"
    fi
    _info "正在申请 Let's Encrypt 证书 (DNS-01): ${domain}"
    "$acme" --register-account -m "$email" --server letsencrypt >/dev/null 2>&1 || true
    "$acme" --issue --dns dns_cf -d "$domain" --keylength 2048 --server letsencrypt
    rc=$?
    # acme.sh 已把凭据保存到 account.conf, 及时从当前进程环境清除
    unset CF_Token CF_Key CF_Email CF_Account_ID
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then
        _error "证书申请失败 (acme.sh 退出码 ${rc})"
        return 1
    fi
    _info "正在把证书安装到 ${CERT_STORE_DIR} ..."
    "$acme" --install-cert -d "$domain" \
        --key-file "$key_path" \
        --fullchain-file "$cert_path" \
        --reloadcmd "sh ${CERT_RELOAD_SCRIPT}"
    rc=$?
    if [ "$rc" -ne 0 ]; then
        _error "证书安装失败 (acme.sh 退出码 ${rc})"
        return 1
    fi
    chmod 600 "$cert_path" "$key_path" 2>/dev/null || true
    if ! openssl x509 -in "$cert_path" -noout >/dev/null 2>&1; then
        _error "下载的证书无法解析: ${cert_path}"
        return 1
    fi
    if ! openssl x509 -in "$cert_path" -noout -checkhost "$domain" >/dev/null 2>&1; then
        # LibreSSL 等旧实现没有 -checkhost，退回 SAN 文本匹配
        if ! openssl x509 -in "$cert_path" -noout -text 2>/dev/null | grep -Eq "DNS:${domain}([,[:space:]]|$)"; then
            _error "证书不包含域名 ${domain}"
            return 1
        fi
    fi
    return 0
}

_cert_save_index() {
    local domain="$1" cert="$2" key="$3" zone="$4" record="$5" email="$6" auth="$7" now
    now=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date)
    _atomic_modify_json "$CERT_INDEX_FILE" '
        . + {($d): {domain:$d, cert_path:$c, key_path:$k, zone_id:$z, record_id:$r, email:$e, auth_type:$a, issued_at:$n, source:"acme.sh", auto_renew:true}}
    ' --arg d "$domain" --arg c "$cert" --arg k "$key" --arg z "$zone" --arg r "$record" --arg e "$email" --arg a "$auth" --arg n "$now"
}

_cert_apply() {
    _cert_ensure_layout || { _error "无法创建证书目录: ${CERT_STORE_DIR}"; return 1; }
    clear
    echo -e "${CYAN}"
    echo '  ╔═══════════════════════════════════════╗'
    echo '  ║      一键申请证书 (Cloudflare)        ║'
    echo '  ╚═══════════════════════════════════════╝'
    echo -e "${NC}"
    echo "  流程: 自动写入 A/AAAA 解析 → acme.sh DNS-01 申请 Let's Encrypt"
    echo "        → 下载到 ${CERT_STORE_DIR} → 每天自动检查续期"
    echo ""
    echo -e "  ${YELLOW}Cloudflare API Token 权限: Zone:Zone:Read + Zone:DNS:Edit${NC}"
    echo -e "  ${YELLOW}为避免源站证书被 CF 代理掩盖, 解析默认关闭小黄云 (DNS only)。${NC}"
    echo -e "  ${YELLOW}邮箱填 Cloudflare 账号邮箱 (同一邮箱兼作 Let's Encrypt 通知)。${NC}"
    echo ""

    # SX: 邮箱/凭据与 CF-A (cf_lite) / CF-B (tunnel) 互通 —— 存过就直接复用, 不再重复输入
    local email="" saved_email="" saved_key="" cred="" auth_choice="" secret="" max_choice=2 default_choice=1
    _CERT_CF_EMAIL=""
    cred=$(_cert_cf_saved_cred 2>/dev/null) || cred=""
    if [ -n "$cred" ]; then
        saved_email="${cred%%$'\t'*}"
        saved_key="${cred#*$'\t'}"
    fi

    while true; do
        if [ -n "$saved_email" ]; then
            read -r -p "  Cloudflare 邮箱 (账号邮箱, 默认: ${saved_email}): " email
            email="${email:-$saved_email}"
        else
            read -r -p "  Cloudflare 邮箱 (账号邮箱): " email
        fi
        _cert_valid_email "$email" && break
        _error "邮箱格式无效。"
    done
    _CERT_CF_EMAIL="$email"

    echo ""
    echo "  Cloudflare 凭据类型:"
    echo "    1) API Token (推荐)"
    echo "    2) Global API Key"
    if [ -n "$saved_key" ]; then
        max_choice=3
        default_choice=3
        echo "    3) 复用已保存的凭据 (${saved_email}, 来自 CF-A/CF-B)"
    fi
    read -r -p "  请选择 [1-${max_choice}] (默认: ${default_choice}): " auth_choice
    auth_choice=${auth_choice:-$default_choice}
    case "$auth_choice" in
        1|2) ;;
        3) [ -n "$saved_key" ] || auth_choice=1 ;;
        *) auth_choice="$default_choice" ;;
    esac

    if [ "$auth_choice" = "3" ]; then
        _CERT_CF_AUTH_TYPE="key"
        _CERT_CF_KEY="$saved_key"
        _CERT_CF_EMAIL="$email"
        _info "正在校验已保存的 Cloudflare 凭据..."
        if _cert_cf_verify; then
            _success "已复用已保存的 Cloudflare 凭据 (${email})"
        else
            _warn "已保存的凭据校验失败 (Key 可能已更换或权限不足), 请手动输入。"
            auth_choice="1"
        fi
    fi

    if [ "$auth_choice" != "3" ]; then
        if [ "$auth_choice" = "2" ]; then
            _CERT_CF_AUTH_TYPE="key"
            read -r -s -p "  Global API Key: " secret; echo ""
        else
            _CERT_CF_AUTH_TYPE="token"
            read -r -s -p "  API Token: " secret; echo ""
        fi

        if [ -z "$secret" ]; then
            _error "凭据不能为空。"
            return 1
        fi
        # 去掉复制时可能带入的空白/换行
        secret=$(printf '%s' "$secret" | tr -d '[:space:]')
        if [ "$_CERT_CF_AUTH_TYPE" = "token" ]; then
            _CERT_CF_TOKEN="$secret"
        else
            _CERT_CF_KEY="$secret"
        fi
    fi

    local domain=""
    while true; do
        read -r -p "  子域名 (如 node.example.com): " domain
        if domain=$(_cert_normalize_domain "$domain"); then
            break
        fi
        _error "域名格式无效 (不要带 http:// 或路径, 不支持通配符)。"
    done

    local ip="" input_ip=""
    ip=$(_get_public_ip 2>/dev/null)
    read -r -p "  A/AAAA 记录 IP (默认: ${ip:-自动获取失败}): " input_ip
    [ -n "$input_ip" ] && ip="$input_ip"
    if ! _cert_valid_ip "$ip"; then
        _error "IP 格式无效: ${ip:-空}"
        return 1
    fi

    _info "正在验证 Cloudflare 凭据..."
    if ! _cert_cf_verify; then
        _error "Cloudflare 凭据无效或权限不足 (需要 Zone:Zone:Read + Zone:DNS:Edit)。"
        return 1
    fi

    # SX: Global API Key 模式 —— 回写 CF-A/CF-B 凭据文件, 套 CF / Argo 隧道无需再输入
    if [ "$_CERT_CF_AUTH_TYPE" = "key" ] && _cert_cf_persist_key "$email" "$_CERT_CF_KEY"; then
        _info "该凭据已同步到 CF-A/CF-B (cf_account.json), 后续套 CF / Argo 隧道可直接复用"
    fi
    # SX: API Token 模式不写 cf_account.json (那是 Global Key 的地盘, 混写会串账号),
    #     单独存一份 600 的 token —— 证书管理 [4] 清理云端解析时靠它认证,
    #     否则 token 用户永远删不掉本脚本写入的 A/AAAA 记录
    if [ "$_CERT_CF_AUTH_TYPE" = "token" ]; then
        if printf '%s' "$_CERT_CF_TOKEN" > "${CERT_STORE_DIR}/cf_token" 2>/dev/null; then
            chmod 600 "${CERT_STORE_DIR}/cf_token" 2>/dev/null || true
        else
            rm -f "${CERT_STORE_DIR}/cf_token" 2>/dev/null
            _warn "API Token 未能保存, 之后用 [4] 清理云端解析会缺少凭据 (可到 CF 后台手动删)。"
        fi
    fi

    _info "正在匹配 Cloudflare Zone..."
    local zinfo zone_id="" zone_name=""
    if ! zinfo=$(_cert_cf_find_zone "$domain"); then
        _error "未找到 ${domain} 对应的 Zone。请确认域名已托管在 Cloudflare，且 Token 有 Zone:Read 权限。"
        return 1
    fi
    zone_id="${zinfo%%|*}"
    zone_name="${zinfo#*|}"
    _success "匹配 Zone: ${zone_name}"

    echo ""
    echo "  域名:     ${domain}"
    echo "  解析:     ${domain} -> ${ip} (DNS only)"
    echo "  邮箱:     ${email} (Cloudflare 账号)"
    echo "  证书:     Let's Encrypt (acme.sh DNS-01, RSA 2048)"
    echo "  自动续期: 每天 03:17 检查"
    echo ""
    local confirm=""
    read -r -p "  确认申请? (Y/n): " confirm
    [[ "$confirm" =~ ^[Nn]$ ]] && { _info "已取消。"; return 0; }

    local acme=""
    if ! acme=$(_cert_ensure_acme "$email"); then
        return 1
    fi
    _cert_ensure_acme_cron "$acme" || _warn "自动续期未启用，请稍后手动执行: ${acme} --cron"

    local cert_path="${CERT_STORE_DIR}/${domain}.pem"
    local key_path="${CERT_STORE_DIR}/${domain}.key"
    local record_id=""
    if ! record_id=$(_cert_cf_upsert_dns "$zone_id" "$domain" "$ip"); then
        _error "DNS 解析写入失败。"
        return 1
    fi
    _success "DNS 解析已写入: ${domain} -> ${ip} (record: ${record_id:-unknown})"

    if ! _cert_acme_issue "$acme" "$domain" "$email" "$cert_path" "$key_path"; then
        _error "证书申请未完成；DNS 解析已保留，修正后可重试。"
        return 1
    fi
    if ! _cert_save_index "$domain" "$cert_path" "$key_path" "$zone_id" "$record_id" "$email" "$_CERT_CF_AUTH_TYPE"; then
        _error "证书已下载，但索引写入失败 (不影响节点使用)。"
        return 1
    fi

    echo ""
    _success "证书申请成功: ${domain}"
    echo "  证书: ${cert_path}"
    echo "  私钥: ${key_path}"
    echo "  到期: $(_cert_not_after "$cert_path")"
    echo ""
    _info "现在创建需要证书的节点时，选择「使用已申请证书」即可自动带出域名 ${domain}。"
    _info "远程节点请放行对应端口；本证书是源站证书，Cloudflare 小黄云已关闭。"
}

_cert_managed_select() {
    local domains=() certs=() keys=() domain cert key email state i=0 sel
    while IFS=$'\t' read -r domain cert key email; do
        [ -n "$domain" ] || continue
        [ -s "$cert" ] && [ -s "$key" ] || continue
        i=$((i + 1))
        domains+=("$domain")
        certs+=("$cert")
        keys+=("$key")
        state=$(_cert_state_label "$cert")
        printf '    [%d] %-32s %-10s 到期: %s\n' "$i" "$domain" "$state" "$(_cert_not_after "$cert")"
    done < <(_cert_list_index)
    if [ "$i" -eq 0 ]; then
        _warn "没有可用的已申请证书 (文件缺失或索引为空)。"
        return 1
    fi
    read -r -p "  选择证书 [1-${i}] (0=取消): " sel
    [[ "$sel" =~ ^[0-9]+$ ]] || return 1
    [ "$sel" -eq 0 ] && return 1
    if [ "$sel" -gt "$i" ]; then
        _error "编号超出范围。"
        return 1
    fi
    _CERT_SEL_DOMAIN="${domains[$((10#$sel - 1))]}"
    _CERT_SEL_CERT="${certs[$((10#$sel - 1))]}"
    _CERT_SEL_KEY="${keys[$((10#$sel - 1))]}"
    return 0
}

# SX: 批量/三合一 统一证书来源 —— 批量模式原本一律自签, 已申请证书完全用不上。
#     在向导里问一次, 结果经 BATCH_CERT_* 传给 _node_cert_choose。
_batch_cert_choose() {
    export BATCH_CERT_MODE="self"
    unset BATCH_CERT_PATH BATCH_CERT_KEY_PATH BATCH_CERT_DOMAIN 2>/dev/null || true
    if [ "$(_cert_index_count 2>/dev/null || echo 0)" -gt 0 ] 2>/dev/null; then
        echo ""
        echo -e "  ${CYAN}【证书来源】本次创建的节点统一使用${NC}"
        echo -e "    ${GREEN}[1]${NC} 自动自签 (默认, 链接带证书指纹)"
        echo -e "    ${GREEN}[2]${NC} 使用已申请证书 (Let's Encrypt, 自动续期)"
        local c=""
        read -r -p "  请选择 [1-2] (默认: 1): " c
        c=${c:-1}
        if [ "$c" = "2" ]; then
            if _cert_managed_select; then
                export BATCH_CERT_MODE="managed"
                export BATCH_CERT_PATH="$_CERT_SEL_CERT"
                export BATCH_CERT_KEY_PATH="$_CERT_SEL_KEY"
                export BATCH_CERT_DOMAIN="$_CERT_SEL_DOMAIN"
                _success "本次节点统一使用已申请证书: ${BATCH_CERT_DOMAIN}"
                return 0
            fi
            _warn "未选择已申请证书, 本次改用自签。"
        fi
    else
        _info "未检测到已申请证书 (可先到 [1]→[7] 申请), 本次批量使用自签证书。"
    fi
    return 0
}

# 创建节点时选择证书来源; 成功后在 NODE_CERT_* 中返回
_node_cert_choose() {
    local tag="$1" default_domain="$2" cert_choice=""
    NODE_CERT_PATH="${SINGBOX_DIR}/${tag}.pem"
    NODE_CERT_KEY_PATH="${SINGBOX_DIR}/${tag}.key"
    NODE_CERT_DOMAIN="$default_domain"
    NODE_CERT_SKIP_VERIFY="true"
    NODE_CERT_SOURCE="self-signed"

    if [ "${BATCH_MODE:-false}" = "true" ]; then
        # SX: 向导里统一选过「已申请证书」就直接沿用, 否则照旧自签
        if [ "${BATCH_CERT_MODE:-self}" = "managed" ] \
           && [ -n "${BATCH_CERT_PATH:-}" ] && [ -s "${BATCH_CERT_PATH:-/dev/null}" ] \
           && [ -n "${BATCH_CERT_KEY_PATH:-}" ] && [ -s "${BATCH_CERT_KEY_PATH:-/dev/null}" ]; then
            NODE_CERT_PATH="$BATCH_CERT_PATH"
            NODE_CERT_KEY_PATH="$BATCH_CERT_KEY_PATH"
            NODE_CERT_DOMAIN="${BATCH_CERT_DOMAIN:-$default_domain}"
            NODE_CERT_SKIP_VERIFY="false"
            NODE_CERT_SOURCE="managed"
            return 0
        fi
        _generate_self_signed_cert "$default_domain" "$NODE_CERT_PATH" "$NODE_CERT_KEY_PATH" || return 1
        return 0
    fi

    if [ "$(_cert_index_count)" -gt 0 ] 2>/dev/null; then
        echo ""
        echo -e "  ${CYAN}【证书来源】${NC}"
        echo -e "    ${GREEN}[1]${NC} 自动自签 (默认, 链接带证书指纹)"
        echo -e "    ${GREEN}[2]${NC} 使用已申请证书 (Let's Encrypt, 自动续期)"
        read -r -p "  请选择 [1-2] (默认: 1): " cert_choice
        cert_choice=${cert_choice:-1}
        if [ "$cert_choice" = "2" ]; then
            if _cert_managed_select; then
                NODE_CERT_PATH="$_CERT_SEL_CERT"
                NODE_CERT_KEY_PATH="$_CERT_SEL_KEY"
                NODE_CERT_DOMAIN="$_CERT_SEL_DOMAIN"
                NODE_CERT_SKIP_VERIFY="false"
                NODE_CERT_SOURCE="managed"
                _success "使用已申请证书: ${NODE_CERT_DOMAIN} (到期: $(_cert_not_after "$NODE_CERT_PATH"))"
                # SX: 前面填的伪装域名会被证书域名顶掉, 明说一句, 免得以为白填了
                if [ -n "$default_domain" ] && [ "$default_domain" != "$NODE_CERT_DOMAIN" ]; then
                    _info "SNI 已改为证书域名 ${NODE_CERT_DOMAIN} (刚才填的 ${default_domain} 不再使用)"
                fi
                return 0
            fi
            _warn "未选择已申请证书，改用自动自签。"
        fi
    else
        _info "未检测到已申请证书 (可先到 [1]→[7] 申请)，本次自动生成自签证书。"
    fi

    _generate_self_signed_cert "$default_domain" "$NODE_CERT_PATH" "$NODE_CERT_KEY_PATH" || return 1
    # SX: 不再笼统说「链接内含 pcs 指纹」—— 各协议参数不同: WS/gRPC/Trojan 用 pcs,
    #     HY2 用 pinSHA256, TUIC 用 allow_insecure, AnyTLS 只能 insecure(客户端不认 pcs)
    _info "已自动生成自签证书 (直连用; 客户端需跳过证书验证, 或按链接里的指纹固定)"
    return 0
}

_cert_show_list() {
    local domain cert key email state count
    count=$(_cert_index_count)
    if [ "${count:-0}" -eq 0 ]; then
        echo "  暂无已申请证书。"
        return 0
    fi
    echo -e "  ${CYAN}已申请证书:${NC}"
    while IFS=$'\t' read -r domain cert key email; do
        [ -n "$domain" ] || continue
        state=$(_cert_state_label "$cert")
        printf '    %-32s %-10s 到期: %s\n' "$domain" "$state" "$(_cert_not_after "$cert")"
        printf '      证书: %s\n' "$cert"
    done < <(_cert_list_index)
}

_cert_renew_all() {
    local total=0 ok=0 fail=0 rc domain cert key email acme
    total=$(_cert_index_count)
    if [ "${total:-0}" -eq 0 ]; then
        _warn "暂无已申请证书。"
        return 0
    fi
    acme="$(_cert_acme_bin)"
    if [ ! -x "$acme" ]; then
        _error "未找到 acme.sh: ${acme}"
        return 1
    fi
    while IFS=$'\t' read -r domain cert key email; do
        [ -n "$domain" ] || continue
        _info "检查/续期 ${domain} ..."
        "$acme" --renew -d "$domain" --server letsencrypt
        rc=$?
        if [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ]; then
            if "$acme" --install-cert -d "$domain" \
                --key-file "$key" \
                --fullchain-file "$cert" \
                --reloadcmd "sh ${CERT_RELOAD_SCRIPT}" >/dev/null 2>&1 && [ -s "$cert" ]; then
                ok=$((ok + 1))
                _success "${domain} 已就绪 (到期: $(_cert_not_after "$cert"))"
            else
                fail=$((fail + 1))
                _error "${domain} 安装到本地失败"
            fi
        else
            fail=$((fail + 1))
            _error "${domain} 续期失败 (退出码 ${rc})"
        fi
    done < <(_cert_list_index)
    echo ""
    _info "续期检查完成: 成功 ${ok} / 失败 ${fail} / 共 ${total}"
    [ "$fail" -eq 0 ]
}

_cert_delete() {
    local domains=() certs=() keys=() domain cert key email i=0 sel acme confirm
    while IFS=$'\t' read -r domain cert key email; do
        [ -n "$domain" ] || continue
        i=$((i + 1))
        domains+=("$domain")
        certs+=("$cert")
        keys+=("$key")
        printf '    [%d] %-32s %-10s 到期: %s\n' "$i" "$domain" "$(_cert_state_label "$cert")" "$(_cert_not_after "$cert")"
    done < <(_cert_list_index)
    if [ "$i" -eq 0 ]; then
        _warn "暂无已申请证书。"
        return 0
    fi
    read -r -p "  选择要删除的证书 [1-${i}] (0=取消): " sel
    [[ "$sel" =~ ^[0-9]+$ ]] || return 1
    [ "$sel" -eq 0 ] && return 1
    if [ "$sel" -gt "$i" ]; then
        _error "编号超出范围。"
        return 1
    fi
    domain="${domains[$((10#$sel - 1))]}"
    cert="${certs[$((10#$sel - 1))]}"
    key="${keys[$((10#$sel - 1))]}"
    if grep -Fq "$cert" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>/dev/null; then
        _error "证书 ${domain} 仍被节点引用；请先删除或修改使用它的节点。"
        return 1
    fi
    echo ""
    _warn "将删除本地证书、私钥和 acme.sh 续期记录: ${domain}"
    _warn "Cloudflare 上的 DNS 解析不会自动删除。"
    read -r -p "  确认删除? (y/N): " confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || { _info "已取消。"; return 0; }

    acme="$(_cert_acme_bin)"
    if [ -x "$acme" ]; then
        "$acme" --remove -d "$domain" >/dev/null 2>&1 || true
    fi
    rm -rf "${ACME_HOME:?}/${domain}" "${ACME_HOME:?}/${domain}_ecc" 2>/dev/null || true
    rm -f -- "$cert" "$key"
    if ! _atomic_modify_json "$CERT_INDEX_FILE" 'del(.[$d])' --arg d "$domain"; then
        _error "删除索引失败: ${CERT_INDEX_FILE}"
        return 1
    fi
    _success "已删除本地证书: ${domain}"
    _warn "如需删除解析，请到 Cloudflare 后台移除 ${domain} 的 A/AAAA 记录。"
}

# SX: 清理云端解析 —— 删除本脚本申请证书时写入的 A/AAAA 记录
# 全自动, 不询问: 只删「仍指向本机」的记录; 指向他机 / 记录不存在 / 删除失败的
# 记进 _CERT_CLEANUP_SKIPPED, 由调用方在最后统一提示, 避免误删别处的解析
_CERT_CLEANUP_SKIPPED=""
_cert_cloud_cleanup() {
    local cred cemail ckey token myip myip4 myip6 domain cert kp iemail zid rid resp content rtype
    local removed=0 kept=0
    _CERT_CLEANUP_SKIPPED=""
    [ -s "$CERT_INDEX_FILE" ] || return 0
    cred=$(_cert_cf_saved_cred 2>/dev/null) || cred=""
    # SX: API Token 模式不写 cf_account.json (那是 Global Key 的地盘), 单独存一份
    #     600 权限的 token, 就为了这里能认证; 没有它则 token 用户永远清不掉解析
    token=""
    if [ -s "${CERT_STORE_DIR}/cf_token" ]; then
        token=$(tr -d '[:space:]' < "${CERT_STORE_DIR}/cf_token" 2>/dev/null)
    fi
    if [ -n "$cred" ]; then
        cemail="${cred%%$'\t'*}"
        ckey="${cred#*$'\t'}"
        _CERT_CF_AUTH_TYPE="key"
        _CERT_CF_EMAIL="$cemail"
        _CERT_CF_KEY="$ckey"
    elif [ -n "$token" ]; then
        _CERT_CF_AUTH_TYPE="token"
        _CERT_CF_TOKEN="$token"
    else
        _warn "未找到 Cloudflare 凭据 (Global API Key / API Token), 云端解析无法清理。"
        while IFS=$'\t' read -r domain _ _ _ _ _; do
            [ -n "$domain" ] && _CERT_CLEANUP_SKIPPED+="${domain} (无凭据)"$'\n'
        done < <(_cert_list_index)
        return 0
    fi
    # 记录内容可能是 A 也可能是 AAAA, 分别和本机对应族比对 (拿不到再实时探)
    myip4=$(_public_ip_cached 4)
    myip6=$(_public_ip_cached 6)
    _info "正在清理 Cloudflare 云端解析..."
    while IFS=$'\t' read -r domain cert kp iemail zid rid; do
        [ -n "$domain" ] || continue
        if [ -z "$zid" ] || [ -z "$rid" ]; then
            _warn "  ${domain}: 索引缺少 Zone/Record 信息, 跳过。"
            _CERT_CLEANUP_SKIPPED+="${domain} (索引缺 Zone/Record)"$'\n'
            kept=$((kept + 1))
            continue
        fi
        resp=$(_cert_cf_api GET "/zones/${zid}/dns_records/${rid}" 2>/dev/null) || resp=""
        if ! printf '%s' "$resp" | jq -e '.success == true' >/dev/null 2>&1; then
            _warn "  ${domain}: 解析记录已不存在或无权访问, 跳过。"
            _CERT_CLEANUP_SKIPPED+="${domain} (记录不存在或无权访问)"$'\n'
            kept=$((kept + 1))
            continue
        fi
        rtype=$(printf '%s' "$resp" | jq -r '.result.type // "A"')
        content=$(printf '%s' "$resp" | jq -r '.result.content // ""')
        if [ "$rtype" = "AAAA" ]; then
            myip="$myip6"
            [ -z "$myip" ] && myip=$(_probe_ip_family 6)
        else
            myip="$myip4"
            [ -z "$myip" ] && myip=$(_probe_ip_family 4)
        fi
        if [ -n "$myip" ] && [ "$content" != "$myip" ]; then
            _warn "  ${domain}: 解析当前指向 ${content}, 与本机 ${myip} 不一致, 未删除。"
            _CERT_CLEANUP_SKIPPED+="${domain} (指向 ${content}, 非本机)"$'\n'
            kept=$((kept + 1))
            continue
        fi
        resp=$(_cert_cf_api DELETE "/zones/${zid}/dns_records/${rid}" 2>/dev/null) || resp=""
        if printf '%s' "$resp" | jq -e '.success == true' >/dev/null 2>&1; then
            _success "  ${domain}: 云端解析已删除 (${content:-记录})"
            removed=$((removed + 1))
        else
            _warn "  ${domain}: 云端解析删除失败。"
            _CERT_CLEANUP_SKIPPED+="${domain} (删除失败)"$'\n'
            kept=$((kept + 1))
        fi
    done < <(_cert_list_index)
    _CERT_CF_KEY=""
    _CERT_CF_EMAIL=""
    _CERT_CF_TOKEN=""
    _info "云端解析清理完成: 已删除 ${removed} 条, 保留/跳过 ${kept} 条。"
}

_cert_cleanup_for_uninstall() {
    local acme domain cert key email acc_conf
    # SX: 卸载只清本地 (acme.sh 记录 / 续期 cron / account.conf 里的明文凭据),
    #     不碰 CF 云端解析 —— 都卸载了还逐条删/逐条问, 既慢又容易误删别处的记录;
    #     子域名清单由 _uninstall 在最后一次性提示, 用户自己决定要不要去后台删
    if [ -s "$CERT_INDEX_FILE" ]; then
        acme="$(_cert_acme_bin)"
        while IFS=$'\t' read -r domain cert key email; do
            [ -n "$domain" ] || continue
            if [ -x "$acme" ]; then
                "$acme" --remove -d "$domain" >/dev/null 2>&1 || true
            fi
            rm -rf "${ACME_HOME:?}/${domain}" "${ACME_HOME:?}/${domain}_ecc" 2>/dev/null || true
        done < <(_cert_list_index)
    fi
    # 续期 cron: 本脚本添加的那条 + acme.sh 安装时自带的 --cron 行, 一并清掉
    if command -v crontab >/dev/null 2>&1; then
        crontab -l 2>/dev/null \
            | grep -vF '# sx-cf-lite acme renew' \
            | grep -vE 'acme\.sh.*--cron' \
            | crontab - 2>/dev/null || true
    fi
    # acme.sh 会把 CF 凭据明文写进 account.conf (SAVED_CF_Token/Key/Email), 卸载时抹掉
    acc_conf="${ACME_HOME}/account.conf"
    if [ -f "$acc_conf" ] && grep -qE '^SAVED_CF_' "$acc_conf" 2>/dev/null; then
        if grep -vE '^SAVED_CF_' "$acc_conf" > "${acc_conf}.sxclean" 2>/dev/null; then
            chmod 600 "${acc_conf}.sxclean" 2>/dev/null || true
            if mv -f "${acc_conf}.sxclean" "$acc_conf" 2>/dev/null; then
                _info "已抹除 acme.sh account.conf 中保存的 Cloudflare 凭据。"
            else
                rm -f "${acc_conf}.sxclean" 2>/dev/null
            fi
        fi
    fi
    _info "已清理受管证书的 acme.sh 续期任务与本地证书文件。"
}

_cert_menu() {
    while true; do
        clear
        echo -e "${CYAN}"
        echo '  ╔═══════════════════════════════════════╗'
        echo '  ║              证书管理                 ║'
        echo '  ╚═══════════════════════════════════════╝'
        echo -e "${NC}"
        echo ""
        _cert_show_list
        echo ""
        echo -e "  ${CYAN}【操作】${NC}"
        echo -e "    ${GREEN}[1]${NC} 申请新证书"
        echo -e "    ${GREEN}[2]${NC} 立即检查/续期全部"
        echo -e "    ${RED}[3]${NC} 删除本地证书"
        echo -e "    ${GREEN}[4]${NC} 清理 CF 云端解析 (本脚本写入的 A/AAAA)"
        echo ""
        echo -e "  ───────────────────────────────────────"
        echo -e "    ${YELLOW}[0]${NC} 返回"
        echo ""
        local choice=""
        if ! read -r -p "  请输入选项 [0-4]: " choice; then return; fi
        case $choice in
            1) _cert_apply; _pause_back ;;
            2) _cert_renew_all; _pause_back ;;
            3) _cert_delete; _pause_back ;;
            4) _cert_cloud_cleanup; _pause_back ;;
            0) return ;;
            *) _error "无效输入，请重试。"; _pause_back ;;
        esac
    done
}

# 显示节点分享链接（在添加节点后调用）
# 参数: $1=协议类型, $2=节点名称, $3=服务器IP(用于链接), $4=端口, $5=节点TAG, 其他参数根据协议不同
_show_node_link() {
    local type="$1"
    local name="$2"
    local link_ip="$3"
    local port="$4"
    local tag="$5"
    local metadata_ip="$link_ip"
    metadata_ip="${metadata_ip#[}"
    metadata_ip="${metadata_ip%]}"
    # [关键修复] 处理 IPv6 括号包裹逻辑
    if [[ "$link_ip" == *":"* ]] && [[ "$link_ip" != "["* ]]; then
        link_ip="[${link_ip}]"
    fi

    shift 5
    
    local url=""
    
    case "$type" in
        "vless-reality")
            # 参数: uuid, sni, public_key, short_id, flow
            local uuid="$1" pk="$3" sid="$4" flow="${5:-xtls-rprx-vision}"
            # 对 SNI 执行终极保底与净化
            local sni=$(echo "$2" | xargs)
            [[ -z "$sni" ]] && sni="$DEFAULT_SNI"
            
            url="vless://${uuid}@${link_ip}:${port}?security=reality&encryption=none&pbk=$(_url_encode "${pk}")&fp=chrome&type=tcp&flow=${flow}&sni=${sni}&sid=${sid}#$(_url_encode "$name")"
            ;;
        "vless-ws-tls")
            # 参数: uuid, sni, ws_path, skip_verify
            local uuid="$1" sni="${2:-$DEFAULT_SNI}" ws_path="$3" skip_verify="$4" cert_path="$5"
            local insecure_param=$(_tls_insecure_params "$skip_verify" "$cert_path")
            url="vless://${uuid}@${link_ip}:${port}?security=tls&encryption=none&type=ws&host=${sni}&path=$(_url_encode "$ws_path")&sni=${sni}${insecure_param}#$(_url_encode "$name")"
            ;;
        "vless-grpc-tls")
            # 参数: uuid, sni, service_name, skip_verify, cert_path
            local uuid="$1" sni="${2:-$DEFAULT_SNI}" service_name="$3" skip_verify="$4" cert_path="$5"
            local insecure_param=$(_tls_insecure_params "$skip_verify" "$cert_path")
            url="vless://${uuid}@${link_ip}:${port}?security=tls&encryption=none&type=grpc&serviceName=$(_url_encode "$service_name")&authority=${sni}&sni=${sni}${insecure_param}#$(_url_encode "$name")"
            ;;
        "vless-tcp")
            # 参数: uuid
            local uuid="$1"
            url="vless://${uuid}@${link_ip}:${port}?encryption=none&type=tcp#$(_url_encode "$name")"
            ;;
        "trojan-ws-tls")
            # 参数: password, sni, ws_path, skip_verify
            local password="$1" sni="${2:-$DEFAULT_SNI}" ws_path="$3" skip_verify="$4" cert_path="$5"
            local insecure_param=$(_tls_insecure_params "$skip_verify" "$cert_path")
            url="trojan://${password}@${link_ip}:${port}?security=tls&type=ws&host=${sni}&path=$(_url_encode "$ws_path")&sni=${sni}${insecure_param}#$(_url_encode "$name")"
            ;;
        "hysteria2")
            # 参数: password, sni, obfs_password(可选), port_hopping(可选), skip_verify(可选)
            local password="$1" sni="${2:-$DEFAULT_SNI}" obfs_password="$3" port_hopping="$4" skip_verify="${5:-true}"
            local obfs_param=""; [[ -n "$obfs_password" ]] && obfs_param="&obfs=salamander&obfs-password=$(_url_encode "${obfs_password}")"
            local hop_param=""; [[ -n "$port_hopping" ]] && hop_param="&mport=${port_hopping}&ports=${port_hopping}"
            local cert_path="${SINGBOX_DIR}/${tag}.pem"
            local insecure_param="" pin_param=""
            if [ "$skip_verify" = "true" ]; then
                insecure_param="&insecure=1"
                local cert_pcs=$(_cert_sha256_hex "$cert_path")
                [ -n "$cert_pcs" ] && pin_param="&pinSHA256=${cert_pcs}"
            fi
            url="hysteria2://${password}@${link_ip}:${port}?sni=${sni}${insecure_param}${obfs_param}${hop_param}${pin_param}#$(_url_encode "$name")"
            ;;
        "tuic")
            # 参数: uuid, password, sni, skip_verify(可选)
            local uuid="$1" password="$2" sni="${3:-$DEFAULT_SNI}" skip_verify="${4:-true}"
            local insecure_param=""
            [ "$skip_verify" = "true" ] && insecure_param="&allow_insecure=1"
            url="tuic://${uuid}:${password}@${link_ip}:${port}?sni=${sni}&alpn=h3&congestion_control=bbr&udp_relay_mode=native${insecure_param}#$(_url_encode "$name")"
            ;;
        "anytls")
            # v2rayN 使用 sing-box 运行 AnyTLS；其 sing-box 出站不会应用链接中的 pcs。
            # 自签证书必须显式传递 insecure=1，与 clash.yaml 的 skip-cert-verify 一致。
            local password="$1" sni="${2:-$DEFAULT_SNI}" skip_verify="$3"
            local insecure_param=""
            [ "$skip_verify" = "true" ] && insecure_param="&insecure=1"
            url="anytls://${password}@${link_ip}:${port}?security=tls&sni=${sni}${insecure_param}&type=tcp#$(_url_encode "$name")"
            ;;
        "any-reality")
            # 参数: password, sni, public_key, short_id
            local password="$1" sni="${2:-$DEFAULT_SNI}" public_key="$3" short_id="$4"
            url="anytls://${password}@${link_ip}:${port}?security=reality&sni=${sni}&fp=chrome&pbk=$(_url_encode "${public_key}")&sid=${short_id}&type=tcp&headerType=none#$(_url_encode "$name")"
            ;;
        "snell")
            # 参数: psk, version
            # Snell 没有通用分享链接 (v2rayN 不支持), 但 snell:// 已被 Surge / 小火箭 /
            # sing-box 1.14+ 接受; Clash 系还得用下面这段 YAML。
            local psk="$1" ver="${2:-5}"
            url="snell://${psk}@${link_ip}:${port}?version=${ver}&reuse=true"
            [ "$ver" = "6" ] && url="${url}&mode=default"
            url="${url}#$(_url_encode "$name")"
            echo -e "${YELLOW}====== [Clash / mihomo 配置片段] ======${NC}"
            echo -e "  - name: \"${name}\""
            echo -e "    type: snell"
            echo -e "    server: ${link_ip}"
            echo -e "    port: ${port}"
            echo -e "    psk: \"${psk}\""
            echo -e "    version: ${ver}"
            [ "$ver" = "6" ] && echo -e "    mode: default"
            echo -e "    udp: true"
            echo -e "    reuse: true"
            echo -e "${YELLOW}======================================${NC}"
            echo -e "${CYAN}[说明] Snell 没有通用分享链接, v2rayN 不支持; Clash 系请复制上面的片段。${NC}"
            ;;
        "shadowsocks")
            # 参数: method, password
            local method="$1" password="$2"
            local userinfo=$(printf '%s' "${method}:${password}" | base64 | tr -d '\n\r ' | tr '+/' '-_' | tr -d '=')
            url="ss://${userinfo}@${link_ip}:${port}#$(_url_encode "$name")"
            ;;
        "shadowsocks-shadowtls")
            # 参数: method, pw, spw, sni
            local method="$1" pw="$2" spw="$3" sni="$4"
            url=""
            echo -e "${YELLOW}====== [客户端配置参考片段 (Clash Meta / Mihomo)] ======${NC}"
            echo -e "  - name: \"${name}\""
            echo -e "    type: ss"
            echo -e "    server: ${link_ip}"
            echo -e "    port: ${port}"
            echo -e "    cipher: ${method}"
            echo -e "    password: ${pw}"
            echo -e "    plugin: shadow-tls"
            echo -e "    plugin-opts:"
            echo -e "      host: ${sni}"
            echo -e "      password: ${spw}"
            echo -e "      version: 3"
            echo -e "${YELLOW}========================================================${NC}"
            echo -e "${CYAN}[提示] ShadowTLS 需要特定的客户端配置。${NC}"
            echo -e "${CYAN}您也可以直接打开本机位于 ${YELLOW}/usr/local/etc/sing-box/clash.yaml${CYAN} 的配置文件，${NC}"
            echo -e "${CYAN}找到对应节点的 YAML 代码块，并复制到您的客户端中使用！${NC}"
            echo -e "${YELLOW}====== [sing-box / NekoBox 客户端配置 (JSON)] ======${NC}"
            echo -e "  {\"type\":\"shadowsocks\",\"tag\":\"ss-shadowtls\",\"server\":\"${link_ip}\",\"server_port\":${port},\"method\":\"${method}\",\"password\":\"${pw}\",\"plugin\":\"shadow-tls\",\"plugin_opts\":\"host=${sni};password=${spw};version=3\"}"
            echo -e "${YELLOW}====================================================${NC}"
            echo -e "${YELLOW}[说明] ShadowTLS 没有标准单行分享链接, 请复制上面的 YAML 或 JSON 配置到客户端。${NC}"
            ;;
        "vless-ws")
            # Argo 专用: uuid, path
            local uuid="$1" ws_path="$2"
            local ed_path=$(_ws_path_with_early_data "$ws_path")
            url="vless://${uuid}@${link_ip}:443?encryption=none&security=tls&type=ws&host=${link_ip}&path=$(_url_encode "$ed_path")&sni=${link_ip}#$(_url_encode "$name")"
            ;;
        "trojan-ws")
            # Argo 专用: password, path
            local password="$1" ws_path="$2"
            local ed_path=$(_ws_path_with_early_data "$ws_path")
            url="trojan://$(_url_encode "${password}")@${link_ip}:443?security=tls&type=ws&host=${link_ip}&path=$(_url_encode "$ed_path")&sni=${link_ip}#$(_url_encode "$name")"
            ;;
        "socks")
            # 参数: username, password
            local username="$1" password="$2"
            echo ""
            _info "节点信息: 服务器: ${link_ip}, 端口: ${port}, 用户名: ${username}, 密码: ${password}"
            ;;
    esac
    
    if [ -n "$url" ]; then
        echo ""
        if [[ "$url" == *pcs=* || "$url" == *insecure=1* ]] && [[ "$type" != "anytls" ]] && [[ "$type" != "hysteria2" ]] && [[ "$type" != "tuic" ]] && [[ "$type" != "vless-reality" ]] && [[ "$type" != "any-reality" ]]; then
            # SX: 只输出直连链接 —— 走 Cloudflare 请用主菜单 [2] 一键套CF (自动完成橙云/证书/回源),
            #     手工拼 "CF优选链接" 容易和 CF-A 的自动配置冲突, 已移除。
            echo -e "${YELLOW}═══════════════ 🔗 分享链接 (直连用, 含证书指纹) ═══════════════${NC}"
            echo -e "${CYAN}${url}${NC}"
            echo -e "${YELLOW}══════════════════════════════════════════════════════════════${NC}"
            echo -e "${CYAN}[提示] 如需走 Cloudflare, 请用主菜单 [2] 一键套CF (自动配置橙域/证书/回源), 不要手工拼 CF 链接。${NC}"
        else
            echo -e "${YELLOW}═══════════════════ 分享链接 ═══════════════════${NC}"
            echo -e "${CYAN}${url}${NC}"
            echo -e "${YELLOW}═════════════════════════════════════════════════${NC}"
        fi
        
        # [持久化] 将生成的链接存入元数据，防止查看时由于动态提取导致的 SNI 丢失
        if [ -n "$tag" ] && [ "$tag" != "null" ]; then
            if [[ "$tag" == argo-* ]]; then
                _atomic_modify_json "$ARGO_METADATA_FILE" '. + {($tag): ((.[$tag] // {}) + {share_link:$url, name:$name})}' \
                    --arg tag "$tag" --arg url "$url" --arg name "$name" || return 1
            else
                _atomic_modify_json "$METADATA_FILE" '
                    . + {($tag): ((.[$tag] // {}) + {
                        share_link:$url,
                        name:$name,
                        owner:"singbox-main",
                        variant:$variant,
                        clientServer:$server,
                        clientPort:(if ($client_port | test("^[0-9]+$")) then ($client_port | tonumber) else null end)
                    } | if has("yaml") then . else .yaml = true end)}
                ' --arg tag "$tag" --arg url "$url" --arg name "$name" --arg variant "$type" --arg server "$metadata_ip" --arg client_port "$port" || return 1
            fi
        fi
    fi
    # SOCKS5 与 ShadowTLS 没有通用的单行分享链接，但同样保存规范化元数据，
    # 使“修改直连节点配置”不需要从 YAML 或备注名称猜测连接地址和具体变种。
    if [ -n "$tag" ] && [ "$tag" != "null" ] && [[ "$tag" != argo-* ]]; then
        _atomic_modify_json "$METADATA_FILE" '
            . + {($tag): ((.[$tag] // {}) + {
                name:$name,
                owner:"singbox-main",
                variant:$variant,
                clientServer:$server,
                clientPort:(if ($client_port | test("^[0-9]+$")) then ($client_port | tonumber) else null end)
            } | if has("yaml") then . else .yaml = true end)}
        ' --arg tag "$tag" --arg name "$name" --arg variant "$type" --arg server "$metadata_ip" --arg client_port "$port" || return 1
    fi
    return 0
}


_show_grpc_cdn_guidance() {
    local domain="$1"
    local port="$2"
    echo ""
    echo -e "${YELLOW}══════════════════ 🔧 VLESS gRPC + Cloudflare 配置提示 ══════════════════${NC}"
    _info "1. ${CYAN}【CF 后台】${NC}将该域名的解析记录开启小黄云 (${ORANGE}Proxied${NC})。"
    _info "2. ${CYAN}【CF 后台】${NC}在 [SSL/TLS] 菜单中，将加密模式设为: ${GREEN}Full (完全)${NC}。"
    _info "3. ${CYAN}【CF 后台】${NC}在 [Network] 菜单中确认 gRPC 已开启。"
    if [ "$port" != "443" ]; then
        _warn "4. 您的服务器监听的是 ${port} 端口。请在 [Rules] -> [Origin Rules] 中配置："
        _warn "   - 主机名 包含 \"${domain}\" -> 重写到端口: ${port}"
    else
        _info "4. 您的服务器已监听 443 端口，无需设置 Origin Rules。"
    fi
    _info "5. ${CYAN}【客户端】${NC}地址可改为优选域名/IP，端口改为 ${GREEN}443${NC}。"
    _info "   (注：SNI 必须保持为您的域名 ${domain}，gRPC serviceName 必须保持一致)"
    echo -e "${YELLOW}══════════════════════════════════════════════════════════════════════${NC}"
}


# SX: 解析端口输入 "内部" 或 "内部:暴露" (兼容全角冒号/逗号与多余空格), 输出 "监听 链接"
_sx_split_port_input() {
    local raw="$1"
    raw="${raw//：/:}"; raw="${raw//，/,}"; raw="${raw//,/ }"; raw="${raw//:/ }"
    raw=$(printf '%s' "$raw" | tr -d '\r' | tr -s ' ' | sed 's/^ *//; s/ *$//')
    [ -z "$raw" ] && return 1
    local -a p=(); read -r -a p <<< "$raw"
    [ "${#p[@]}" -ge 1 ] && [ "${#p[@]}" -le 2 ] || return 1
    local l="${p[0]}" k="${p[1]:-${p[0]}}"
    [[ "$l" =~ ^[0-9]+$ ]] && [[ "$k" =~ ^[0-9]+$ ]] || return 1
    [ "$l" -ge 1 ] && [ "$l" -le 65535 ] || return 1
    [ "$k" -ge 1 ] && [ "$k" -le 65535 ] || return 1
    printf '%s %s' "$l" "$k"
}
# SX: 随机挑一个空闲端口 (30000-50000), TCP 与 UDP 都不占用才返回
_sx_pick_free_port() {
    local tries=0 p
    while [ "$tries" -lt 200 ]; do
        p=$(( $(od -An -tu2 -N2 /dev/urandom | tr -d " ") % 20001 + 30000 ))
        if ! _check_port_conflict "$p" "tcp" && ! _check_port_conflict "$p" "udp"; then
            printf "%s" "$p"; return 0
        fi
        tries=$((tries + 1))
    done
    return 1
}

_add_vless_ws_tls() {
    local camouflage_domain=""
    local port=""
    local link_port=""
    local client_server_addr="${server_ip}"

    if [ "$BATCH_MODE" = "true" ]; then
        [[ -n "$BATCH_IP" ]] && client_server_addr="$BATCH_IP"
        port="$BATCH_PORT"
        camouflage_domain="${BATCH_WS_TLS_DOMAIN:-$BATCH_SNI}"
    else
        _info "--- VLESS (WebSocket+TLS) 设置向导 ---"
        _info "请输入客户端用于“连接”的地址:"
        _info "  - (推荐) 直接回车, 使用VPS的公网 IP: ${server_ip}"
        _info "  - (其他) 您也可以手动输入一个IP或域名"
        read -p "请输入连接地址 (默认: ${server_ip}): " connection_address
        client_server_addr=${connection_address:-$server_ip}
        
        # IPv6 处理
        if [[ "$client_server_addr" == *":"* ]] && [[ "$client_server_addr" != "["* ]]; then
             client_server_addr="[${client_server_addr}]"
        fi

        _info "伪装域名 (SNI): 直接回车用默认 ${DEFAULT_SNI}, 也可输入你自己的域名。"
        _info " (例如: xxx.example.com)"
        read -p "请输入伪装域名 (默认: ${DEFAULT_SNI}; 下一步选「已申请证书」会改用证书域名): " camouflage_domain
        camouflage_domain=${camouflage_domain:-$DEFAULT_SNI}

        while true; do
            if ! read -p "填端口 (内部:暴露, 单填=内外一致, 回车=随机 30000-50000): " _port_raw; then
                _error "输入已结束 (EOF)，已取消创建。"
                return 1
            fi
            if [ -z "$(printf "%s" "$_port_raw" | tr -d "[:space:]")" ]; then
                port=$(_sx_pick_free_port) || { _error "随机分配失败 (200 次均被占用), 请手动指定端口。"; continue; }
                link_port="$port"
                _info "已随机分配统一端口: ${port}"
            else
                if ! _pl=$(_sx_split_port_input "$_port_raw"); then
                    _error "格式不对: 填 端口 或 内部:暴露 (如 443 或 443:31000)。收到: [${_port_raw}]"
                    continue
                fi
                port="${_pl%% *}"; link_port="${_pl#* }"
            fi
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "tcp" && continue
            break
        done
    fi

    # 客户端连接端口默认与监听端口一致 (直连模式)
    local client_port="${link_port:-$port}"

    # --- 步骤 4: 路径 ---
    local ws_path=""
    if [ "$BATCH_MODE" = "true" ]; then
        ws_path="/"$(${SINGBOX_BIN} generate rand --hex 8)
    else
        # SX: 随机自动生成 (等效回车), 不再提问
        input_ws_path=""
        if [ -z "$input_ws_path" ]; then
            ws_path="/"$(${SINGBOX_BIN} generate rand --hex 8)
            _info "已为您生成随机 WebSocket 路径: ${ws_path}"
        else
            ws_path="$input_ws_path"
            [[ ! "$ws_path" == /* ]] && ws_path="/${ws_path}"
        fi
    fi

    # 提前定义 tag，用于证书文件命名
    local tag="vless-ws-in-${port}"
    local cert_path=""
    local key_path=""
    local skip_verify=false

    # --- 步骤 5: 证书 (自签 / 已申请证书二选一) ---
    # SX: 手动节点默认自签 + 链接内 pcs 指纹; 也可直接复用 [6] 申请的 Let's Encrypt 证书。
    _node_cert_choose "$tag" "$camouflage_domain" || return 1
    cert_path="$NODE_CERT_PATH"
    key_path="$NODE_CERT_KEY_PATH"
    camouflage_domain="$NODE_CERT_DOMAIN"
    skip_verify="$NODE_CERT_SKIP_VERIFY"
    # [!] 自定义名称
    local name=""
    if [ "$BATCH_MODE" = "true" ]; then
        name=$(_unique_node_name "VLESS-WS-${link_port:-$port}")
    else
        local default_name="VLESS-WS-${link_port:-$port}"
        custom_name=""  # SX: 节点名自动取默认, 不再询问
        name=$(_unique_node_name "${custom_name:-$default_name}")
    fi

    local uuid=$(${SINGBOX_BIN} generate uuid)
    
    # Inbound (服务器端) 配置
    local inbound_json=$(jq -n \
        --arg t "$tag" \
        --arg p "$port" \
        --arg u "$uuid" \
        --arg cp "$cert_path" \
        --arg kp "$key_path" \
        --arg sn "$camouflage_domain" \
        --arg wsp "$ws_path" \
        '{
            "type": "vless",
            "tag": $t,
            "listen": "::",
            "listen_port": ($p|tonumber),
            "users": [{"uuid": $u, "flow": ""}],
            "tls": {
                "enabled": true,
                "server_name": $sn,
                "certificate_path": $cp,
                "key_path": $kp
            },
            "transport": {
                "type": "ws",
                "path": $wsp
            }
        }')
    _merge_new_inbounds "$inbound_json" || return 1

    # Proxy (客户端) 配置
    local proxy_json=$(jq -n \
            --arg n "$name" \
            --arg s "$client_server_addr" \
            --arg p "$client_port" \
            --arg u "$uuid" \
            --arg sn "$camouflage_domain" \
            --arg wsp "$ws_path" \
            --arg skip_verify_bool "$skip_verify" \
            --arg host_header "$camouflage_domain" \
            '{
                "name": $n,
                "type": "vless",
                "server": $s,
                "port": ($p|tonumber),
                "uuid": $u,
                "encryption": "none",
                "tls": true,
                "udp": true,
                "skip-cert-verify": ($skip_verify_bool == "true"),
                "network": "ws",
                "sni": $sn,
                "ws-opts": {
                    "path": $wsp,
                    "headers": {
                        "Host": $host_header
                    }
                }
            }')
            
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }
    _success "VLESS (WebSocket+TLS) 节点 [${name}] 添加成功!"
    _success "客户端连接地址 (server): ${client_server_addr}"
    _success "客户端连接端口 (port): ${client_port}"
    _success "客户端伪装域名 (sni/Host): ${camouflage_domain}"
    
    # CDN 指引 (仅在非批量模式下详细显示)

    # IPv6 处理用于链接
    local link_ip="$client_server_addr"
    _show_node_link "vless-ws-tls" "$name" "$link_ip" "$client_port" "$tag" "$uuid" "$camouflage_domain" "$ws_path" "$skip_verify" "$cert_path" || return 1
}

_add_vless_grpc_tls() {
    local camouflage_domain=""
    local port=""
    local link_port=""
    local client_server_addr="${server_ip}"

    if [ "$BATCH_MODE" = "true" ]; then
        [[ -n "$BATCH_IP" ]] && client_server_addr="$BATCH_IP"
        port="$BATCH_PORT"
        camouflage_domain="${BATCH_GRPC_TLS_DOMAIN:-$BATCH_SNI}"
    else
        _info "--- VLESS (gRPC+TLS) 设置向导 ---"
        _info "请输入客户端用于“连接”的地址:"
        _info "  - (推荐) 直接回车, 使用VPS的公网 IP: ${server_ip}"
        _info "  - (其他) 您也可以手动输入一个IP或域名"
        read -p "请输入连接地址 (默认: ${server_ip}): " connection_address
        client_server_addr=${connection_address:-$server_ip}

        # IPv6 处理
        if [[ "$client_server_addr" == *":"* ]] && [[ "$client_server_addr" != "["* ]]; then
             client_server_addr="[${client_server_addr}]"
        fi

        _info "伪装域名 (SNI): 直接回车用默认 ${DEFAULT_SNI}, 也可输入你自己的域名。"
        _info " (例如: xxx.example.com)"
        read -p "请输入伪装域名 (默认: ${DEFAULT_SNI}): " camouflage_domain
        camouflage_domain=${camouflage_domain:-$DEFAULT_SNI}

        while true; do
            if ! read -p "填端口 (内部:暴露, 单填=内外一致, 回车=随机 30000-50000): " _port_raw; then
                _error "输入已结束 (EOF)，已取消创建。"
                return 1
            fi
            if [ -z "$(printf "%s" "$_port_raw" | tr -d "[:space:]")" ]; then
                port=$(_sx_pick_free_port) || { _error "随机分配失败 (200 次均被占用), 请手动指定端口。"; continue; }
                link_port="$port"
                _info "已随机分配统一端口: ${port}"
            else
                if ! _pl=$(_sx_split_port_input "$_port_raw"); then
                    _error "格式不对: 填 端口 或 内部:暴露 (如 443 或 443:31000)。收到: [${_port_raw}]"
                    continue
                fi
                port="${_pl%% *}"; link_port="${_pl#* }"
            fi
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "tcp" && continue
            break
        done
    fi

    local client_port="${link_port:-$port}"

    local generated_service_name="grpc-$(${SINGBOX_BIN} generate rand --hex 4)"
    local service_name=""
    if [ "$BATCH_MODE" = "true" ]; then
        service_name="${BATCH_GRPC_SERVICE_NAME:-$generated_service_name}"
    else
        read -p "请输入 gRPC serviceName (回车则随机生成: ${generated_service_name}): " input_service_name
        service_name=${input_service_name:-$generated_service_name}
        service_name=$(echo "$service_name" | xargs)
        [[ -z "$service_name" ]] && _error "gRPC serviceName 不能为空" && return 1
        _info "gRPC serviceName: ${service_name}"
    fi

    local tag="vless-grpc-in-${port}"
    local cert_path=""
    local key_path=""
    local skip_verify=false

    local cert_choice="1"
    if [ "$BATCH_MODE" = "true" ]; then
        cert_choice="1"
    else
        echo ""
        echo "请选择证书类型:"
        echo "  1) 自动生成自签名证书 (默认, 适合直连/跳过验证)"
        echo "  2) 使用已申请证书 (Let's Encrypt, 自动续期)"
        echo "  3) 手动上传证书文件 (acme.sh签发/Cloudflare源证书等)"
        read -p "请选择 [1-3] (默认: 1): " cert_choice
        cert_choice=${cert_choice:-1}
    fi

    if [ "$cert_choice" == "1" ]; then
        cert_path="${SINGBOX_DIR}/${tag}.pem"
        key_path="${SINGBOX_DIR}/${tag}.key"
        _generate_self_signed_cert "$camouflage_domain" "$cert_path" "$key_path" || return 1
        skip_verify=true
        _info "已生成自签名证书，客户端将跳过证书验证。"
    elif [ "$cert_choice" == "2" ]; then
        if ! _cert_managed_select; then
            _error "没有可用的已申请证书，请先到 [1]→[7] 申请证书。"
            return 1
        fi
        cert_path="$_CERT_SEL_CERT"
        key_path="$_CERT_SEL_KEY"
        camouflage_domain="$_CERT_SEL_DOMAIN"
        skip_verify=false
        _success "使用已申请证书: ${camouflage_domain} (到期: $(_cert_not_after "$cert_path"))"
    else
        _info "请输入 ${camouflage_domain} 对应的证书文件路径。"
        _info "  - (推荐) 使用 acme.sh 签发的 fullchain.pem"
        _info "  - (或)   使用 Cloudflare 源服务器证书"
        read -p "请输入证书文件 .pem/.crt 的完整路径: " cert_path
        [[ ! -f "$cert_path" ]] && _error "证书文件不存在: ${cert_path}" && return 1

        read -p "请输入私钥文件 .key 的完整路径: " key_path
        [[ ! -f "$key_path" ]] && _error "私钥文件不存在: ${key_path}" && return 1

        read -p "$(echo -e ${YELLOW}"您是否正在使用 Cloudflare 源服务器证书 (或自签名证书)? (y/N): "${NC})" use_origin_cert
        if [[ "$use_origin_cert" == "y" || "$use_origin_cert" == "Y" ]]; then
            skip_verify=true
            _warning "已启用 'skip-cert-verify: true'。这将跳过证书验证。"
        fi
    fi

    local name=""
    if [ "$BATCH_MODE" = "true" ]; then
        name=$(_unique_node_name "VLESS-gRPC-${link_port:-$port}")
    else
        local default_name="VLESS-gRPC-${link_port:-$port}"
        custom_name=""  # SX: 节点名自动取默认, 不再询问
        name=$(_unique_node_name "${custom_name:-$default_name}")
    fi

    local uuid=$(${SINGBOX_BIN} generate uuid)

    local inbound_json=$(jq -n \
        --arg t "$tag" \
        --arg p "$port" \
        --arg u "$uuid" \
        --arg cp "$cert_path" \
        --arg kp "$key_path" \
        --arg sn "$camouflage_domain" \
        --arg svc "$service_name" \
        '{
            "type": "vless",
            "tag": $t,
            "listen": "::",
            "listen_port": ($p|tonumber),
            "users": [{"uuid": $u, "flow": ""}],
            "tls": {
                "enabled": true,
                "server_name": $sn,
                "alpn": ["h2"],
                "certificate_path": $cp,
                "key_path": $kp
            },
            "transport": {
                "type": "grpc",
                "service_name": $svc
            }
        }')
    _merge_new_inbounds "$inbound_json" || return 1

    local proxy_json=$(jq -n \
            --arg n "$name" \
            --arg s "$client_server_addr" \
            --arg p "$client_port" \
            --arg u "$uuid" \
            --arg sn "$camouflage_domain" \
            --arg svc "$service_name" \
            --arg skip_verify_bool "$skip_verify" \
            '{
                "name": $n,
                "type": "vless",
                "server": $s,
                "port": ($p|tonumber),
                "uuid": $u,
                "encryption": "none",
                "tls": true,
                "udp": true,
                "skip-cert-verify": ($skip_verify_bool == "true"),
                "network": "grpc",
                "servername": $sn,
                "grpc-opts": {
                    "grpc-service-name": $svc
                }
            }')

    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }
    _success "VLESS (gRPC+TLS) 节点 [${name}] 添加成功!"
    _success "客户端连接地址 (server): ${client_server_addr}"
    _success "客户端连接端口 (port): ${client_port}"
    _success "客户端伪装域名 (sni): ${camouflage_domain}"
    _success "gRPC serviceName: ${service_name}"

    [ "$BATCH_MODE" != "true" ] && _show_grpc_cdn_guidance "${camouflage_domain}" "${port}"

    local link_ip="$client_server_addr"
    _show_node_link "vless-grpc-tls" "$name" "$link_ip" "$client_port" "$tag" "$uuid" "$camouflage_domain" "$service_name" "$skip_verify" "$cert_path" || return 1
}

_add_trojan_ws_tls() {
    local camouflage_domain=""
    local port=""
    local link_port=""
    local client_server_addr="${server_ip}"

    if [ "$BATCH_MODE" = "true" ]; then
        [[ -n "$BATCH_IP" ]] && client_server_addr="$BATCH_IP"
        port="$BATCH_PORT"
        camouflage_domain="${BATCH_WS_TLS_DOMAIN:-$BATCH_SNI}"
    else
        _info "--- Trojan (WebSocket+TLS) 设置向导 ---"
        _info "请输入客户端用于“连接”的地址:"
        _info "  - (推荐) 直接回车, 使用VPS的公网 IP: ${server_ip}"
        _info "  - (其他) 您也可以手动输入一个IP或域名"
        read -p "请输入连接地址 (默认: ${server_ip}): " connection_address
        client_server_addr=${connection_address:-$server_ip}
        
        # IPv6 处理
        if [[ "$client_server_addr" == *":"* ]] && [[ "$client_server_addr" != "["* ]]; then
             client_server_addr="[${client_server_addr}]"
        fi

        _info "伪装域名 (SNI): 直接回车用默认 ${DEFAULT_SNI}, 也可输入你自己的域名。"
        read -p "请输入伪装域名 (默认: ${DEFAULT_SNI}; 下一步选「已申请证书」会改用证书域名): " camouflage_domain
        camouflage_domain=${camouflage_domain:-$DEFAULT_SNI}

        while true; do
            if ! read -p "填端口 (内部:暴露, 单填=内外一致, 回车=随机 30000-50000): " _port_raw; then
                _error "输入已结束 (EOF)，已取消创建。"
                return 1
            fi
            if [ -z "$(printf "%s" "$_port_raw" | tr -d "[:space:]")" ]; then
                port=$(_sx_pick_free_port) || { _error "随机分配失败 (200 次均被占用), 请手动指定端口。"; continue; }
                link_port="$port"
                _info "已随机分配统一端口: ${port}"
            else
                if ! _pl=$(_sx_split_port_input "$_port_raw"); then
                    _error "格式不对: 填 端口 或 内部:暴露 (如 443 或 443:31000)。收到: [${_port_raw}]"
                    continue
                fi
                port="${_pl%% *}"; link_port="${_pl#* }"
            fi
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "tcp" && continue
            break
        done
    fi

    # 客户端连接端口默认与监听端口一致 (直连模式)
    local client_port="${link_port:-$port}"

    # --- 步骤 4: 路径 ---
    local ws_path=""
    if [ "$BATCH_MODE" = "true" ]; then
        ws_path="/"$(${SINGBOX_BIN} generate rand --hex 8)
    else
        # SX: 随机自动生成 (等效回车), 不再提问
        input_ws_path=""
        if [ -z "$input_ws_path" ]; then
            ws_path="/"$(${SINGBOX_BIN} generate rand --hex 8)
            _info "已为您生成随机 WebSocket 路径: ${ws_path}"
        else
            ws_path="$input_ws_path"
            [[ ! "$ws_path" == /* ]] && ws_path="/${ws_path}"
        fi
    fi

    # 提前定义 tag，用于证书文件命名
    local tag="trojan-ws-in-${port}"
    local cert_path=""
    local key_path=""
    local skip_verify=false

    # --- 步骤 5: 证书 (自签 / 已申请证书二选一) ---
    # SX: 手动节点默认自签 + 链接内 pcs 指纹; 也可直接复用 [6] 申请的 Let's Encrypt 证书。
    _node_cert_choose "$tag" "$camouflage_domain" || return 1
    cert_path="$NODE_CERT_PATH"
    key_path="$NODE_CERT_KEY_PATH"
    camouflage_domain="$NODE_CERT_DOMAIN"
    skip_verify="$NODE_CERT_SKIP_VERIFY"
    # [!] Trojan: 使用密码
    local password=""
    if [ "$BATCH_MODE" = "true" ]; then
        password=$(${SINGBOX_BIN} generate rand --hex 16)
    else
        # SX: 随机自动生成 (等效回车), 不再提问
        input_pw=""
        if [ -z "$input_pw" ]; then
            password=$(${SINGBOX_BIN} generate rand --hex 16)
            _info "已为您生成随机密码: ${password}"
        else
            password="$input_pw"
        fi
    fi

    # [!] 自定义名称
    local name=""
    if [ "$BATCH_MODE" = "true" ]; then
        name=$(_unique_node_name "Trojan-WS-${link_port:-$port}")
    else
        local default_name="Trojan-WS-${link_port:-$port}"
        custom_name=""  # SX: 节点名自动取默认, 不再询问
        name=$(_unique_node_name "${custom_name:-$default_name}")
    fi

    # Inbound (服务器端) 配置
    local inbound_json=$(jq -n \
        --arg t "$tag" \
        --arg p "$port" \
        --arg pw "$password" \
        --arg cp "$cert_path" \
        --arg kp "$key_path" \
        --arg sn "$camouflage_domain" \
        --arg wsp "$ws_path" \
        '{
            "type": "trojan",
            "tag": $t,
            "listen": "::",
            "listen_port": ($p|tonumber),
            "users": [{"password": $pw}],
            "tls": {
                "enabled": true,
                "server_name": $sn,
                "certificate_path": $cp,
                "key_path": $kp
            },
            "transport": {
                "type": "ws",
                "path": $wsp
            }
        }')
    _merge_new_inbounds "$inbound_json" || return 1

    # Proxy (客户端) 配置
    local proxy_json=$(jq -n \
            --arg n "$name" \
            --arg s "$client_server_addr" \
            --arg p "$client_port" \
            --arg pw "$password" \
            --arg sn "$camouflage_domain" \
            --arg wsp "$ws_path" \
            --arg skip_verify_bool "$skip_verify" \
            --arg host_header "$camouflage_domain" \
            '{
                "name": $n,
                "type": "trojan",
                "server": $s,
                "port": ($p|tonumber),
                "password": $pw,
                "udp": true,
                "skip-cert-verify": ($skip_verify_bool == "true"),
                "network": "ws",
                "sni": $sn,
                "ws-opts": {
                    "path": $wsp,
                    "headers": {
                        "Host": $host_header
                    }
                }
            }')
            
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }
    _success "Trojan (WebSocket+TLS) 节点 [${name}] 添加成功!"
    _success "客户端连接地址 (server): ${client_server_addr}"
    _success "客户端连接端口 (port): ${client_port}"
    _success "客户端伪装域名 (sni/Host): ${camouflage_domain}"
    
    # CDN 指引 (仅在非批量模式下详细显示)

    # IPv6 处理用于链接
    local link_ip="$client_server_addr"
    _show_node_link "trojan-ws-tls" "$name" "$link_ip" "$client_port" "$tag" "$password" "$camouflage_domain" "$ws_path" "$skip_verify" "$cert_path" || return 1
}

_create_anytls_tls_node() {
    local node_ip="$1"
    local port="$2"
    local server_name="$3"
    local password="$4"
    local name="$5"
    # SX: 第 6 参 = 对外(链接)端口; 内部:暴露 写法时监听内部口, 链接用暴露口
    local link_port="${6:-$2}"

    # --- 步骤 4: 证书 (自签 / 已申请证书二选一) ---
    # SX: 默认自签 + 链接内 pcs 指纹; 也可直接复用 [6] 申请的 Let's Encrypt 证书。
    local tag="anytls-in-${port}"
    _node_cert_choose "$tag" "$server_name" || return 1
    local cert_path="$NODE_CERT_PATH"
    local key_path="$NODE_CERT_KEY_PATH"
    local skip_verify="$NODE_CERT_SKIP_VERIFY"
    server_name="$NODE_CERT_DOMAIN"
    # IPv6 处理
    local yaml_ip="$node_ip"
    local link_ip="$node_ip"
    [[ "$node_ip" == *":"* ]] && link_ip="[$node_ip]"
    
    # --- 生成 Inbound 配置 (包含 padding_scheme) ---
    # padding_scheme 是 AnyTLS 的核心功能，用于流量填充对抗检测
    local inbound_json=$(jq -n \
        --arg t "$tag" \
        --arg p "$port" \
        --arg pw "$password" \
        --arg sn "$server_name" \
        --arg cp "$cert_path" \
        --arg kp "$key_path" \
        '{
            "type": "anytls",
            "tag": $t,
            "listen": "::",
            "listen_port": ($p|tonumber),
            "users": [{"name": "default", "password": $pw}],
            "padding_scheme": [
                "stop=2",
                "0=100-200",
                "1=100-200"
            ],
            "tls": {
                "enabled": true,
                "alpn": ["http/1.1"],
                "certificate_path": $cp,
                "key_path": $kp
            }
        }')
    
    _merge_new_inbounds "$inbound_json" || return 1
    
    # --- 生成 Clash YAML 配置 ---
    # 根据用户提供的格式：包含 client-fingerprint, udp, alpn
    local proxy_json=$(jq -n \
        --arg n "$name" \
        --arg s "$yaml_ip" \
        --arg p "$link_port" \
        --arg pw "$password" \
        --arg sn "$server_name" \
        --arg skip_verify_bool "$skip_verify" \
        '{
            "name": $n,
            "type": "anytls",
            "server": $s,
            "port": ($p|tonumber),
            "password": $pw,
            "client-fingerprint": "chrome",
            "udp": true,
            "idle-session-check-interval": 30,
            "idle-session-timeout": 30,
            "min-idle-session": 0,
            "sni": $sn,
            "alpn": ["h2", "http/1.1"],
            "skip-cert-verify": ($skip_verify_bool == "true")
        }')
    
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }
    
    # --- 保存元数据 ---
    local meta_json
    meta_json=$(jq -n --arg n "$name" --arg sn "$server_name" '{name:$n, server_name:$sn, yaml:true}')
    _atomic_modify_json "$METADATA_FILE" '. + {($tag): $meta}' --arg tag "$tag" --argjson meta "$meta_json" || return 1
    
    # _show_node_link 负责输出并保存最终分享链接。
    _success "AnyTLS 节点 [${name}] 添加成功!"
    _show_node_link "anytls" "$name" "$link_ip" "$link_port" "$tag" "$password" "$server_name" "$skip_verify" "$cert_path" || return 1
}

_create_anyreality_node() {
    local node_ip="$1"
    local port="$2"
    local server_name="$3"
    local password="$4"
    local name="$5"
    local link_port="${6:-$2}"
    local tag="any-reality-in-${port}"

    local keypair private_key public_key short_id
    keypair=$(${SINGBOX_BIN} generate reality-keypair)
    private_key=$(echo "$keypair" | awk '/PrivateKey/ {print $2}')
    public_key=$(echo "$keypair" | awk '/PublicKey/ {print $2}')
    short_id=$(${SINGBOX_BIN} generate rand --hex 8)

    if [ -z "$password" ] || [ -z "$private_key" ] || [ -z "$public_key" ] || [ -z "$short_id" ]; then
        _error "Any-Reality 凭据生成失败 (密码/密钥对/Short ID 为空)，已中止。"
        return 1
    fi
    local inbound_json=$(jq -n \
        --arg t "$tag" \
        --arg p "$port" \
        --arg pw "$password" \
        --arg sn "$server_name" \
        --arg pk "$private_key" \
        --arg sid "$short_id" \
        '{
            "type": "anytls",
            "tag": $t,
            "listen": "::",
            "listen_port": ($p|tonumber),
            "users": [{"name": "default", "password": $pw}],
            "padding_scheme": [],
            "tls": {
                "enabled": true,
                "server_name": $sn,
                "reality": {
                    "enabled": true,
                    "handshake": {
                        "server": $sn,
                        "server_port": 443
                    },
                    "private_key": $pk,
                    "short_id": [$sid]
                }
            }
        }')

    _merge_new_inbounds "$inbound_json" || return 1

    local link_ip="$node_ip"
    [[ "$node_ip" == *":"* ]] && link_ip="[$node_ip]"

    local share_link="anytls://${password}@${link_ip}:${link_port}?security=reality&sni=${server_name}&fp=chrome&pbk=$(_url_encode "$public_key")&sid=${short_id}&type=tcp&headerType=none#$(_url_encode "$name")"
    local meta_json
    meta_json=$(jq -n \
        --arg type "any-reality" \
        --arg sn "$server_name" \
        --arg pub "$public_key" \
        --arg sid "$short_id" \
        --arg link "$share_link" \
        --arg n "$name" \
        '{type:$type, name:$n, server_name:$sn, publicKey:$pub, shortId:$sid, share_link:$link, yaml:false}')
    _atomic_modify_json "$METADATA_FILE" '. + {($tag): $meta}' --arg tag "$tag" --argjson meta "$meta_json" || return 1

    _success "Any-Reality 节点 [${name}] 添加成功!"
    _warning "Any-Reality 为 AnyTLS + Reality，Mihomo/Clash 不支持，已跳过写入 clash.yaml。"
    _show_node_link "any-reality" "$name" "$link_ip" "$link_port" "$tag" "$password" "$server_name" "$public_key" "$short_id" || return 1
}

_add_anytls() {
    local node_ip="${server_ip}"
    [[ "$BATCH_MODE" == "true" && -n "$BATCH_IP" ]] && node_ip="$BATCH_IP"
    local port=""
    local link_port=""
    local server_name="$DEFAULT_SNI"
    local mode_choice="1"

    if [ "$BATCH_MODE" = "true" ]; then
        port="$BATCH_PORT"
        server_name="${BATCH_SNI:-$DEFAULT_SNI}"
        mode_choice="${BATCH_ANYTLS_MODE:-1}"
    else
        _info "--- 添加 AnyTLS / Any-Reality 节点 ---"
        echo "请选择节点协议:"
        echo "  1) Any-Reality   ← 默认, 推荐 (抗 TLS-in-TLS 指纹, 免证书)"
        echo "  2) AnyTLS (自签证书 / 已申请证书)"
        echo "     两个都要就建两次, 端口可各自指定"
        read -p "请选择 [1-2] (默认: 1=Any-Reality): " _mode_sel
        _mode_sel=${_mode_sel:-1}
        # SX: 去掉「同时创建」—— 它固定占用 port+1, NAT 场景第二个节点常连不通,
        #     且两个节点共用同一 SNI/密码, 收益有限; 分两次建端口还能各自选
        case "$_mode_sel" in
            1) mode_choice=2 ;;      # Any-Reality
            2) mode_choice=1 ;;      # AnyTLS
            *) _error "无效选择"; return 1 ;;
        esac

        read -p "请输入服务器IP地址 (默认: ${server_ip}): " custom_ip
        node_ip=${custom_ip:-$server_ip}
        while true; do
            link_port=""
            if ! read -p "填端口 (内部:暴露, 单填=内外一致, 回车=随机 30000-50000): " _port_raw; then
                _error "输入已结束 (EOF)，已取消创建。"
                return 1
            fi
            if [ -z "$(printf "%s" "$_port_raw" | tr -d "[:space:]")" ]; then
                port=$(_sx_pick_free_port) || { _error "随机分配失败 (200 次均被占用), 请手动指定端口。"; continue; }
                link_port="$port"
                _info "已随机分配统一端口: ${port}"
            else
                if ! _pl=$(_sx_split_port_input "$_port_raw"); then
                    _error "格式不对: 填 端口 或 内部:暴露 (如 443 或 443:31000)。收到: [${_port_raw}]"
                    continue
                fi
                port="${_pl%% *}"; link_port="${_pl#* }"
            fi
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "tcp" && continue
            break
        done
        read -p "请输入伪装域名/SNI (默认: ${DEFAULT_SNI}): " camouflage_domain
        server_name=${camouflage_domain:-"$DEFAULT_SNI"}
    fi

    local password=""
    if [ "$BATCH_MODE" = "true" ]; then
        password=$(${SINGBOX_BIN} generate uuid)
    else
        # SX: 随机自动生成 (等效回车), 不再提问
        input_pw=""
        password=${input_pw:-$(${SINGBOX_BIN} generate uuid)}
    fi

    local client_port="${link_port:-$port}"
    local created=false
    case "$mode_choice" in
        1)
            local name
            if [ "$BATCH_MODE" = "true" ]; then
                name=$(_unique_node_name "AnyTLS-${link_port:-$port}")
            else
                local default_name="AnyTLS-${link_port:-$port}"
                custom_name=""  # SX: 节点名自动取默认, 不再询问
                name=$(_unique_node_name "${custom_name:-$default_name}")
            fi
            _create_anytls_tls_node "$node_ip" "$port" "$server_name" "$password" "$name" "$client_port" || return 1
            created=true
            ;;
        2)
            local name
            if [ "$BATCH_MODE" = "true" ]; then
                name=$(_unique_node_name "Any-Reality-${link_port:-$port}")
            else
                local default_name="Any-Reality-${link_port:-$port}"
                custom_name=""  # SX: 节点名自动取默认, 不再询问
                name=$(_unique_node_name "${custom_name:-$default_name}")
            fi
            _create_anyreality_node "$node_ip" "$port" "$server_name" "$password" "$name" "$client_port" || return 1
            created=true
            ;;
    esac

    [ "$created" = true ]
}

_add_vless_reality() {
    _resolve_server_ip   # SX: 偏好可能在本次会话被改过, 每次比对后按新偏好重解析
    local node_ip="${server_ip}"
    [[ "$BATCH_MODE" == "true" && -n "$BATCH_IP" ]] && node_ip="$BATCH_IP"
    local server_name="$DEFAULT_SNI"
    local port=""
    local link_port=""
    local name=""

    if [ "$BATCH_MODE" = "true" ]; then
        port="$BATCH_PORT"
        # 批量模式变量预加载，增加多层保底，防止变量泄露
        server_name=$(echo "${BATCH_SNI}" | xargs)
        [[ -z "$server_name" ]] && server_name="$DEFAULT_SNI"
        name=$(_unique_node_name "VLESS-TCP-REALITY-VISION-${link_port:-$port}")
        # 批量模式下如果不显式指定，可能丢失 IP，此处进行双重保险
        [ -z "$node_ip" ] && node_ip="$server_ip"
    else
        read -p "请输入服务器IP地址 (默认: ${server_ip}): " custom_ip
        node_ip=${custom_ip:-$server_ip}
        read -p "请输入伪装域名 (默认: ${DEFAULT_SNI}): " camouflage_domain
        server_name=${camouflage_domain:-"$DEFAULT_SNI"}
        while true; do
            if ! read -p "填端口 (内部:暴露, 单填=内外一致, 回车=随机 30000-50000): " _port_raw; then
                _error "输入已结束 (EOF)，已取消创建。"
                return 1
            fi
            if [ -z "$(printf "%s" "$_port_raw" | tr -d "[:space:]")" ]; then
                port=$(_sx_pick_free_port) || { _error "随机分配失败 (200 次均被占用), 请手动指定端口。"; continue; }
                link_port="$port"
                _info "已随机分配统一端口: ${port}"
            else
                if ! _pl=$(_sx_split_port_input "$_port_raw"); then
                    _error "格式不对: 填 端口 或 内部:暴露 (如 443 或 443:31000)。收到: [${_port_raw}]"
                    continue
                fi
                port="${_pl%% *}"; link_port="${_pl#* }"
            fi
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "tcp" && continue
            break
        done
        local default_name="VLESS-TCP-REALITY-VISION-${link_port:-$port}"
        custom_name=""  # SX: 节点名自动取默认, 不再询问
        name=$(_unique_node_name "${custom_name:-$default_name}")
    fi

    local uuid=$(${SINGBOX_BIN} generate uuid)
    local keypair=$(${SINGBOX_BIN} generate reality-keypair)
    local private_key=$(echo "$keypair" | awk '/PrivateKey/ {print $2}')
    local public_key=$(echo "$keypair" | awk '/PublicKey/ {print $2}')
    local short_id=$(${SINGBOX_BIN} generate rand --hex 8)
    if [ -z "$uuid" ] || [ -z "$private_key" ] || [ -z "$public_key" ] || [ -z "$short_id" ]; then
        _error "Reality 凭据生成失败 (UUID/密钥对/Short ID 为空)，已中止。"
        return 1
    fi
    local tag="vless-in-${port}"
    # 三合一/批量: 链接(暴露)端口可与内部监听端口分离 (NAT 场景)
    local client_port="${link_port:-$port}"
    [ "$BATCH_MODE" = "true" ] && [ -n "$BATCH_LINK_PORT" ] && client_port="$BATCH_LINK_PORT"
    # IPv6处理：YAML用原始IP，链接用带[]的IP
    local yaml_ip="$node_ip"
    local link_ip="$node_ip"; [[ "$node_ip" == *":"* ]] && link_ip="[$node_ip]"
    
    local inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg u "$uuid" --arg sn "$server_name" --arg pk "$private_key" --arg sid "$short_id" \
        '{"type":"vless","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"uuid":$u,"flow":"xtls-rprx-vision"}],"tls":{"enabled":true,"server_name":$sn,"reality":{"enabled":true,"handshake":{"server":$sn,"server_port":443},"private_key":$pk,"short_id":[$sid]}}}')
    _merge_new_inbounds "$inbound_json" || return 1
    _atomic_modify_json "$METADATA_FILE" '. + {($tag): {publicKey: $public, shortId: $sid}}' --arg tag "$tag" --arg public "$public_key" --arg sid "$short_id" || return 1
    
    local proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$client_port" --arg u "$uuid" --arg sn "$server_name" --arg pbk "$public_key" --arg sid "$short_id" \
        '{"name":$n,"type":"vless","server":$s,"port":($p|tonumber),"uuid":$u,"tls":true,"network":"tcp","flow":"xtls-rprx-vision","servername":$sn,"client-fingerprint":"chrome","reality-opts":{"public-key":$pbk,"short-id":$sid}}')
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }
    _success "VLESS + TCP + Reality + Vision 节点 [${name}] 添加成功!"
    _show_node_link "vless-reality" "$name" "$link_ip" "$client_port" "$tag" "$uuid" "$server_name" "$public_key" "$short_id" || return 1
}

_add_vless_tcp() {
    local node_ip="${server_ip}"
    [[ "$BATCH_MODE" == "true" && -n "$BATCH_IP" ]] && node_ip="$BATCH_IP"
    local port=""
    if [ "$BATCH_MODE" = "true" ]; then
        port="$BATCH_PORT"
        if [ -z "$port" ]; then
            _error "批量创建错误: BATCH_PORT 为空，跳过 VLESS (TCP) 安装。"
            return 1
        fi
    else
        read -p "请输入服务器IP地址 (默认: ${server_ip}): " custom_ip
        node_ip=${custom_ip:-$server_ip}
        while true; do
            if ! read -p "请输入监听端口: " port; then
                _error "输入已结束 (EOF)，已取消创建。"
                return 1
            fi
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "tcp" && continue
            break
        done
    fi
    # [!] 自定义名称 (批量模式下自动分配)
    local default_name="VLESS-TCP-${port}"
    local name=""
    if [ "$BATCH_MODE" = "true" ]; then
        name=$(_unique_node_name "VLESS-TCP-${port}")
    else
        custom_name=""  # SX: 节点名自动取默认, 不再询问
        name=$(_unique_node_name "${custom_name:-$default_name}")
    fi

    local uuid=$(${SINGBOX_BIN} generate uuid)
    local tag="vless-tcp-in-${port}"
    # IPv6处理：YAML用原始IP，链接用带[]的IP
    local yaml_ip="$node_ip"
    local link_ip="$node_ip"; [[ "$node_ip" == *":"* ]] && link_ip="[$node_ip]"
    
    local inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg u "$uuid" \
        '{"type":"vless","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"uuid":$u,"flow":""}],"tls":{"enabled":false}}')
    _merge_new_inbounds "$inbound_json" || return 1
    
    local proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$port" --arg u "$uuid" \
        '{"name":$n,"type":"vless","server":$s,"port":($p|tonumber),"uuid":$u,"tls":false,"network":"tcp"}')
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }
    _success "VLESS (TCP) 节点 [${name}] 添加成功!"
    _show_node_link "vless-tcp" "$name" "$link_ip" "$port" "$tag" "$uuid" || return 1
}

_add_hysteria2() {
    _resolve_server_ip   # SX: 偏好可能在本次会话被改过, 每次比对后按新偏好重解析
    local node_ip="${server_ip}"
    [[ "$BATCH_MODE" == "true" && -n "$BATCH_IP" ]] && node_ip="$BATCH_IP"
    local port=""
    local link_port=""
    local server_name="$DEFAULT_SNI"
    local obfs_password=""
    local port_hopping=""
    local use_multiport="false"

    if [ "$BATCH_MODE" = "true" ]; then
        port="$BATCH_PORT"
        if [ -z "$port" ]; then
            _error "批量创建错误: BATCH_PORT 为空，跳过 Hysteria2 安装。"
            return 1
        fi
        server_name="$BATCH_SNI"
        # 批量模式 double check
        [ -z "$node_ip" ] && node_ip="$server_ip"
        [ "$BATCH_HY2_OBFS" != "none" ] && obfs_password=$(${SINGBOX_BIN} generate rand --hex 16)
        port_hopping="$BATCH_HY2_HOP"
        if [ -n "$port_hopping" ]; then
            local port_range_start=$(echo $port_hopping | cut -d'-' -f1)
            local port_range_end=$(echo $port_hopping | cut -d'-' -f2)
            if [ "$port_range_start" -lt 1 ] || [ "$port_range_end" -gt 65535 ] || [ "$port_range_start" -gt "$port_range_end" ]; then
                _error "批量创建错误: HY2 端口跳跃范围 ${port_hopping} 无效。"
                return 1
            fi
            local pf_conflict
            pf_conflict=$(_find_pf_udp_conflict_in_range "$port_range_start" "$port_range_end")
            if [ -n "$pf_conflict" ]; then
                local c_port c_name c_net c_target
                IFS=$'\t' read -r c_port c_name c_net c_target <<< "$pf_conflict"
                _error "批量创建错误: HY2 端口跳跃范围 ${port_hopping} 覆盖已有 ${c_net} 端口转发入口 ${c_port}（${c_name} -> ${c_target}）。"
                return 1
            fi
            local hop_conflict
            hop_conflict=$(_find_udp_hop_conflict_in_range "$port_range_start" "$port_range_end" "hy2-in-${port}")
            if [ -n "$hop_conflict" ]; then
                local c_tag c_name c_range c_mode
                IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
                _error "批量创建错误: HY2 端口跳跃范围 ${port_hopping} 与已有跳跃范围 ${c_range} 重叠。"
                _error "冲突节点: ${c_name} (${c_tag}, ${c_mode})。"
                return 1
            fi
            use_multiport="true"
        fi
    else
        read -p "请输入服务器IP地址 (默认: ${server_ip}): " custom_ip
        node_ip=${custom_ip:-$server_ip}
        while true; do
            if ! read -p "填端口 (内部:暴露, 单填=内外一致, 回车=随机 30000-50000): " _port_raw; then
                _error "输入已结束 (EOF)，已取消创建。"
                return 1
            fi
            if [ -z "$(printf "%s" "$_port_raw" | tr -d "[:space:]")" ]; then
                port=$(_sx_pick_free_port) || { _error "随机分配失败 (200 次均被占用), 请手动指定端口。"; continue; }
                link_port="$port"
                _info "已随机分配统一端口: ${port}"
            else
                if ! _pl=$(_sx_split_port_input "$_port_raw"); then
                    _error "格式不对: 填 端口 或 内部:暴露 (如 443 或 443:31000)。收到: [${_port_raw}]"
                    continue
                fi
                port="${_pl%% *}"; link_port="${_pl#* }"
            fi
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "udp" && continue
            break
        done
        read -p "请输入伪装域名 (默认: ${DEFAULT_SNI}; 下一步选「已申请证书」会改用证书域名): " camouflage_domain
        server_name=${camouflage_domain:-"$DEFAULT_SNI"}
    fi

    local tag="hy2-in-${port}"
    _node_cert_choose "$tag" "$server_name" || return 1
    local cert_path="$NODE_CERT_PATH"
    local key_path="$NODE_CERT_KEY_PATH"
    local skip_verify="$NODE_CERT_SKIP_VERIFY"
    server_name="$NODE_CERT_DOMAIN"

    local password=""
    if [ "$BATCH_MODE" = "true" ]; then
        password=$(${SINGBOX_BIN} generate rand --hex 16)
    else
        read -p "请输入密码 (默认随机): " password; password=${password:-$(${SINGBOX_BIN} generate rand --hex 16)}
        read -p "是否开启 QUIC 流量混淆 (salamander)? (y/N): " h_choice
        if [[ "$h_choice" == "y" ]]; then
            obfs_password=$(${SINGBOX_BIN} generate rand --hex 16)
        fi
        read -p "是否开启端口跳跃? (y/N): " hop_choice
        if [[ "$hop_choice" == "y" ]]; then
            read -p "请输入端口范围 (如 20000-30000): " port_range
            if [[ "$port_range" =~ ^([0-9]+)-([0-9]+)$ ]]; then
                port_range_start="${BASH_REMATCH[1]}"
                port_range_end="${BASH_REMATCH[2]}"
                if [ "$port_range_start" -lt 1 ] || [ "$port_range_end" -gt 65535 ] || [ "$port_range_start" -gt "$port_range_end" ]; then
                    _error "端口跳跃范围无效。"
                    return 1
                fi
                local pf_conflict
                pf_conflict=$(_find_pf_udp_conflict_in_range "$port_range_start" "$port_range_end")
                if [ -n "$pf_conflict" ]; then
                    local c_port c_name c_net c_target
                    IFS=$'\t' read -r c_port c_name c_net c_target <<< "$pf_conflict"
                    _error "端口跳跃范围 ${port_range} 覆盖了已有 ${c_net} 端口转发入口 ${c_port}（${c_name} -> ${c_target}）。"
                    _error "请调整跳跃范围或先删除/修改该端口转发规则。"
                    return 1
                fi
                local hop_conflict
                hop_conflict=$(_find_udp_hop_conflict_in_range "$port_range_start" "$port_range_end" "$tag")
                if [ -n "$hop_conflict" ]; then
                    local c_tag c_name c_range c_mode
                    IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
                    _error "端口跳跃范围 ${port_range} 与已有跳跃范围 ${c_range} 重叠。"
                    _error "冲突节点: ${c_name} (${c_tag}, ${c_mode})。请调整跳跃范围。"
                    return 1
                fi
                port_hopping="$port_range"
                use_multiport="true"
            fi
        fi
    fi
    
    # [!] 自定义名称
    local name=""
    if [ "$BATCH_MODE" = "true" ]; then
        name=$(_unique_node_name "Hysteria2-${link_port:-$port}")
    else
        local default_name="Hysteria2-${link_port:-$port}"
        custom_name=""  # SX: 节点名自动取默认, 不再询问
        name=$(_unique_node_name "${custom_name:-$default_name}")
    fi
    
    local yaml_ip="$node_ip"
    local link_ip="$node_ip"; [[ "$node_ip" == *":"* ]] && link_ip="[$node_ip]"

    local up="${up_speed:-100}"
    local down="${down_speed:-100}"
    # 三合一/批量: 链接(暴露)端口可与内部监听端口分离 (NAT 场景)
    local client_port="${link_port:-$port}"
    [ "$BATCH_MODE" = "true" ] && [ -n "$BATCH_LINK_PORT" ] && client_port="$BATCH_LINK_PORT"

    local inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg pw "$password" --arg op "$obfs_password" --arg cert "$cert_path" --arg key "$key_path" \
        '{"type":"hysteria2","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"password":$pw}],"tls":{"enabled":true,"alpn":["h3"],"certificate_path":$cert,"key_path":$key}} | if $op != "" then .obfs={"type":"salamander","password":$op} else . end')
    _merge_new_inbounds "$inbound_json" || return 1

    # [!] 多端口监听模式逻辑：优先使用 nftables，失败则降级到 JSON Inbound (带数量保护)
    local port_hopping_mode=""
    if [ "$use_multiport" == "true" ] && [ -n "$port_hopping" ]; then
        if _nft_apply_redirect_rule add "$port_range_start" "$port_range_end" "$port" "singboxlite-hy2-hop-${tag}"; then
            if ! _save_nftables_rules; then
                _error "端口跳跃 nftables 规则持久化失败。"
                return 1
            fi
            port_hopping_mode="nftables"
            _success "已启动底层 nftables 高效 UDP 端口跳跃范围映射: ${port_hopping} -> ${port}"
        fi

        if [ "$port_hopping_mode" != "nftables" ]; then
            _warn "发现防火墙受限 (无 nftables redirect 写权限)，准备降级至 Sing-box 原生多实例监听方案..."
            local hop_count=$((port_range_end - port_range_start + 1))
            if [ "$hop_count" -le 1000 ]; then
                _info "正在生成原生大量监听配置块 (${port_range_start}-${port_range_end})..."
                local batch_array="[]"
                local skipped=0
                for ((p=port_range_start; p<=port_range_end; p++)); do
                    if [ "$p" -eq "$port" ]; then continue; fi
                    if _check_port_conflict "$p" "udp" "true"; then ((skipped++)); continue; fi
                    local hop_tag="${tag}-hop-${p}"
                    batch_array=$(echo "$batch_array" | jq --arg t "$hop_tag" --arg p "$p" --arg pw "$password" --arg cert "$cert_path" --arg key "$key_path" --arg op "$obfs_password" \
                        '. += [{"type":"hysteria2","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"password":$pw}],"tls":{"enabled":true,"alpn":["h3"],"certificate_path":$cert,"key_path":$key}} | if $op != "" then .obfs={"type":"salamander","password":$op} else . end]')
                done
                _merge_new_inbounds "$batch_array" || return 1
                local added_count=$(echo "$batch_array" | jq 'length')
                port_hopping_mode="native"
                _success "安全降级成功：已硬编码 ${added_count} 个原生辅助监听节点 (跳过 ${skipped} 个冲突端口)。"
            else
                _error "降级失败：目标跳跃端口数量 (${hop_count}) 超出低配原生环境的内存承载安全阈值 (1000)！"
                _warn "鉴于当前系统容器不支持内核级 nftables 重定向，且端口数量超配，已自动取消该节点的跳跃设定。"
                port_hopping=""
                port_hopping_mode=""
            fi
        fi
    fi
    
    # 保存元数据（包含端口跳跃信息）
    local meta_json=$(jq -n --arg up "$up" --arg down "$down" --arg op "$obfs_password" --arg hop "$port_hopping" --arg hop_mode "$port_hopping_mode" \
        '{ "up": $up, "down": $down } | if $op != "" then .obfsPassword = $op else . end | if $hop != "" then .portHopping = $hop else . end | if $hop_mode != "" then .portHoppingMode = $hop_mode else . end')
    _atomic_modify_json "$METADATA_FILE" '. + {($tag): $meta}' --arg tag "$tag" --argjson meta "$meta_json" || return 1

    # Clash 配置中的端口（如果有端口跳跃，使用范围格式）
    local clash_ports="$client_port"
    if [ -n "$port_hopping" ]; then
        clash_ports="$port_hopping"
    fi
    
    local proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$client_port" --arg ports "$clash_ports" --arg pw "$password" --arg sn "$server_name" --arg up "$up" --arg down "$down" --arg op "$obfs_password" --arg hop "$port_hopping" --arg sv "$skip_verify" \
        '{
            "name": $n,
            "type": "hysteria2",
            "server": $s,
            "port": ($p|tonumber),
            "password": $pw,
            "sni": $sn,
            "skip-cert-verify": ($sv == "true"),
            "alpn": ["h3"],
            "up": ($up|tonumber),
            "down": ($down|tonumber)
        } | if $op != "" then .obfs = "salamander" | .["obfs-password"] = $op else . end | if $hop != "" then .ports = $hop else . end')
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }
    
    _success "Hysteria2 节点 [${name}] 添加成功!"
    
    # 显示端口跳跃信息
    if [ -n "$port_hopping" ]; then
        _info "端口跳跃范围: ${port_hopping}"
    fi
    
    _show_node_link "hysteria2" "$name" "$link_ip" "$client_port" "$tag" "$password" "$server_name" "$obfs_password" "$port_hopping" "$skip_verify" || return 1
}

_add_tuic() {
    local node_ip="${server_ip}"
    [[ "$BATCH_MODE" == "true" && -n "$BATCH_IP" ]] && node_ip="$BATCH_IP"
    local port=""
    local link_port=""
    local server_name="$DEFAULT_SNI"

    if [ "$BATCH_MODE" = "true" ]; then
        port="$BATCH_PORT"
        server_name="${BATCH_SNI:-$DEFAULT_SNI}"
    else
        read -p "请输入服务器IP地址 (默认: ${server_ip}): " custom_ip
        node_ip=${custom_ip:-$server_ip}
        while true; do
            link_port=""
            if ! read -p "填端口 (内部:暴露, 单填=内外一致, 回车=随机 30000-50000): " _port_raw; then
                _error "输入已结束 (EOF)，已取消创建。"
                return 1
            fi
            if [ -z "$(printf "%s" "$_port_raw" | tr -d "[:space:]")" ]; then
                port=$(_sx_pick_free_port) || { _error "随机分配失败 (200 次均被占用), 请手动指定端口。"; continue; }
                link_port="$port"
                _info "已随机分配统一端口: ${port}"
            else
                if ! _pl=$(_sx_split_port_input "$_port_raw"); then
                    _error "格式不对: 填 端口 或 内部:暴露 (如 443 或 443:31000)。收到: [${_port_raw}]"
                    continue
                fi
                port="${_pl%% *}"; link_port="${_pl#* }"
            fi
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "udp" && continue
            break
        done
        read -p "请输入伪装域名 (默认: ${DEFAULT_SNI}; 下一步选「已申请证书」会改用证书域名): " camouflage_domain
        server_name=${camouflage_domain:-"$DEFAULT_SNI"}
    fi

    local client_port="${link_port:-$port}"
    [ "$BATCH_MODE" = "true" ] && [ -n "$BATCH_LINK_PORT" ] && client_port="$BATCH_LINK_PORT"
    local tag="tuic-in-${port}"
    _node_cert_choose "$tag" "$server_name" || return 1
    local cert_path="$NODE_CERT_PATH"
    local key_path="$NODE_CERT_KEY_PATH"
    local skip_verify="$NODE_CERT_SKIP_VERIFY"
    server_name="$NODE_CERT_DOMAIN"

    local uuid=$(${SINGBOX_BIN} generate uuid); local password=$(${SINGBOX_BIN} generate rand --hex 16)
    
    # [!] 自主生成与名称分配
    local name=""
    if [ "$BATCH_MODE" = "true" ]; then
        name=$(_unique_node_name "TUICv5-${link_port:-$port}")
    else
        local default_name="TUICv5-${link_port:-$port}"
        custom_name=""  # SX: 节点名自动取默认, 不再询问
        name=$(_unique_node_name "${custom_name:-$default_name}")
    fi

    local yaml_ip="$node_ip"
    local link_ip="$node_ip"; [[ "$node_ip" == *":"* ]] && link_ip="[$node_ip]"

    local inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg u "$uuid" --arg pw "$password" --arg cert "$cert_path" --arg key "$key_path" \
        '{"type":"tuic","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"uuid":$u,"password":$pw}],"congestion_control":"bbr","tls":{"enabled":true,"alpn":["h3"],"certificate_path":$cert,"key_path":$key}}')
    _merge_new_inbounds "$inbound_json" || return 1
    
    local proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$client_port" --arg u "$uuid" --arg pw "$password" --arg sn "$server_name" --arg sv "$skip_verify" \
        '{"name":$n,"type":"tuic","server":$s,"port":($p|tonumber),"uuid":$u,"password":$pw,"sni":$sn,"skip-cert-verify":($sv == "true"),"alpn":["h3"],"udp-relay-mode":"native","congestion-controller":"bbr"}')
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }
    _success "TUICv5 节点 [${name}] 添加成功!"
    _show_node_link "tuic" "$name" "$link_ip" "$client_port" "$tag" "$uuid" "$password" "$server_name" "$skip_verify" || return 1
}

# --- SX: Snell (sing-box 1.14+ 原生入站) ---
# Snell 是 Surge 团队的私有协议: 无 TLS / 无 Reality, 只有 PSK + 可选 HTTP 混淆。
# 优势: 握手开销极小, Surge / Shadowrocket / Stash / mihomo 原生支持;
# 劣势: 抗封锁弱于 Reality; v2rayN 不支持; 没有通用分享链接 (只能给 snell:// 或 YAML 片段)。
# 版本: v5 线路层等价 v4 (sing-box 不支持 v5 的 QUIC 代理模式), 兼容面最广;
#       v6 是新版, 客户端要求高, 且与 v5 不互通。
_sx_core_version() {
    ${SINGBOX_BIN} version 2>/dev/null | head -n 1 | awk '{print $3}'
}

# sing-box 从 1.14.0 起才有 snell 入站, 低于此版本加了会启动失败
_sx_snell_supported() {
    local v maj min
    v=$(_sx_core_version)
    [ -n "$v" ] || return 1
    maj="${v%%.*}"
    min="${v#*.}"; min="${min%%.*}"
    case "$maj" in ''|*[!0-9]*) return 1 ;; esac
    case "$min" in ''|*[!0-9]*) return 1 ;; esac
    [ "$maj" -gt 1 ] && return 0
    [ "$maj" -eq 1 ] && [ "$min" -ge 14 ] && return 0
    return 1
}

_add_snell() {
    local node_ip="${server_ip}"
    [[ "$BATCH_MODE" == "true" && -n "$BATCH_IP" ]] && node_ip="$BATCH_IP"
    local port="" link_port="" ver=5

    if ! _sx_snell_supported; then
        _error "当前内核 v$(_sx_core_version) 不支持 Snell 入站 (需 sing-box 1.14.0+)"
        _info "请先到 [15] 核心管理 升级内核, 或改用其它协议。"
        return 1
    fi

    if [ "$BATCH_MODE" = "true" ]; then
        port="$BATCH_PORT"
    else
        read -p "请输入服务器IP地址 (默认: ${server_ip}): " custom_ip
        node_ip=${custom_ip:-$server_ip}
        while true; do
            link_port=""
            if ! read -p "填端口 (内部:暴露, 单填=内外一致, 回车=随机 30000-50000): " _port_raw; then
                _error "输入已结束 (EOF)，已取消创建。"
                return 1
            fi
            if [ -z "$(printf "%s" "$_port_raw" | tr -d "[:space:]")" ]; then
                port=$(_sx_pick_free_port) || { _error "随机分配失败 (200 次均被占用), 请手动指定端口。"; continue; }
                link_port="$port"
                _info "已随机分配统一端口: ${port}"
            else
                if ! _pl=$(_sx_split_port_input "$_port_raw"); then
                    _error "格式不对: 填 端口 或 内部:暴露 (如 443 或 443:31000)。收到: [${_port_raw}]"
                    continue
                fi
                port="${_pl%% *}"; link_port="${_pl#* }"
            fi
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "tcp" && continue
            break
        done
        echo ""
        echo -e "  ${CYAN}Snell 协议版本${NC}"
        echo -e "    ${GREEN}[1]${NC} v5  ${YELLOW}(推荐: Surge / 小火箭 / Stash / mihomo 都支持, 线路层等价 v4)${NC}"
        echo -e "    ${GREEN}[2]${NC} v6  ${YELLOW}(新版; 客户端要求高, 与 v5 不互通)${NC}"
        read -p "  请选择 [1-2, 回车=v5]: " _ver_choice
        case "$_ver_choice" in
            2) ver=6 ;;
            *) ver=5 ;;
        esac
    fi

    local client_port="${link_port:-$port}"
    local tag="snell-in-${port}"
    local psk=$(${SINGBOX_BIN} generate rand --hex 16)

    local name=$(_unique_node_name "Snell-v${ver}-${link_port:-$port}")

    local yaml_ip="$node_ip"
    local link_ip="$node_ip"; [[ "$node_ip" == *":"* ]] && link_ip="[$node_ip]"

    local inbound_json proxy_json
    if [ "$ver" = "6" ]; then
        inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg k "$psk" \
            '{"type":"snell","tag":$t,"listen":"::","listen_port":($p|tonumber),"version":6,"psk":$k,"mode":"default"}')
        proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$client_port" --arg k "$psk" \
            '{"name":$n,"type":"snell","server":$s,"port":($p|tonumber),"psk":$k,"version":6,"mode":"default","udp":true,"reuse":true}')
    else
        inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg k "$psk" \
            '{"type":"snell","tag":$t,"listen":"::","listen_port":($p|tonumber),"version":5,"psk":$k,"obfs_mode":"none"}')
        proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$client_port" --arg k "$psk" \
            '{"name":$n,"type":"snell","server":$s,"port":($p|tonumber),"psk":$k,"version":5,"udp":true,"reuse":true}')
    fi

    _merge_new_inbounds "$inbound_json" || return 1
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }

    _success "Snell v${ver} 节点 [${name}] 添加成功!"
    _info "Snell 无 TLS / 无伪装, 抗封锁弱于 Reality; 适合 Surge / 小火箭 这类客户端。"
    _show_node_link "snell" "$name" "$link_ip" "$client_port" "$tag" "$psk" "$ver" || return 1
}

_generate_shadowsocks_password() {
    local method="$1" key_length
    case "$method" in
        2022-blake3-aes-128-gcm) key_length=16 ;;
        2022-blake3-aes-256-gcm|2022-blake3-chacha20-poly1305) key_length=32 ;;
        aes-128-gcm|aes-256-gcm|chacha20-ietf-poly1305|xchacha20-ietf-poly1305)
            ${SINGBOX_BIN} generate rand --hex 16
            return
            ;;
        *) _error "不支持的 Shadowsocks 加密方式: ${method}"; return 1 ;;
    esac
    ${SINGBOX_BIN} generate rand --base64 "$key_length"
}

_add_shadowsocks_menu() {
    local choice=""
    if [ "$BATCH_MODE" = "true" ]; then
        choice="$BATCH_SS_VARIANT"
    else
        clear
        echo "========================================"
        _info "          添加 Shadowsocks 节点"
        echo "========================================"
        echo " [经典 SS]"
        echo " 1) aes-128-gcm"
        echo " 2) aes-256-gcm"
        echo " 3) chacha20-ietf-poly1305"
        echo " 4) xchacha20-ietf-poly1305"
        echo " [SS-2022 (强抗重放保护)]"
        echo " 5) 2022-blake3-aes-128-gcm"
        echo " 6) 2022-blake3-aes-256-gcm"
        echo " 7) 2022-blake3-chacha20-poly1305"
        echo " 8) 2022-blake3-aes-256-gcm (带 Padding)"
        echo " [SS-2022 + ShadowTLS (完美伪装组合)]"
        echo " 9) 2022-blake3-aes-256-gcm + ShadowTLS v3"
        echo " 0) 返回"
        echo "========================================"
        read -r -p "请选择加密方式 [0-9]: " choice
    fi

    local method="" password="" name_prefix="" use_multiplex=false use_shadowtls=false
    case $choice in
        1)
            method="aes-128-gcm"
            name_prefix="SS-aes128"
            ;;
        2)
            method="aes-256-gcm"
            name_prefix="SS-aes256"
            ;;
        3)
            method="chacha20-ietf-poly1305"
            name_prefix="SS-chacha20"
            ;;
        4)
            method="xchacha20-ietf-poly1305"
            name_prefix="SS-xchacha20"
            ;;
        5)
            method="2022-blake3-aes-128-gcm"
            name_prefix="SS-2022-aes128"
            ;;
        6)
            method="2022-blake3-aes-256-gcm"
            name_prefix="SS-2022-aes256"
            ;;
        7)
            method="2022-blake3-chacha20-poly1305"
            name_prefix="SS-2022-chacha20"
            ;;
        8)
            method="2022-blake3-aes-256-gcm"
            name_prefix="SS-2022-Padding"
            use_multiplex=true
            _info "已启用 Multiplex + Padding 模式"
            _warning "注意：客户端也必须启用 Multiplex + Padding 才能连接！"
            ;;
        9)
            method="2022-blake3-aes-256-gcm"
            name_prefix="SS-ShadowTLS"
            use_shadowtls=true
            ;;
        0) return 1 ;;
        *) _error "无效输入"; return 1 ;;
    esac
    password=$(_generate_shadowsocks_password "$method") || return 1

    local node_ip="${server_ip}"
    [[ "$BATCH_MODE" == "true" && -n "$BATCH_IP" ]] && node_ip="$BATCH_IP"
    local port=""
    local link_port=""
    if [ "$BATCH_MODE" = "true" ]; then
        port="$BATCH_PORT"
    else
        read -p "请输入服务器IP地址 (默认: ${server_ip}): " custom_ip
        node_ip=${custom_ip:-$server_ip}
        while true; do
            link_port=""
            if ! read -p "填端口 (内部:暴露, 单填=内外一致, 回车=随机 30000-50000): " _port_raw; then
                _error "输入已结束 (EOF)，已取消创建。"
                return 1
            fi
            if [ -z "$(printf "%s" "$_port_raw" | tr -d "[:space:]")" ]; then
                port=$(_sx_pick_free_port) || { _error "随机分配失败 (200 次均被占用), 请手动指定端口。"; continue; }
                link_port="$port"
                _info "已随机分配统一端口: ${port}"
            else
                if ! _pl=$(_sx_split_port_input "$_port_raw"); then
                    _error "格式不对: 填 端口 或 内部:暴露 (如 443 或 443:31000)。收到: [${_port_raw}]"
                    continue
                fi
                port="${_pl%% *}"; link_port="${_pl#* }"
            fi
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "tcp+udp" && continue
            break
        done
    fi
    
    # [!] 新增：自定义名称
    local name=""
    if [ "$BATCH_MODE" = "true" ]; then
        name=$(_unique_node_name "${name_prefix}-${link_port:-$port}")
    else
        local default_name="${name_prefix}-${link_port:-$port}"
        custom_name=""  # SX: 节点名自动取默认, 不再询问
        name=$(_unique_node_name "${custom_name:-$default_name}")
    fi
    
    local shadowtls_password=""
    local shadowtls_sni="$DEFAULT_SNI"
    if [ "$use_shadowtls" == "true" ]; then
        shadowtls_password=$(${SINGBOX_BIN} generate rand --hex 16)
        read -p "请输入 ShadowTLS 伪装白名单域名 (默认: ${DEFAULT_SNI}): " custom_sni
        shadowtls_sni=${custom_sni:-$DEFAULT_SNI}
    fi

    local tag="${name_prefix}-in-${port}"
    local yaml_ip="$node_ip"
    local link_ip="$node_ip"; [[ "$node_ip" == *":"* ]] && link_ip="[$node_ip]"

    # 根据是否启用 Multiplex 或 ShadowTLS 生成不同配置
    local inbound_json=""
    local shadowtls_inner_tag=""
    
    if [ "$use_shadowtls" == "true" ]; then
        local ss_tag="${tag}-ss"
        shadowtls_inner_tag="$ss_tag"
        inbound_json=$(jq -n --arg t "$tag" --arg st "$ss_tag" --arg p "$port" --arg m "$method" --arg pw "$password" --arg spw "$shadowtls_password" --arg sni "$shadowtls_sni" \
            '[
                {
                    "type": "shadowtls",
                    "tag": $t,
                    "listen": "::",
                    "listen_port": ($p|tonumber),
                    "version": 3,
                    "users": [
                        {
                            "password": $spw
                        }
                    ],
                    "handshake": {
                        "server": $sni,
                        "server_port": 443
                    },
                    "detour": $st
                },
                {
                    "type": "shadowsocks",
                    "tag": $st,
                    "method": $m,
                    "password": $pw
                }
            ]')
    elif [ "$use_multiplex" == "true" ]; then
        # 带 Multiplex + Padding 的配置
        inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg m "$method" --arg pw "$password" \
            '{
                "type": "shadowsocks",
                "tag": $t,
                "listen": "::",
                "listen_port": ($p|tonumber),
                "method": $m,
                "password": $pw,
                "multiplex": {
                    "enabled": true,
                    "padding": true
                }
            }')
    else
        # 标准配置
        inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg m "$method" --arg pw "$password" \
            '{
                "type": "shadowsocks",
                "tag": $t,
                "listen": "::",
                "listen_port": ($p|tonumber),
                "method": $m,
                "password": $pw
            }')
    fi
    _merge_new_inbounds "$inbound_json" || return 1

    # YAML 配置也需要根据特定状态生成; YAML/链接端口用暴露端口 (NAT 内部:暴露)
    local client_port="${link_port:-$port}"
    [ "$BATCH_MODE" = "true" ] && [ -n "$BATCH_LINK_PORT" ] && client_port="$BATCH_LINK_PORT"
    local proxy_json=""
    if [ "$use_shadowtls" == "true" ]; then
        proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$client_port" --arg m "$method" --arg pw "$password" --arg spw "$shadowtls_password" --arg sni "$shadowtls_sni" \
            '{
                "name": $n,
                "type": "ss",
                "server": $s,
                "port": ($p|tonumber),
                "cipher": $m,
                "password": $pw,
                "plugin": "shadow-tls",
                "plugin-opts": {
                    "host": $sni,
                    "password": $spw,
                    "version": 3
                }
            }')
    elif [ "$use_multiplex" == "true" ]; then
        proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$client_port" --arg m "$method" --arg pw "$password" \
            '{
                "name": $n,
                "type": "ss",
                "server": $s,
                "port": ($p|tonumber),
                "cipher": $m,
                "password": $pw,
                "smux": {
                    "enabled": true,
                    "padding": true
                }
            }')
    else
        proxy_json=$(jq -n --arg n "$name" --arg s "$yaml_ip" --arg p "$client_port" --arg m "$method" --arg pw "$password" \
            '{
                "name": $n,
                "type": "ss",
                "server": $s,
                "port": ($p|tonumber),
                "cipher": $m,
                "password": $pw
            }')
    fi
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }

    # ShadowTLS 没有标准单行分享链接，仍需记录归属和内外层关系，供
    # 查看、删除、改端口及“删除全部”进行精准管理。
    if [ "$use_shadowtls" = "true" ]; then
        _atomic_modify_json "$METADATA_FILE" '. + {($tag): ((.[$tag] // {}) + {name:$name, owner:"singbox-main", yaml:true, composite:"shadowtls", inner_tag:$inner})}' \
            --arg tag "$tag" --arg name "$name" --arg inner "$shadowtls_inner_tag" || return 1
    fi

    _success "Shadowsocks (${method}) 节点 [${name}] 添加成功!"
    if [ "$use_multiplex" == "true" ]; then
        _info "Multiplex + Padding 已启用，客户端需配置对应选项"
    fi
    if [ "$use_shadowtls" == "true" ]; then
        _show_node_link "shadowsocks-shadowtls" "$name" "$link_ip" "$client_port" "$tag" "$method" "$password" "$shadowtls_password" "$shadowtls_sni" || return 1
    else
        _show_node_link "shadowsocks" "$name" "$link_ip" "$client_port" "$tag" "$method" "$password" || return 1
    fi
    return 0
}

_add_socks() {
    local node_ip="${server_ip}"
    [[ "$BATCH_MODE" == "true" && -n "$BATCH_IP" ]] && node_ip="$BATCH_IP"
    local port=""
    local username=""
    local password=""

    if [ "$BATCH_MODE" = "true" ]; then
        port="$BATCH_PORT"
        if [ -z "$port" ]; then
            _error "批量创建错误: BATCH_PORT 为空，跳过 SOCKS5 安装。"
            return 1
        fi
        username=$(${SINGBOX_BIN} generate rand --hex 8)
        password=$(${SINGBOX_BIN} generate rand --hex 16)
    else
        read -p "请输入服务器IP地址 (默认: ${server_ip}): " custom_ip
        node_ip=${custom_ip:-$server_ip}
        while true; do
            if ! read -p "请输入监听端口: " port; then
                _error "输入已结束 (EOF)，已取消创建。"
                return 1
            fi
            [[ -z "$port" ]] && _error "端口不能为空" && continue
            _check_port_conflict "$port" "tcp" && continue
            break
        done
        read -p "请输入用户名 (默认随机): " username; username=${username:-$(${SINGBOX_BIN} generate rand --hex 8)}
        read -p "请输入密码 (默认随机): " password; password=${password:-$(${SINGBOX_BIN} generate rand --hex 16)}
    fi
    local tag="socks-in-${port}"
    local name=$(_unique_node_name "SOCKS5-${port}")
    local display_ip="$node_ip"; [[ "$node_ip" == *":"* ]] && display_ip="[$node_ip]"

    local inbound_json=$(jq -n --arg t "$tag" --arg p "$port" --arg u "$username" --arg pw "$password" \
        '{"type":"socks","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"username":$u,"password":$pw}]}')
    _merge_new_inbounds "$inbound_json" || return 1

    local proxy_json=$(jq -n --arg n "$name" --arg s "$display_ip" --arg p "$port" --arg u "$username" --arg pw "$password" \
        '{"name":$n,"type":"socks5","server":$s,"port":($p|tonumber),"username":$u,"password":$pw}')
    _add_node_to_yaml "$proxy_json" || { _rollback_main_node_creation "$tag"; return 1; }
    _atomic_modify_json "$METADATA_FILE" '. + {($tag): ((.[$tag] // {}) + {name:$name, owner:"singbox-main", yaml:true})}' \
        --arg tag "$tag" --arg name "$name" || return 1
    _success "SOCKS5 节点添加成功!"
    _show_node_link "socks" "$name" "$display_ip" "$port" "$tag" "$username" "$password" || return 1
}

# --- SX: 查看节点统一入口 (普通 / CF-B Argo / CF-A OriginRules 三家汇总) ---
_view_nodes_dispatch() {
    local has_argo=false cf_present=false shown_normal=false cf_links_raw="" cf_script=""
    local n_normal=0 n_argo=0 n_cfa=0 total=0
    [ -f "$ARGO_METADATA_FILE" ] && [ "$(jq 'length' "$ARGO_METADATA_FILE" 2>/dev/null || echo 0)" -gt 0 ] && has_argo=true
    [ -s /etc/sing-box-cf-lite/state.json ] && cf_present=true
    # SX: 顶部统一计数 (普通 + Argo + CF-A 三家合并), 避免只显示普通节点数造成"少算"误解
    local primary_inbounds=""
    primary_inbounds=$(_list_main_primary_inbounds)
    [ -n "$primary_inbounds" ] && n_normal=$(printf '%s\n' "$primary_inbounds" | awk 'NF {count++} END {print count+0}')
    if [ "$has_argo" = true ]; then
        n_argo=$(jq 'length' "$ARGO_METADATA_FILE" 2>/dev/null || echo 0)
    fi
    if [ "$cf_present" = true ]; then
        [ -f "${SINGBOX_DIR}/cf_lite.sh" ] && cf_script="${SINGBOX_DIR}/cf_lite.sh"
        [ -z "$cf_script" ] && [ -f "${SCRIPT_DIR}/cf_lite.sh" ] && cf_script="${SCRIPT_DIR}/cf_lite.sh"
        if [ -n "$cf_script" ]; then
            # SX: 聚合/计数用 — 无头抓 state 的 links 字段 (避免二次跑 links 重复打印)
            cf_links_raw=$(bash "$cf_script" status 2>/dev/null || printf '{}')
            [ "$cf_links_raw" = "{}" ] && cf_links_raw=""
            [ -n "$cf_links_raw" ] && n_cfa=$(printf '%s' "$cf_links_raw" | jq '.links // {} | length' 2>/dev/null || echo 0)
        fi
    fi
    total=$((n_normal + n_argo + n_cfa))
    _info "--- 当前节点信息 (共 ${total} 个: 普通 ${n_normal} / Argo ${n_argo} / CF-A ${n_cfa}) ---"
    if [ -n "$primary_inbounds" ]; then
        _view_nodes
        shown_normal=true
    fi
    if [ "$has_argo" = true ]; then
        echo ""
        _info "--- CF-B / Argo 隧道节点 (共 ${n_argo} 个) ---"
        _view_argo_nodes
    fi
    if [ "$cf_present" = true ]; then
        echo ""
        _info "--- CF-A / Cloudflare+OriginRules 节点 (共 ${n_cfa} 个) ---"
        if [ -n "$cf_script" ]; then
            bash "$cf_script" links || true
        else
            _warning "未找到 cf_lite.sh, 请先运行 [13] 更新脚本。"
        fi
    fi
    if [ "$shown_normal" = false ] && [ "$has_argo" = false ] && [ "$cf_present" = false ]; then
        _warning "当前没有任何节点。"
        return
    fi

    # SX: 全局聚合 Base64 订阅 — 普通(links_tmp) + Argo(share_link) + CF-A(state.links) 一起打包
    local agg_tmp
    agg_tmp=$(mktemp /tmp/singbox_agg.XXXXXX) || return
    if [ -n "$VIEW_LINKS_TMP" ] && [ -f "$VIEW_LINKS_TMP" ] && [ -s "$VIEW_LINKS_TMP" ]; then
        cat "$VIEW_LINKS_TMP" >> "$agg_tmp"
    fi
    if [ "$has_argo" = true ] && [ -f "$ARGO_METADATA_FILE" ]; then
        jq -r 'to_entries[] | select((.value.share_link // "") | length > 0) | .value.share_link' "$ARGO_METADATA_FILE" 2>/dev/null >> "$agg_tmp"
    fi
    if [ -n "$cf_links_raw" ] && [ "$cf_links_raw" != "{}" ]; then
        printf '%s' "$cf_links_raw" | jq -r '.links | to_entries[]? | .value // empty' 2>/dev/null >> "$agg_tmp"
    fi
    if [ -s "$agg_tmp" ]; then
        echo ""
        read -p "是否生成聚合 Base64 订阅 (全局: 普通+Argo+CF-A)? (y/N): " gen_base64
        if [[ "$gen_base64" == "y" || "$gen_base64" == "Y" ]]; then
            echo ""
            _info "=== 聚合 Base64 订阅 (全局) ==="
            local base64_result=$(base64 < "$agg_tmp" | tr -d '\n')
            echo -e "${CYAN}${base64_result}${NC}"
            echo ""
            _success "已打包全部可读取节点 (普通 + Argo + CF-A), 可直接复制导入 v2rayN 等客户端。"
        fi
    fi
    rm -f -- "$agg_tmp"
    [ -n "$VIEW_LINKS_TMP" ] && rm -f -- "$VIEW_LINKS_TMP"
    VIEW_LINKS_TMP=""
    # 节点/聚合订阅输出完不再瞬跳回主菜单 (clear 会瞬间擦掉结果) —— 按任意键返回
    read -n 1 -s -r -p "$(echo -e ${YELLOW}"  按任意键返回主菜单..."${NC})"
    echo ""
}

_view_nodes() {
    local primary_nodes
    primary_nodes=$(_list_main_primary_inbounds)
    if [ -z "$primary_nodes" ]; then _warning "当前没有可由主节点菜单管理的节点（Argo 请在 Argo 菜单管理）。"; return; fi

    local node_count
    node_count=$(printf '%s\n' "$primary_nodes" | awk 'NF {count++} END {print count+0}')
    _info "--- 普通 / 直连节点 (共 ${node_count} 个) ---"

    # 每个进程使用独立临时文件，避免并发查看互相覆盖。
    local links_tmp
    links_tmp=$(mktemp /tmp/singbox_links.XXXXXX) || { _error "无法创建临时订阅文件。"; return 1; }
    VIEW_LINKS_TMP="$links_tmp"
    
    # [资源优化] 传递紧凑 JSON，循环内用单次 jq 提取 tag/type/port (3次→1次)
    while IFS= read -r node; do
        # 合并3次字段提取为1次
        local _base_fields
        _base_fields=$(echo "$node" | jq -r '[.tag, .type, (.listen_port|tostring)] | @tsv')
        local tag type port
        IFS=$'\t' read -r tag type port <<< "$_base_fields"
        
        # 使用统一查找函数
        local proxy_name_to_find=$(_find_proxy_name "$port" "$type" "$tag")

        # 创建显示名称，优先使用 clash.yaml 中的名称，失败则回退到 tag
        local meta_name=$(jq -r --arg t "$tag" '.[$t].name // empty' "$METADATA_FILE" 2>/dev/null)
        local display_name=${proxy_name_to_find:-${meta_name:-$tag}}

        # 优先使用 metadata.json 中的 IP (用于 REALITY 和 TCP)
        local display_server=$(_get_proxy_field "$proxy_name_to_find" ".server")
        # 移除方括号
        local display_ip=$(echo "$display_server" | tr -d '[]')
        # IPv6链接格式：添加[]
        local link_ip="$display_ip"; [[ "$display_ip" == *":"* ]] && link_ip="[$display_ip]"
        
        echo "-------------------------------------"
        # [!] 已修改：使用 display_name
        _info " 节点: ${display_name}"
        local url=""
        
        # [新架构] 优先使用持久化生成的链接（从极源解决动态提取可能存在的 SNI 丢失死角）
        url=$(jq -r --arg t "$tag" '.[$t].share_link // empty' "$METADATA_FILE")
        if { [ -z "$url" ] || [ "$url" == "null" ]; } && [[ "$tag" == argo-* ]] && [ -f "$ARGO_METADATA_FILE" ]; then
            url=$(jq -r --arg t "$tag" '.[$t].share_link // empty' "$ARGO_METADATA_FILE" 2>/dev/null)
        fi
        
        if [ -n "$url" ] && [ "$url" != "null" ]; then
            : # 直接使用持久化链接
        else
            case "$type" in
            "vless")
                # [资源优化] 合并 VLESS 关键字段读取，避免循环内多次 jq
                local _vless_fields
                # [加固] 智能回溯 SNI: 优先 .tls.server_name, 备选 .tls.reality.handshake.server, 保底 www.kyoto-u.ac.jp
            _vless_fields=$(echo "$node" | jq -r '[.users[0].uuid, (.users[0].flow // ""), (.tls.reality.enabled // false | tostring), (.transport.type // ""), (.tls.enabled // false | tostring), (.tls.server_name // .tls.reality.handshake.server // "www.kyoto-u.ac.jp"), (.tls.certificate_path // ""), (.transport.path // ""), (.transport.service_name // "")] | @tsv')
            IFS=$'\t' read -r uuid flow is_reality transport_type tls_enabled tls_sn cert_path ws_path grpc_service_name <<< "$_vless_fields"
                
                # [加固] 确保 Reality 模式下的流量控制字段非空 (v2rayN 要求)
                [ "$is_reality" == "true" ] && [ -z "$flow" ] && flow="xtls-rprx-vision"
                
                if [ "$is_reality" == "true" ]; then
                    # [修复] 放弃对 Base64/Hex 密钥使用 @tsv，避免损坏
                    local pk=$(jq -r --arg t "$tag" '.[$t].publicKey // empty' "$METADATA_FILE")
                    local sid=$(jq -r --arg t "$tag" '.[$t].shortId // empty' "$METADATA_FILE")
                    local sn="$tls_sn"
                    local fp="chrome"
                    url="vless://${uuid}@${link_ip}:${port}?security=reality&encryption=none&pbk=$(_url_encode "${pk}")&fp=${fp}&type=tcp&flow=${flow}&sni=${sn}&sid=${sid}#$(_url_encode "$display_name")"
                elif [ "$transport_type" == "ws" ]; then
                    # ws_path 已在上方合并提取
                    local sn="$tls_sn"
                    [ -z "$sn" ] || [ "$sn" == "null" ] && sn=$(_get_proxy_field "$proxy_name_to_find" ".servername")
                    url="vless://${uuid}@${link_ip}:${port}?security=tls&encryption=none&type=ws&host=${sn}&path=$(_url_encode "$ws_path")&sni=${sn}#$(_url_encode "$display_name")"
                    
                    # Argo 节点元数据已迁移到 argo_metadata.json
                    local argo_domain=""
                    if [[ "$tag" == argo-* ]] && [ -f "$ARGO_METADATA_FILE" ]; then
                        argo_domain=$(jq -r --arg t "$tag" '.[$t].domain // empty' "$ARGO_METADATA_FILE" 2>/dev/null)
                    fi
                    if [ -n "$argo_domain" ] && [ "$argo_domain" != "null" ]; then
                        local argo_ws_path=$(_ws_path_with_early_data "$ws_path")
                        url="vless://${uuid}@${argo_domain}:443?security=tls&encryption=none&type=ws&host=${argo_domain}&path=$(_url_encode "$argo_ws_path")&sni=${argo_domain}#$(_url_encode "$display_name")"
                    fi
                elif [ "$transport_type" == "grpc" ]; then
                    local sn="$tls_sn"
                    [ -z "$sn" ] || [ "$sn" == "null" ] && sn=$(_get_proxy_field "$proxy_name_to_find" ".servername")
                    [ -z "$sn" ] || [ "$sn" == "null" ] && sn="$DEFAULT_SNI"
                    local svc="$grpc_service_name"
                    if [ -z "$svc" ] || [ "$svc" == "null" ]; then
                        svc=$(_get_proxy_field "$proxy_name_to_find" '.["grpc-opts"]["grpc-service-name"]')
                    fi
                    [ -z "$svc" ] || [ "$svc" == "null" ] && svc="grpc"
                    local skip_verify=$(_get_proxy_field "$proxy_name_to_find" '.["skip-cert-verify"]')
                    local insecure_param=$(_tls_insecure_params "$skip_verify" "$cert_path")
                    url="vless://${uuid}@${link_ip}:${port}?security=tls&encryption=none&type=grpc&serviceName=$(_url_encode "$svc")&sni=${sn}${insecure_param}#$(_url_encode "$display_name")"
                elif [ "$tls_enabled" == "true" ]; then
                    local sn="$tls_sn"
                    url="vless://${uuid}@${link_ip}:${port}?security=tls&encryption=none&type=tcp&sni=${sn}#$(_url_encode "$display_name")"
                else
                    url="vless://${uuid}@${link_ip}:${port}?encryption=none&type=tcp#$(_url_encode "$display_name")"
                fi
                ;;
            "trojan")
                # [资源优化] 合并3次jq为1次
                local _trojan_fields
                _trojan_fields=$(echo "$node" | jq -r '[.users[0].password, (.transport.type // ""), (.transport.path // "")] | @tsv')
                local password transport_type ws_path
                IFS=$'\t' read -r password transport_type ws_path <<< "$_trojan_fields"
                
                if [ "$transport_type" == "ws" ]; then
                    local sn=$(_get_proxy_field "$proxy_name_to_find" ".sni")
                    url="trojan://${password}@${link_ip}:${port}?security=tls&type=ws&host=${sn}&path=$(_url_encode "$ws_path")&sni=${sn}#$(_url_encode "$display_name")"
                    
                    # Argo 节点元数据已迁移到 argo_metadata.json
                    local argo_domain=""
                    if [[ "$tag" == argo-* ]] && [ -f "$ARGO_METADATA_FILE" ]; then
                        argo_domain=$(jq -r --arg t "$tag" '.[$t].domain // empty' "$ARGO_METADATA_FILE" 2>/dev/null)
                    fi
                    if [ -n "$argo_domain" ] && [ "$argo_domain" != "null" ]; then
                        local argo_ws_path=$(_ws_path_with_early_data "$ws_path")
                        url="trojan://${password}@${argo_domain}:443?security=tls&type=ws&host=${argo_domain}&path=$(_url_encode "$argo_ws_path")&sni=${argo_domain}#$(_url_encode "$display_name")"
                    fi
                else
                    local sn=$(_get_proxy_field "$proxy_name_to_find" ".sni")
                    url="trojan://${password}@${link_ip}:${port}?security=tls&type=tcp&sni=${sn}#$(_url_encode "$display_name")"
                fi
                ;;
            "hysteria2")
                local pw=$(echo "$node" | jq -r '.users[0].password')
                local sn="$tls_sn"
                [ -z "$sn" ] || [ "$sn" == "null" ] && sn=$(_get_proxy_field "$proxy_name_to_find" ".sni")
                # [修复] 放弃对混合类型元数据使用 @tsv，避免损坏
                local op=$(jq -r --arg t "$tag" '.[$t].obfsPassword // empty' "$METADATA_FILE")
                local hop=$(jq -r --arg t "$tag" '.[$t].portHopping // empty' "$METADATA_FILE")
                local obfs_param=""; [[ -n "$op" && "$op" != "null" ]] && obfs_param="&obfs=salamander&obfs-password=$(_url_encode "${op}")"
                # 端口跳跃参数
                local hop_param=""; [[ -n "$hop" && "$hop" != "null" ]] && hop_param="&mport=${hop}&ports=${hop}"
                url="hysteria2://${pw}@${link_ip}:${port}?sni=${sn}&insecure=1${obfs_param}${hop_param}#$(_url_encode "$display_name")"
                ;;
            "tuic")
                # [资源优化] 合并2次jq为1次
                local uuid pw
                IFS=$'\t' read -r uuid pw <<< "$(echo "$node" | jq -r '[.users[0].uuid, .users[0].password] | @tsv')"
                local sn=$(_get_proxy_field "$proxy_name_to_find" ".sni")
                url="tuic://${uuid}:${pw}@${link_ip}:${port}?sni=${sn}&alpn=h3&congestion_control=bbr&udp_relay_mode=native&allow_insecure=1#$(_url_encode "$display_name")"
                ;;
            "anytls")
                # [资源优化] 合并2次jq为1次
                local pw sn
                # [加固] 允许 server_name 回溯
                IFS=$'\t' read -r pw sn <<< "$(echo "$node" | jq -r '[.users[0].password, (.tls.server_name // "www.kyoto-u.ac.jp")] | @tsv')"
                local skip_verify=$(_get_proxy_field "$proxy_name_to_find" ".skip-cert-verify")
                local insecure_param=""
                if [ "$skip_verify" == "true" ]; then
                    insecure_param="&insecure=1"
                fi
                url="anytls://${pw}@${link_ip}:${port}?security=tls&sni=${sn}${insecure_param}&type=tcp#$(_url_encode "$display_name")"
                ;;
            "shadowsocks")
                # [资源优化] 合并2次jq为1次
                local method password
                IFS=$'\t' read -r method password <<< "$(echo "$node" | jq -r '[.method, .password] | @tsv')"
                url="ss://$(_url_encode "${method}:${password}")@${link_ip}:${port}#$(_url_encode "$display_name")"
                ;;
            "socks")
                # [资源优化] 合并2次jq为1次
                local u p
                IFS=$'\t' read -r u p <<< "$(echo "$node" | jq -r '[.users[0].username, .users[0].password] | @tsv')"
                _info "  类型: SOCKS5, 地址: $display_server, 端口: $port, 用户: $u, 密码: $p"
                ;;
        esac
        fi
        [ -n "$url" ] && echo -e "  ${YELLOW}分享链接:${NC} ${url}"
        # 收集链接到临时文件
        [ -n "$url" ] && echo "$url" >> "$links_tmp"
    done <<< "$primary_nodes"
    echo "-------------------------------------"
    
    # SX: 聚合订阅已上移到 _view_nodes_dispatch —— 在那里把 普通+Argo+CF-A 一起打包 (全局聚合)。
    # 这里不再生成聚合, links_tmp 交由调用方 (_view_nodes_dispatch) 继续追加其他类型节点链接。
}

_restore_full_transaction_snapshot() {
    local backup_dir="$1" restart_required="$2" context="$3"
    local restore_rc=0
    if ! _main_create_tx_restore "$backup_dir" "$restart_required"; then
        restore_rc=1
    fi
    if [ "$restore_rc" -eq 0 ]; then
        rm -rf -- "$backup_dir" || _warn "事务已恢复，但快照目录清理失败: $backup_dir"
        _error "${context}未提交，已恢复操作前的配置、凭据与 nftables 状态。"
    else
        _error "${context}失败且回滚不完整，请立即检查配置、凭据、服务与 nftables。"
        _error "为便于人工恢复，事务快照已保留: $backup_dir"
    fi
    return "$restore_rc"
}

_rollback_port_modify_state() {
    local backup_dir="$1" restart_required="$2"
    _restore_full_transaction_snapshot "$backup_dir" "$restart_required" "端口修改"
}

_delete_one_main_node_locked() (
    local tag="$1" type="$2" port="$3" display_name="$4" proxy_name="$5"
    _is_argo_inbound_tag "$tag" && { _error "Argo 内部节点受保护，请使用 Argo 菜单管理。"; return 1; }
    _validate_protected_yaml_metadata || return 1

    local node_count node_json node_fields
    node_count=$(jq -r --arg tag "$tag" '[.inbounds[]? | select(.tag == $tag)] | length' "$CONFIG_FILE" 2>/dev/null) || return 1
    [ "$node_count" = "1" ] || { _error "节点已不存在或 tag 不唯一，可能已被其他操作修改。"; return 1; }
    node_json=$(jq -c --arg tag "$tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" 2>/dev/null) || return 1
    local actual_type actual_port
    node_fields=$(printf '%s' "$node_json" | jq -r '[.type // "", (.listen_port // "" | tostring)] | @tsv') || return 1
    IFS=$'\t' read -r actual_type actual_port <<< "$node_fields"
    if [ "$actual_type" != "$type" ] || [ "$actual_port" != "$port" ]; then
        _error "节点状态在选择后已变化，已取消删除，请重新选择。"
        return 1
    fi
    proxy_name=$(_find_proxy_name "$actual_port" "$actual_type" "$tag")

    local detour cert_path key_path node_metadata node_type outbound_tag
    detour=$(printf '%s' "$node_json" | jq -r 'if .type == "shadowtls" then (.detour // "") else "" end')
    if [ "$actual_type" = "shadowtls" ]; then
        [ -n "$detour" ] || { _error "ShadowTLS 外层缺少 detour，拒绝删除。"; return 1; }
        [ "$(jq -r --arg tag "$detour" '[.inbounds[]? | select(.tag == $tag)] | length' "$CONFIG_FILE" 2>/dev/null)" = "1" ] || {
            _error "ShadowTLS 内层状态异常，拒绝删除以避免误伤。"
            return 1
        }
    fi
    cert_path=$(printf '%s' "$node_json" | jq -r '.tls.certificate_path // empty')
    key_path=$(printf '%s' "$node_json" | jq -r '.tls.key_path // empty')
    node_metadata=$(jq -c --arg tag "$tag" '.[$tag] // {}' "$METADATA_FILE" 2>/dev/null) || return 1
    node_type=$(printf '%s' "$node_metadata" | jq -r '.type // empty') || return 1
    outbound_tag=$(jq -r --arg inbound "$tag" '[.route.rules[]? | select(.inbound == $inbound) | .outbound // empty][0] // empty' "$CONFIG_FILE" 2>/dev/null) || return 1

    local backup_dir
    backup_dir=$(mktemp -d /tmp/.singbox-delete.XXXXXX) || return 1
    if ! _main_create_tx_snapshot "$backup_dir"; then
        _error "无法完整创建删除事务快照，操作尚未开始。"
        rm -rf -- "$backup_dir"
        return 1
    fi
    local delete_committed=0 delete_restart_attempted=0
    trap 'delete_rc=$?; trap - EXIT INT TERM; if [ "$delete_committed" -ne 1 ]; then if ! _restore_full_transaction_snapshot "$backup_dir" "$delete_restart_attempted" "节点删除"; then delete_rc=1; fi; fi; exit "$delete_rc"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    if ! _atomic_modify_json "$CONFIG_FILE" '
        .inbounds |= map(select(
            .tag != $tag and .tag != $detour and (((.tag // "") | startswith($tag + "-hop-")) | not)
        ))
        | .route = (.route // {"rules":[]})
        | .route.rules = ((.route.rules // []) | map(select(.inbound != $tag)))
        | if $remove_outbound and $outbound != "" then .outbounds = ((.outbounds // []) | map(select(.tag != $outbound))) else . end
    ' --arg tag "$tag" --arg detour "$detour" --arg outbound "$outbound_tag" --argjson remove_outbound "$([ "$node_type" = "third-party-adapter" ] && echo true || echo false)"; then
        return 1
    fi
    _atomic_modify_json "$METADATA_FILE" 'del(.[$tag], .[$detour])' --arg tag "$tag" --arg detour "$detour" || {
        return 1
    }

    if [ -n "$proxy_name" ] && ! _is_protected_yaml_name "$proxy_name"; then
        _remove_node_from_yaml "$proxy_name" || {
            return 1
        }
    elif [ -n "$proxy_name" ]; then
        _warn "同名代理仍被 Argo/Xray/中转引用，已保留共享 YAML 条目: $proxy_name"
    fi

    local check_result
    if ! check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
        _error "删除后的组合配置校验失败，已回滚："
        echo "$check_result"
        return 1
    fi
    local port_hopping port_hopping_mode
    port_hopping=$(printf '%s' "$node_metadata" | jq -r '.portHopping // empty')
    port_hopping_mode=$(printf '%s' "$node_metadata" | jq -r '.portHoppingMode // empty')
    if [ -n "$port_hopping" ] && [ "$port_hopping_mode" != "native" ]; then
        if [ ! -f "${backup_dir}/nft.available" ]; then
            _error "无法快照 nftables 状态，拒绝删除使用 nftables 端口跳跃的节点。"
            return 1
        fi
        if ! _nft_apply_redirect_rule delete "${port_hopping%-*}" "${port_hopping#*-}" "$port" "singboxlite-hy2-hop-${tag}" \
            || ! _save_nftables_rules; then
            _error "删除节点的 nftables 跳跃规则失败，正在回滚完整删除事务。"
            return 1
        fi
    fi
    delete_restart_attempted=1
    if ! _manage_service restart; then
        _error "服务重启失败，正在恢复删除前状态。"
        return 1
    fi
    # SX: 已申请证书 (certs/) 与 CF 凭据不随节点删除清理 —— 卸载时才统一清理
    if [ -n "$cert_path" ] && [[ "$cert_path" == "$CERT_STORE_DIR/"* ]]; then
        _info "已申请证书已保留 (不随节点删除, 可在 [7] 证书管理复用): ${cert_path##*/}"
    else
        _safe_remove_main_credential "$cert_path"
        _safe_remove_main_credential "$key_path"
    fi
    delete_committed=1
    trap - EXIT INT TERM
    rm -rf -- "$backup_dir" || _warn "删除事务快照目录清理失败: $backup_dir"
    _success "节点 ${display_name} 已删除！"
)

_delete_all_main_nodes_locked() (
    _validate_protected_yaml_metadata || return 1
    local primary_nodes
    primary_nodes=$(_list_main_primary_inbounds)
    [ -n "$primary_nodes" ] || { _warning "没有可删除的主 sing-box 节点。"; return 0; }

    local backup_dir names_file credential_paths_file hop_file
    backup_dir=$(mktemp -d /tmp/.singbox-delete-all.XXXXXX) || return 1
    if ! _main_create_tx_snapshot "$backup_dir"; then
        _error "无法完整创建批量删除事务快照，操作尚未开始。"
        rm -rf -- "$backup_dir"
        return 1
    fi
    local delete_all_committed=0 delete_all_restart_attempted=0
    trap 'delete_all_rc=$?; trap - EXIT INT TERM; if [ "$delete_all_committed" -ne 1 ]; then if ! _restore_full_transaction_snapshot "$backup_dir" "$delete_all_restart_attempted" "批量删除"; then delete_all_rc=1; fi; fi; exit "$delete_all_rc"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    names_file="$backup_dir/names"
    credential_paths_file="$backup_dir/credential-paths"
    hop_file="$backup_dir/hops"
    if ! : > "$names_file" || ! : > "$credential_paths_file" || ! : > "$hop_file"; then
        return 1
    fi

    local node node_fields tag type port proxy_name cert key
    while IFS= read -r node; do
        [ -n "$node" ] || continue
        node_fields=$(printf '%s' "$node" | jq -r '[.tag,.type,(.listen_port|tostring),(.tls.certificate_path // ""),(.tls.key_path // "")] | @tsv') || return 1
        IFS=$'\t' read -r tag type port cert key <<< "$node_fields"
        proxy_name=$(_find_proxy_name "$port" "$type" "$tag")
        if [ -n "$proxy_name" ]; then printf '%s\n' "$proxy_name" >> "$names_file" || return 1; fi
        if [ -n "$cert" ]; then printf '%s\n' "$cert" >> "$credential_paths_file" || return 1; fi
        if [ -n "$key" ]; then printf '%s\n' "$key" >> "$credential_paths_file" || return 1; fi
    done <<< "$primary_nodes"
    if ! jq -r 'to_entries[]? | select(.value.portHopping) | [.key,.value.portHopping,(.value.portHoppingMode // "")] | @tsv' "$METADATA_FILE" 2>/dev/null > "$hop_file"; then
        return 1
    fi

    local argo_tags='[]'
    if [ -s "$ARGO_METADATA_FILE" ]; then
        argo_tags=$(jq -c 'keys' "$ARGO_METADATA_FILE" 2>/dev/null) || {
            _error "Argo 元数据无效，拒绝批量删除以避免误删受保护节点。"
            return 1
        }
    fi
    if ! _atomic_modify_json "$CONFIG_FILE" '
        [.inbounds[]? | (.tag // "") as $tag | select(((($tag | startswith("argo-")) or ($argo | index($tag) != null))) | not) | $tag] as $removed
        | [.route.rules[]? | .inbound as $in | select(($in | type) == "string" and ($removed | index($in) != null)) | .outbound] as $removed_outbounds
        | .inbounds |= map((.tag // "") as $tag | select(($tag | startswith("argo-")) or ($argo | index($tag) != null)))
        | .route = (.route // {"rules":[]})
        | .route.rules = ((.route.rules // []) | map(.inbound as $in | select(((($in | type) == "string") and ($removed | index($in) != null)) | not)))
        | .outbounds = ((.outbounds // []) | map(select((.tag as $tag | $removed_outbounds | index($tag)) == null)))
    ' --argjson argo "$argo_tags"; then
        return 1
    fi
    _atomic_modify_json "$METADATA_FILE" '{}' || {
        return 1
    }

    sort -u "$names_file" | while IFS= read -r proxy_name; do
        [ -n "$proxy_name" ] || continue
        if _is_protected_yaml_name "$proxy_name"; then
            _warn "共享 YAML 条目仍归属 Argo/Xray/中转，已保留: $proxy_name"
        else
            _remove_node_from_yaml "$proxy_name" || exit 1
        fi
    done
    local yaml_pipeline_status=("${PIPESTATUS[@]}")
    if [ "${yaml_pipeline_status[0]:-1}" -ne 0 ] || [ "${yaml_pipeline_status[1]:-1}" -ne 0 ]; then
        return 1
    fi

    local check_result
    if ! check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
        _error "批量删除后的组合配置校验失败，已回滚："
        echo "$check_result"
        return 1
    fi

    local nft_cleanup_needed=0 nft_cleanup_failed=0
    while IFS=$'\t' read -r tag hop hop_mode; do
        [ -n "$tag" ] && [ -n "$hop" ] || continue
        if [ "$hop_mode" != "native" ]; then
            local target_port
            target_port=$(printf '%s' "$tag" | grep -oE '[0-9]+$')
            nft_cleanup_needed=1
            if [ ! -f "${backup_dir}/nft.available" ]; then
                nft_cleanup_failed=1
                break
            fi
            _nft_apply_redirect_rule delete "${hop%-*}" "${hop#*-}" "$target_port" "singboxlite-hy2-hop-${tag}" || {
                nft_cleanup_failed=1
                break
            }
        fi
    done < "$hop_file"
    if [ "$nft_cleanup_failed" -ne 0 ] || { [ "$nft_cleanup_needed" -eq 1 ] && ! _save_nftables_rules; }; then
        _error "批量删除 nftables 跳跃规则失败，正在回滚完整事务。"
        return 1
    fi

    delete_all_restart_attempted=1
    if ! _manage_service restart; then
        _error "服务重启失败，已恢复删除前状态。"
        return 1
    fi

    # SX: 已申请证书 (certs/) 与 CF 凭据保留, 卸载时才统一清理
    local kept_managed=0
    while IFS= read -r path; do
        if [ -n "$path" ] && [[ "$path" == "$CERT_STORE_DIR/"* ]]; then
            kept_managed=$((kept_managed + 1))
            continue
        fi
        _safe_remove_main_credential "$path"
    done < <(sort -u "$credential_paths_file")
    [ "$kept_managed" -gt 0 ] && _info "已申请证书已保留 (不随节点删除): ${kept_managed} 个文件"
    delete_all_committed=1
    trap - EXIT INT TERM
    rm -rf -- "$backup_dir" || _warn "批量删除事务快照目录清理失败: $backup_dir"
    _success "主 sing-box 节点已全部删除；Argo、中转配置均已保留。"
)

    # SX: 删除节点统一入口 —— 普通 / CF-A(Cloudflare-OriginRules) / CF-B(Argo) 自动识别, 选中后分派各家现成删除
_delete_node_dispatch() {
    local normal_nodes
    normal_nodes=$(_list_main_primary_inbounds)
    local has_argo=false cf_present=false
    [ -f "$ARGO_METADATA_FILE" ] && [ "$(jq 'length' "$ARGO_METADATA_FILE" 2>/dev/null || echo 0)" -gt 0 ] && has_argo=true
    [ -s /etc/sing-box-cf-lite/state.json ] && cf_present=true
    if [ "$has_argo" = false ] && [ "$cf_present" = false ]; then
        _delete_node
        return
    fi
    _info "--- 节点删除 (自动识别 普通/CF) ---"
    local kinds=() payloads=() labels=()
    local node tag type port display_name proxy_name
    if [ -n "$normal_nodes" ]; then
        while IFS= read -r node; do
            [ -n "$node" ] || continue
            IFS=$'\t' read -r tag type port <<< "$(printf '%s' "$node" | jq -r '[.tag,.type,(.listen_port|tostring)] | @tsv')"
            proxy_name=$(_find_proxy_name "$port" "$type" "$tag")
            display_name=$(jq -r --arg tag "$tag" '.[$tag].name // empty' "$METADATA_FILE" 2>/dev/null)
            display_name=${proxy_name:-${display_name:-$tag}}
            kinds+=("NORMAL")
            payloads+=("${tag}"$'\t'"${type}"$'\t'"${port}"$'\t'"${display_name}"$'\t'"${proxy_name}")
            labels+=("[普通] ${display_name} (${type}) @ ${port}")
        done <<< "$normal_nodes"
    fi
    if [ "$has_argo" = true ]; then
        local ak an ap
        while IFS='|' read -r ak an ap; do
            kinds+=("ARGO")
            payloads+=("$ap")
            labels+=("[CF-B/Argo] ${an} (端口: ${ap})")
        done < <(jq -r 'to_entries[] | "\(.key)|\(.value.name)|\(.value.local_port)"' "$ARGO_METADATA_FILE")
    fi
    if [ "$cf_present" = true ]; then
        local cdomain
        cdomain=$(jq -r '.domain // empty' /etc/sing-box-cf-lite/state.json 2>/dev/null)
        if [ -n "$cdomain" ]; then
            kinds+=("CF_A")
            payloads+=("$cdomain")
            labels+=("[CF-A/Cloudflare-OriginRules] ${cdomain} (域名整站节点)")
        fi
    fi
    if [ ${#labels[@]} -eq 0 ]; then
        _warning "当前没有任何可删除的节点。"
        return
    fi
    local i=1 label
    for label in "${labels[@]}"; do
        echo -e "  ${CYAN}${i})${NC} ${label}"
        ((i++))
    done
    echo ""
    local count=${#labels[@]}
    if [ "$count" -lt 99 ]; then
        echo -e "  ${RED}D)${NC} 删除所有节点 (普通 + Argo + CF-A + 中转/WARP 一锅端) ${YELLOW}(或输入 99)${NC}"
    else
        echo -e "  ${RED}D)${NC} 删除所有节点 (普通 + Argo + CF-A + 中转/WARP 一锅端)"
    fi
    echo ""
    local num confirm
    read -p "请输入要删除的节点编号 (输入 0 返回): " num
    if [[ "$num" =~ ^[Dd]$ ]] || { [ "$count" -lt 99 ] && [ "$num" = "99" ]; }; then
        read -p "$(echo -e ${RED}'确定删除【所有类型】的全部节点? 输入 yes 确认: '${NC})" confirm
        [ "$confirm" = "yes" ] || { _info "删除已取消。"; return; }
        _delete_all_nodes_all_kinds
        return
    fi
    [[ "$num" =~ ^[0-9]+$ ]] || return
    num=$((10#$num))
    [ "$num" -eq 0 ] && return
    [ "$num" -le "$count" ] || { _error "编号超出范围。"; return; }
    local index=$((10#$num - 1))
    local kind="${kinds[$index]}"
    read -p "$(echo -e ${YELLOW}"确定要删除 ${labels[$index]} 吗? (y/N): "${NC})" confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || { _info "删除已取消。"; return; }
    case "$kind" in
        NORMAL)
            IFS=$'\t' read -r tag type port display_name proxy_name <<< "${payloads[$index]}"
            _with_state_lock _delete_one_main_node_locked \
                "$tag" "$type" "$port" "$display_name" "$proxy_name" ;;
        ARGO)
            # SX: 调 CF-B tunnel 版现成删除 (云侧隧道/CNAME + 本地一并清), 旧的本地兜底保留
            local tn_p4=""
            [ -f "${SINGBOX_DIR}/singbox-lite_tunnel.sh" ] && tn_p4="${SINGBOX_DIR}/singbox-lite_tunnel.sh"
            [ -z "$tn_p4" ] && [ -f "${SCRIPT_DIR}/singbox-lite_tunnel.sh" ] && tn_p4="${SCRIPT_DIR}/singbox-lite_tunnel.sh"
            if [ -n "$tn_p4" ]; then
                _info "调用 CF-B (Argo) 现成删除 (云端隧道/CNAME + 本地配置一并清理)..."
                bash "$tn_p4" delete "${payloads[$index]}" || _error "Argo 节点删除失败，请检查上方报错与残留。"
            else
                _delete_argo_node "${payloads[$index]}"
            fi ;;
        CF_A)
            local cf_script=""
            [ -f "${SINGBOX_DIR}/cf_lite.sh" ] && cf_script="${SINGBOX_DIR}/cf_lite.sh"
            [ -z "$cf_script" ] && [ -f "${SCRIPT_DIR}/cf_lite.sh" ] && cf_script="${SCRIPT_DIR}/cf_lite.sh"
            if [ -z "$cf_script" ]; then
                _error "未找到 cf_lite.sh, 请先运行 [13] 更新脚本。"
                return
            fi
            _info "调用 CF-A 现成删除 (DNS / Origin Rules / Origin 证书 一并清理)..."
            bash "$cf_script" delete || _error "CF-A 节点删除失败，请检查上方报错与残留。" ;;
    esac
}

# SX: 全局大扫除 — 普通(sing-box 直连) + CF-B/Argo + CF-A 一锅端; 仅在 [99] 输入 yes 后调用
_delete_all_nodes_all_kinds() {
    local tn_p4="" cf_script="" tag
    local global_delete_failed=0
    [ -f "${SINGBOX_DIR}/singbox-lite_tunnel.sh" ] && tn_p4="${SINGBOX_DIR}/singbox-lite_tunnel.sh"
    [ -z "$tn_p4" ] && [ -f "${SCRIPT_DIR}/singbox-lite_tunnel.sh" ] && tn_p4="${SCRIPT_DIR}/singbox-lite_tunnel.sh"
    [ -f "${SINGBOX_DIR}/cf_lite.sh" ] && cf_script="${SINGBOX_DIR}/cf_lite.sh"
    [ -z "$cf_script" ] && [ -f "${SCRIPT_DIR}/cf_lite.sh" ] && cf_script="${SCRIPT_DIR}/cf_lite.sh"

    # SX: 联动清理 —— 主节点全删会让中转规则/悬空结构必然失效, 先把中转层和 WARP 一锅端
    #     (relay.json 规则链/nft hop/孤儿证书/txn 目录 + WARP 本地与云端注销), 否则老进程边角残留导致端口占用
    local _ar_script=""
    [ -f "${SINGBOX_DIR}/advanced_relay.sh" ] && _ar_script="${SINGBOX_DIR}/advanced_relay.sh"
    [ -z "$_ar_script" ] && [ -f "${SCRIPT_DIR}/advanced_relay.sh" ] && _ar_script="${SCRIPT_DIR}/advanced_relay.sh"
    if [ -n "$_ar_script" ]; then
        _info "--- 全局联动: 清空中转层与 WARP (规则链/nft/证书/云端注销) ---"
        bash "$_ar_script" full-purge || { _warning "中转层联动清理有报错, 可在中转菜单复查残留。"; global_delete_failed=1; }
    else
        _warning "未找到 advanced_relay.sh, 中转/WARP 层未联动清理 (可用中转菜单 [7] 手动清空)。"
    fi

    _info "--- 全局删除: 普通 (sing-box 直连) ---"
    _with_state_lock _delete_all_main_nodes_locked || { _error "普通节点全局删除失败。"; global_delete_failed=1; }

    _info "--- 全局删除: CF-B (Argo 隧道节点) ---"
    if [ -f "$ARGO_METADATA_FILE" ] && [ "$(jq 'length' "$ARGO_METADATA_FILE" 2>/dev/null || echo 0)" -gt 0 ]; then
        while IFS= read -r tag; do
            [ -n "$tag" ] || continue
            if [ -n "$tn_p4" ]; then
                bash "$tn_p4" delete "$tag" || { _error "Argo 节点删除失败: $tag"; global_delete_failed=1; }
            else
                _delete_argo_node "$tag" || { _error "Argo 节点删除失败: $tag"; global_delete_failed=1; }
            fi
        done < <(jq -r 'keys_unsorted[]' "$ARGO_METADATA_FILE" 2>/dev/null)
    else
        _info "没有 Argo 节点。"
    fi

    _info "--- 全局删除: CF-A (Cloudflare+OriginRules) ---"
    if [ -s /etc/sing-box-cf-lite/state.json ] && [ -n "$cf_script" ]; then
        bash "$cf_script" delete || { _error "CF-A 节点删除失败。"; global_delete_failed=1; }
    else
        _info "没有 CF-A 节点。"
    fi

    if [ "$global_delete_failed" -ne 0 ]; then
        _error "全局删除未完全成功，请检查上方报错与残留。"
        return 1
    fi
    _success "全局删除完成。"
}

# SX: 修改节点统一入口 —— 普通(本家修改流程) / CF-A(跳 x 菜单) / CF-B/Argo(跳隧道菜单改端口)
_modify_node_dispatch() {
    local normal_nodes
    normal_nodes=$(_list_main_primary_inbounds)
    local has_argo=false cf_present=false
    [ -f "$ARGO_METADATA_FILE" ] && [ "$(jq 'length' "$ARGO_METADATA_FILE" 2>/dev/null || echo 0)" -gt 0 ] && has_argo=true
    [ -s /etc/sing-box-cf-lite/state.json ] && cf_present=true
    if [ "$has_argo" = false ] && [ "$cf_present" = false ]; then
        _modify_node
        return
    fi

    _info "--- 修改节点 (自动识别 普通/CF) ---"
    local kinds=() labels=()
    local node tag type port display_name proxy_name
    if [ -n "$normal_nodes" ]; then
        while IFS= read -r node; do
            [ -n "$node" ] || continue
            IFS=$'\t' read -r tag type port <<< "$(printf '%s' "$node" | jq -r '[.tag,.type,(.listen_port|tostring)] | @tsv')"
            proxy_name=$(_find_proxy_name "$port" "$type" "$tag")
            display_name=$(jq -r --arg tag "$tag" '.[$tag].name // empty' "$METADATA_FILE" 2>/dev/null)
            display_name=${proxy_name:-${display_name:-$tag}}
            kinds+=("NORMAL")
            labels+=("[普通] ${display_name} (${type}) @ ${port}")
        done <<< "$normal_nodes"
    fi
    if [ "$has_argo" = true ]; then
        local ak an ap
        while IFS='|' read -r ak an ap; do
            kinds+=("ARGO")
            labels+=("[CF-B/Argo] ${an} (端口: ${ap}) -> 跳转隧道菜单")
        done < <(jq -r 'to_entries[] | "\(.key)|\(.value.name)|\(.value.local_port)"' "$ARGO_METADATA_FILE")
    fi
    if [ "$cf_present" = true ]; then
        local cdomain
        cdomain=$(jq -r '.domain // empty' /etc/sing-box-cf-lite/state.json 2>/dev/null)
        if [ -n "$cdomain" ]; then
            kinds+=("CF_A")
            labels+=("[CF-A/Cloudflare-OriginRules] ${cdomain} -> 跳转 x 菜单")
        fi
    fi
    if [ ${#labels[@]} -eq 0 ]; then
        _warning "当前没有任何可修改的节点。"
        return
    fi

    local i=1 label
    for label in "${labels[@]}"; do
        echo -e "  ${CYAN}${i})${NC} ${label}"
        ((i++))
    done
    echo ""
    local num
    read -p "请选择要修改的节点 (0 返回): " num
    [[ "$num" =~ ^[0-9]+$ ]] || return
    [ "$num" -eq 0 ] && return
    [ "$num" -le "${#labels[@]}" ] || { _error "编号超出范围。"; return; }

    local index=$((10#$num - 1))
    local kind="${kinds[$index]}"
    case "$kind" in
        NORMAL)
            _info "普通节点: 从以下列表选择后进入修改流程..."
            _modify_node
            ;;
        ARGO)
            local tn_menu=""
            [ -f "${SINGBOX_DIR}/singbox-lite_tunnel.sh" ] && tn_menu="${SINGBOX_DIR}/singbox-lite_tunnel.sh"
            [ -z "$tn_menu" ] && [ -f "${SCRIPT_DIR}/singbox-lite_tunnel.sh" ] && tn_menu="${SCRIPT_DIR}/singbox-lite_tunnel.sh"
            if [ -z "$tn_menu" ]; then
                _error "未找到 singbox-lite_tunnel.sh, 请先运行 [13] 更新脚本。"
                return
            fi
            _info "正在进入隧道菜单 (Argo 节点端口修改在 [5])..."
            bash "$tn_menu" argo
            ;;
        CF_A)
            local cf_menu=""
            [ -f "${SINGBOX_DIR}/cf_lite.sh" ] && cf_menu="${SINGBOX_DIR}/cf_lite.sh"
            [ -z "$cf_menu" ] && [ -f "${SCRIPT_DIR}/cf_lite.sh" ] && cf_menu="${SCRIPT_DIR}/cf_lite.sh"
            if [ -z "$cf_menu" ]; then
                _error "未找到 cf_lite.sh, 请先运行 [13] 更新脚本。"
                return
            fi
            _info "正在检查/更新 sing-box 核心 (最新稳定版)..."
            _install_or_update_singbox latest || _warn "sing-box 核心安装/更新失败，将继续尝试进入 CF-A。"
            _info "正在进入 x (CF-A) 修改菜单..."
            bash "$cf_menu"
            ;;
    esac
}

_delete_node() {
    local primary_nodes
    primary_nodes=$(_list_main_primary_inbounds)
    if [ -z "$primary_nodes" ]; then _warning "当前没有可由主节点菜单删除的节点。"; return; fi
    _info "--- 节点删除 ---"

    local inbound_tags=() inbound_ports=() inbound_types=() display_names=() proxy_names=()
    local i=1 node tag type port proxy_name meta_name display_name
    while IFS= read -r node; do
        [ -n "$node" ] || continue
        IFS=$'\t' read -r tag type port <<< "$(printf '%s' "$node" | jq -r '[.tag,.type,(.listen_port|tostring)] | @tsv')"
        proxy_name=$(_find_proxy_name "$port" "$type" "$tag")
        meta_name=$(jq -r --arg tag "$tag" '.[$tag].name // empty' "$METADATA_FILE" 2>/dev/null)
        display_name=${proxy_name:-${meta_name:-$tag}}
        inbound_tags+=("$tag"); inbound_ports+=("$port"); inbound_types+=("$type")
        display_names+=("$display_name"); proxy_names+=("$proxy_name")
        echo -e "  ${CYAN}$i)${NC} ${display_name} (${YELLOW}${type}${NC}) @ ${port}"
        ((i++))
    done <<< "$primary_nodes"

    echo ""
    local count=${#inbound_tags[@]}
    if [ "$count" -lt 99 ]; then
        echo -e "  ${RED}D)${NC} 删除所有主 sing-box 节点（保留 Argo/中转） ${YELLOW}(或输入 99)${NC}"
    else
        echo -e "  ${RED}D)${NC} 删除所有主 sing-box 节点（保留 Argo/中转）"
    fi
    local num
    read -p "请输入要删除的节点编号 (输入 0 返回): " num
    if [[ "$num" =~ ^[Dd]$ ]] || { [ "$count" -lt 99 ] && [ "$num" = "99" ]; }; then
        local confirm_all
        read -p "$(echo -e ${RED}"确定删除所有主 sing-box 节点? 输入 yes 确认: "${NC})" confirm_all
        [ "$confirm_all" = "yes" ] || { _info "删除已取消。"; return; }
        _with_state_lock _delete_all_main_nodes_locked
        return
    fi
    [[ "$num" =~ ^[0-9]+$ ]] || return
    num=$((10#$num))
    [ "$num" -eq 0 ] && return
    [ "$num" -le "$count" ] || { _error "编号超出范围。"; return; }
    local index=$((10#$num - 1)) confirm
    read -p "$(echo -e ${YELLOW}"确定要删除节点 ${display_names[$index]} 吗? (y/N): "${NC})" confirm
    [[ "$confirm" =~ ^[Yy]$ ]] || { _info "删除已取消。"; return; }
    _with_state_lock _delete_one_main_node_locked \
        "${inbound_tags[$index]}" "${inbound_types[$index]}" "${inbound_ports[$index]}" \
        "${display_names[$index]}" "${proxy_names[$index]}"
}

_check_config() {
    _info "正在按服务真实启动方式检查 config.json + relay.json..."
    _ensure_relay_config || return 1
    local result
    if result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
        _success "config.json + relay.json 组合配置校验通过。"
        return 0
    else
        _error "组合配置检查失败:"
        echo "$result"
        return 1
    fi
}

_apply_dns_config() {
    _with_state_lock _apply_dns_config_locked "$@"
}

_apply_dns_config_locked() {
    local dns_address="$1"
    local dns_strategy="$2"
    local tmp_file
    tmp_file=$(mktemp "${CONFIG_FILE}.dns.tmp.XXXXXX") || return 1
    local backup_file="${CONFIG_FILE}.bak_dns_$(date +%Y%m%d_%H%M%S)"
    local check_result

    _ensure_relay_config || { rm -f "$tmp_file"; return 1; }

    local new_dns
    new_dns=$(_build_dns_config_json "$dns_address" "$dns_strategy") || {
        _error "DNS 地址格式不受支持。"
        rm -f "$tmp_file"
        return 1
    }
    if ! jq --argjson dns "$new_dns" --arg strategy "$dns_strategy" '
        .dns = $dns
        | .route = (.route // {"rules":[]})
        | .route.default_domain_resolver = {"server":"dns-local","strategy":$strategy}
    ' "$CONFIG_FILE" > "$tmp_file"; then
        _error "生成 DNS 配置失败。"
        rm -f "$tmp_file"
        return 1
    fi

    if ! check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$tmp_file" "$RELAY_CONFIG_FILE" 2>&1); then
        _error "新的 DNS 配置未通过 config.json + relay.json 组合校验，原配置未修改："
        echo "$check_result"
        rm -f "$tmp_file"
        return 1
    fi

    chmod 600 "$tmp_file" 2>/dev/null || true
    if ! cp -p "$CONFIG_FILE" "$backup_file" || ! mv -f "$tmp_file" "$CONFIG_FILE"; then
        _error "保存 DNS 配置失败。"
        rm -f "$tmp_file"
        return 1
    fi
    chmod 600 "$CONFIG_FILE" "$backup_file" 2>/dev/null || true

    if ! _manage_service restart; then
        _error "DNS 修改后服务重启失败，正在回滚。"
        cp -p "$backup_file" "$CONFIG_FILE"
        _manage_service restart >/dev/null 2>&1 || true
        return 1
    fi
    _success "DNS 配置已保存并通过组合校验，备份文件：${backup_file}"
}

_dns_config_menu() {
    local current_address current_strategy choice dns_address dns_strategy

    while true; do
        current_address=$(jq -r '
            (.dns.servers[]? | select(.tag == "dns-local")) as $s
            | if $s.type == "local" then "local"
              elif $s.type == "https" then "https://" + $s.server + (if ($s.server_port // 443) == 443 then "" else ":" + ($s.server_port|tostring) end) + ($s.path // "/dns-query")
              elif $s.type == "tls" then "tls://" + $s.server + (if ($s.server_port // 853) == 853 then "" else ":" + ($s.server_port|tostring) end)
              elif ($s.type == "tcp" or $s.type == "udp") then $s.type + "://" + $s.server + (if ($s.server_port // 53) == 53 then "" else ":" + ($s.server_port|tostring) end)
              else "未设置" end
        ' "$CONFIG_FILE" 2>/dev/null)
        current_strategy=$(jq -r '.dns.strategy // "prefer_ipv4"' "$CONFIG_FILE" 2>/dev/null)
        [ -z "$current_address" ] || [ "$current_address" = "null" ] && current_address="未设置"
        [ -z "$current_strategy" ] || [ "$current_strategy" = "null" ] && current_strategy="prefer_ipv4"

        clear
        echo -e "${CYAN}"
        echo "  ╔═══════════════════════════════════════╗"
        echo "  ║          sing-box DNS 设置            ║"
        echo "  ╚═══════════════════════════════════════╝"
        echo -e "${NC}"
        echo -e "  当前 DNS:  ${GREEN}${current_address}${NC}"
        echo -e "  当前策略:  ${GREEN}${current_strategy}${NC}"
        echo -e "  本机 IP:   ${CYAN}$(_local_ip_line)${NC}"
        echo -e "  ${YELLOW}↑ 全局兜底策略; 只让「直连」走某一族请用 [16] → [B] 本机直连地址族${NC}"
        echo ""
        echo -e "    ${GREEN}[1]${NC} 系统 DNS（local）"
        echo -e "    ${GREEN}[2]${NC} 阿里 DNS（DoH）"
        echo -e "    ${GREEN}[3]${NC} 腾讯 DNSPod（DoH）"
        echo -e "    ${GREEN}[4]${NC} Cloudflare（DoH）"
        echo -e "    ${GREEN}[5]${NC} Google（DoH）"
        echo -e "    ${GREEN}[6]${NC} 自定义 DNS 地址"
        echo -e "    ${GREEN}[7]${NC} 修改域名解析策略"
        echo -e "    ${GREEN}[8]${NC} 查看完整 DNS 配置"
        echo ""
        echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
        echo ""
        if ! read -p "  请输入选项 [0-8]: " choice; then return; fi

        dns_address=""
        dns_strategy="$current_strategy"
        case "$choice" in
            1) dns_address="local" ;;
            2) dns_address="https://dns.alidns.com/dns-query" ;;
            3) dns_address="https://doh.pub/dns-query" ;;
            4) dns_address="https://1.1.1.1/dns-query" ;;
            5) dns_address="https://dns.google/dns-query" ;;
            6)
                echo ""
                echo "  支持 local、IP、udp://、tcp://、tls://、https:// 等 sing-box DNS 地址。"
                read -r -p "  请输入 DNS 地址（留空取消）: " dns_address
                [ -z "$dns_address" ] && continue
                if [[ "$dns_address" =~ [[:space:]] ]]; then
                    _error "DNS 地址不能包含空白字符。"
                    continue
                fi
                ;;
            7)
                echo ""
                echo "    作用域: 全局 —— 影响所有域名解析, 含走落地/WARP 的流量"
                echo "    只想让「直连」走某一族: 别在这里改, 用 [16] → [B] 本机直连地址族"
                echo ""
                echo "    1) prefer_ipv4（推荐，IPv4 优先）"
                echo "    2) prefer_ipv6（IPv6 优先）"
                echo "    3) ipv4_only（仅 IPv4）"
                echo "    4) ipv6_only（仅 IPv6）"
                if ! read -p "  请选择解析策略 [1-4]: " strategy_choice; then return; fi
                case "$strategy_choice" in
                    1) dns_strategy="prefer_ipv4" ;;
                    2) dns_strategy="prefer_ipv6" ;;
                    3) dns_strategy="ipv4_only" ;;
                    4) dns_strategy="ipv6_only" ;;
                    *) _error "无效输入。"; continue ;;
                esac
                dns_address="$current_address"
                if [ "$dns_address" = "未设置" ]; then
                    dns_address="local"
                fi
                ;;
            8)
                echo ""
                jq '.dns' "$CONFIG_FILE" 2>/dev/null || _error "无法读取 DNS 配置。"
                echo ""
                _pause_back   # SX: 查看结果需要停留, 否则被下一轮 clear 擦掉
                continue
                ;;
            0) return ;;
            *) _error "无效输入，请重试。"; continue ;;
        esac

        echo ""
        _info "准备设置 DNS 为 ${dns_address}，解析策略为 ${dns_strategy}。"
        if ! read -r -p "  确认保存并重启 sing-box？[Y/n]: " confirm; then
            return
        fi
        if [[ "$confirm" =~ ^[Nn]$ ]]; then
            continue
        fi
        _apply_dns_config "$dns_address" "$dns_strategy"
        echo ""
    done
}

_detect_main_node_variant() {
    local tag="$1"
    jq -r --arg tag "$tag" '
        .inbounds[]? | select(.tag == $tag) |
        if .type == "vless" and (.tls.reality.enabled // false) then "vless-reality"
        elif .type == "vless" and .transport.type == "ws" then "vless-ws-tls"
        elif .type == "vless" and .transport.type == "grpc" then "vless-grpc-tls"
        elif .type == "vless" then "vless-tcp"
        elif .type == "trojan" and .transport.type == "ws" then "trojan-ws-tls"
        elif .type == "anytls" and (.tls.reality.enabled // false) then "any-reality"
        elif .type == "anytls" then "anytls"
        elif .type == "hysteria2" then "hysteria2"
        elif .type == "tuic" then "tuic"
        elif .type == "shadowtls" then "shadowsocks-shadowtls"
        elif .type == "shadowsocks" then "shadowsocks"
        elif .type == "socks" then "socks"
        elif .type == "snell" then "snell"
        else "unsupported"
        end
    ' "$CONFIG_FILE" 2>/dev/null | head -n 1
}

_normalize_client_server() {
    local value="$1"
    value="${value#[}"
    value="${value%]}"
    printf '%s' "$value"
}

_legacy_link_server() {
    local link="$1" authority
    [ -n "$link" ] || return 1
    authority="${link#*://}"
    authority="${authority%%[/?#]*}"
    authority="${authority##*@}"
    if [[ "$authority" == \[*\]:* ]]; then
        authority="${authority#\[}"
        authority="${authority%%\]*}"
    else
        authority="${authority%:*}"
    fi
    [ -n "$authority" ] || return 1
    printf '%s' "$authority"
}

_validate_tls_key_pair() {
    local cert_path="$1" key_path="$2" cert_pub key_pub
    # ACME 客户端通常用符号链接指向续签后的实际证书；只要链接当前可解析为
    # 普通文件就应保留原路径，让后续续签无需再次修改直连节点配置。
    [ -f "$cert_path" ] || { _error "证书文件不存在或链接失效: $cert_path"; return 1; }
    [ -f "$key_path" ] || { _error "私钥文件不存在或链接失效: $key_path"; return 1; }
    openssl x509 -in "$cert_path" -noout >/dev/null 2>&1 || { _error "证书格式无效。"; return 1; }
    openssl pkey -in "$key_path" -noout >/dev/null 2>&1 || { _error "私钥格式无效或需要交互密码。"; return 1; }
    cert_pub=$(openssl x509 -in "$cert_path" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha256 2>/dev/null) || return 1
    key_pub=$(openssl pkey -in "$key_path" -pubout -outform DER 2>/dev/null | openssl dgst -sha256 2>/dev/null) || return 1
    [ -n "$cert_pub" ] && [ "$cert_pub" = "$key_pub" ] || { _error "证书与私钥不匹配。"; return 1; }
}

# 以服务器配置和规范化元数据为唯一事实源，完整重建客户端 YAML 与分享链接。
_refresh_modified_node_artifacts() {
    local tag="$1" old_proxy_name="$2"
    local node variant port metadata name client_server client_port share_link proxy_name
    node=$(jq -c --arg tag "$tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" 2>/dev/null | head -n 1) || return 1
    [ -n "$node" ] || { _error "无法重建节点产物：节点不存在。"; return 1; }
    variant=$(_detect_main_node_variant "$tag")
    [ "$variant" != "unsupported" ] || { _error "暂不支持修改该节点类型。"; return 1; }
    port=$(printf '%s' "$node" | jq -r '.listen_port') || return 1
    metadata=$(jq -c --arg tag "$tag" '.[$tag] // {}' "$METADATA_FILE" 2>/dev/null) || return 1
    name=$(printf '%s' "$metadata" | jq -r '.name // empty')
    proxy_name="$old_proxy_name"
    if [ -z "$proxy_name" ]; then
        proxy_name=$(_find_proxy_name "$port" "$(printf '%s' "$node" | jq -r '.type')" "$tag")
    fi
    [ -n "$name" ] || name="$proxy_name"
    [ -n "$name" ] || name="$tag"
    client_server=$(printf '%s' "$metadata" | jq -r '.clientServer // empty')
    if [ -z "$client_server" ] && [ -n "$proxy_name" ]; then
        client_server=$(_get_proxy_field "$proxy_name" '.server // ""')
    fi
    if [ -z "$client_server" ]; then
        share_link=$(printf '%s' "$metadata" | jq -r '.share_link // empty')
        client_server=$(_legacy_link_server "$share_link" 2>/dev/null || true)
    fi
    [ -n "$client_server" ] || client_server=$(_get_public_ip)
    client_server=$(_normalize_client_server "$client_server")
    [ -n "$client_server" ] || { _error "无法确定客户端连接地址。"; return 1; }

    # 暴露端口: 元数据 clientPort 优先; 存量节点依次从旧分享链接、旧 YAML 恢复;
    # 都没有才等于监听端口。刷新/改名/改认证不得把 NAT 暴露端口打回内部端口。
    client_port=$(printf '%s' "$metadata" | jq -r '.clientPort // empty')
    if ! [[ "$client_port" =~ ^[0-9]+$ ]] || [ "$client_port" -lt 1 ] || [ "$client_port" -gt 65535 ]; then
        client_port=""
        share_link=$(printf '%s' "$metadata" | jq -r '.share_link // empty')
        client_port=$(_legacy_link_port "$share_link" 2>/dev/null || true)
    fi
    if ! [[ "$client_port" =~ ^[0-9]+$ ]] || [ "$client_port" -lt 1 ] || [ "$client_port" -gt 65535 ]; then
        client_port=""
        [ -n "$proxy_name" ] && client_port=$(_get_proxy_field "$proxy_name" '.port // ""')
    fi
    if ! [[ "$client_port" =~ ^[0-9]+$ ]] || [ "$client_port" -lt 1 ] || [ "$client_port" -gt 65535 ]; then
        client_port="$port"
    fi

    _atomic_modify_json "$METADATA_FILE" '
        . + {($tag): ((.[$tag] // {}) + {
            name:$name, owner:"singbox-main", variant:$variant, clientServer:$server,
            clientPort:($client_port | tonumber)
        } | if has("yaml") then . else .yaml = ($variant != "any-reality") end)}
    ' --arg tag "$tag" --arg name "$name" --arg variant "$variant" --arg server "$client_server" --arg client_port "$client_port" || return 1

    local yaml_enabled
    yaml_enabled=$(jq -r --arg tag "$tag" '.[$tag].yaml // true' "$METADATA_FILE" 2>/dev/null)
    if [ "$yaml_enabled" = "true" ]; then
        [ -n "$proxy_name" ] || { _error "找不到节点对应的 Clash YAML 条目。"; return 1; }
        export OLD_NAME="$proxy_name" NEW_NAME="$name" NODE_SERVER="$client_server" NODE_PORT="$client_port"
        _atomic_modify_yaml "$CLASH_YAML_FILE" '
            (.proxies[] | select(.name == env(OLD_NAME))) |=
                (.name = env(NEW_NAME) | .server = env(NODE_SERVER) | .port = (env(NODE_PORT) | tonumber))
            | (.proxy-groups[].proxies[] | select(. == env(OLD_NAME))) = env(NEW_NAME)
        ' || return 1
        proxy_name="$name"
    fi

    local uuid password username method sni public_key short_id cert_path key_path skip_verify
    local path service_name obfs_password hop up down inner_tag shadow_password
    case "$variant" in
        vless-reality)
            uuid=$(printf '%s' "$node" | jq -r '.users[0].uuid')
            sni=$(printf '%s' "$node" | jq -r '.tls.reality.handshake.server // .tls.server_name // empty')
            public_key=$(jq -r --arg tag "$tag" '.[$tag].publicKey // empty' "$METADATA_FILE")
            short_id=$(printf '%s' "$node" | jq -r '.tls.reality.short_id[0] // empty')
            [ -n "$public_key" ] || { _error "Reality 公钥元数据缺失，无法安全重建客户端配置。"; return 1; }
            if [ "$yaml_enabled" = "true" ]; then
                export NODE_UUID="$uuid" NODE_SNI="$sni" NODE_PUBLIC_KEY="$public_key" NODE_SHORT_ID="$short_id"
                _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))) |= (.uuid = env(NODE_UUID) | .servername = env(NODE_SNI) | .["reality-opts"]["public-key"] = env(NODE_PUBLIC_KEY) | .["reality-opts"]["short-id"] = env(NODE_SHORT_ID))' || return 1
            fi
            _show_node_link "$variant" "$name" "$client_server" "$client_port" "$tag" "$uuid" "$sni" "$public_key" "$short_id" "xtls-rprx-vision" || return 1
            ;;
        vless-ws-tls|vless-grpc-tls)
            uuid=$(printf '%s' "$node" | jq -r '.users[0].uuid')
            sni=$(printf '%s' "$node" | jq -r '.tls.server_name // empty')
            cert_path=$(printf '%s' "$node" | jq -r '.tls.certificate_path // empty')
            key_path=$(printf '%s' "$node" | jq -r '.tls.key_path // empty')
            skip_verify=$(_get_proxy_field "$name" '.["skip-cert-verify"] // false')
            export NODE_UUID="$uuid" NODE_SNI="$sni" NODE_SKIP_VERIFY="$skip_verify"
            if [ "$variant" = "vless-ws-tls" ]; then
                path=$(printf '%s' "$node" | jq -r '.transport.path // "/"')
                export NODE_PATH="$path"
                _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))) |= (.uuid = env(NODE_UUID) | .sni = env(NODE_SNI) | ."skip-cert-verify" = (env(NODE_SKIP_VERIFY) == "true") | .["ws-opts"].path = env(NODE_PATH) | .["ws-opts"].headers.Host = env(NODE_SNI))' || return 1
                _show_node_link "$variant" "$name" "$client_server" "$client_port" "$tag" "$uuid" "$sni" "$path" "$skip_verify" "$cert_path" || return 1
            else
                service_name=$(printf '%s' "$node" | jq -r '.transport.service_name // empty')
                export NODE_SERVICE="$service_name"
                _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))) |= (.uuid = env(NODE_UUID) | .servername = env(NODE_SNI) | ."skip-cert-verify" = (env(NODE_SKIP_VERIFY) == "true") | .["grpc-opts"]["grpc-service-name"] = env(NODE_SERVICE))' || return 1
                _show_node_link "$variant" "$name" "$client_server" "$client_port" "$tag" "$uuid" "$sni" "$service_name" "$skip_verify" "$cert_path" || return 1
            fi
            ;;
        vless-tcp)
            uuid=$(printf '%s' "$node" | jq -r '.users[0].uuid')
            export NODE_UUID="$uuid"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))).uuid = env(NODE_UUID)' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$client_port" "$tag" "$uuid" || return 1
            ;;
        trojan-ws-tls)
            password=$(printf '%s' "$node" | jq -r '.users[0].password')
            sni=$(printf '%s' "$node" | jq -r '.tls.server_name // empty')
            path=$(printf '%s' "$node" | jq -r '.transport.path // "/"')
            cert_path=$(printf '%s' "$node" | jq -r '.tls.certificate_path // empty')
            key_path=$(printf '%s' "$node" | jq -r '.tls.key_path // empty')
            skip_verify=$(_get_proxy_field "$name" '.["skip-cert-verify"] // false')
            export NODE_PASSWORD="$password" NODE_SNI="$sni" NODE_PATH="$path" NODE_SKIP_VERIFY="$skip_verify"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))) |= (.password = env(NODE_PASSWORD) | .sni = env(NODE_SNI) | ."skip-cert-verify" = (env(NODE_SKIP_VERIFY) == "true") | .["ws-opts"].path = env(NODE_PATH) | .["ws-opts"].headers.Host = env(NODE_SNI))' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$client_port" "$tag" "$password" "$sni" "$path" "$skip_verify" "$cert_path" || return 1
            ;;
        anytls)
            password=$(printf '%s' "$node" | jq -r '.users[0].password')
            sni=$(printf '%s' "$node" | jq -r '.tls.server_name // empty')
            [ -n "$sni" ] || sni=$(_get_proxy_field "$name" '.sni // ""')
            cert_path=$(printf '%s' "$node" | jq -r '.tls.certificate_path // empty')
            key_path=$(printf '%s' "$node" | jq -r '.tls.key_path // empty')
            skip_verify=$(_get_proxy_field "$name" '.["skip-cert-verify"] // false')
            export NODE_PASSWORD="$password" NODE_SNI="$sni" NODE_SKIP_VERIFY="$skip_verify"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))) |= (.password = env(NODE_PASSWORD) | .sni = env(NODE_SNI) | ."skip-cert-verify" = (env(NODE_SKIP_VERIFY) == "true"))' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$client_port" "$tag" "$password" "$sni" "$skip_verify" "$cert_path" || return 1
            ;;
        any-reality)
            password=$(printf '%s' "$node" | jq -r '.users[0].password')
            sni=$(printf '%s' "$node" | jq -r '.tls.reality.handshake.server // .tls.server_name // empty')
            public_key=$(jq -r --arg tag "$tag" '.[$tag].publicKey // empty' "$METADATA_FILE")
            short_id=$(printf '%s' "$node" | jq -r '.tls.reality.short_id[0] // empty')
            [ -n "$public_key" ] || { _error "Any-Reality 公钥元数据缺失，无法安全重建分享链接。"; return 1; }
            _show_node_link "$variant" "$name" "$client_server" "$client_port" "$tag" "$password" "$sni" "$public_key" "$short_id" || return 1
            ;;
        hysteria2)
            password=$(printf '%s' "$node" | jq -r '.users[0].password')
            sni=$(printf '%s' "$node" | jq -r '.tls.server_name // empty')
            [ -n "$sni" ] || sni=$(_get_proxy_field "$name" '.sni // ""')
            obfs_password=$(printf '%s' "$node" | jq -r '.obfs.password // empty')
            hop=$(jq -r --arg tag "$tag" '.[$tag].portHopping // empty' "$METADATA_FILE")
            up=$(jq -r --arg tag "$tag" '.[$tag].up // "100"' "$METADATA_FILE")
            down=$(jq -r --arg tag "$tag" '.[$tag].down // "100"' "$METADATA_FILE")
            cert_path=$(printf '%s' "$node" | jq -r '.tls.certificate_path // empty')
            key_path=$(printf '%s' "$node" | jq -r '.tls.key_path // empty')
            skip_verify=$(_get_proxy_field "$name" '.["skip-cert-verify"] // true')
            export NODE_PASSWORD="$password" NODE_SNI="$sni" NODE_OBFS="$obfs_password" NODE_HOP="$hop" NODE_UP="$up" NODE_DOWN="$down" NODE_SKIP_VERIFY="$skip_verify"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))) |= (.password = env(NODE_PASSWORD) | .sni = env(NODE_SNI) | ."skip-cert-verify" = (env(NODE_SKIP_VERIFY) == "true") | .up = (env(NODE_UP) | tonumber) | .down = (env(NODE_DOWN) | tonumber))' || return 1
            if [ -n "$obfs_password" ]; then
                _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))) |= (.obfs = "salamander" | ."obfs-password" = env(NODE_OBFS))' || return 1
            else
                _atomic_modify_yaml "$CLASH_YAML_FILE" 'del(.proxies[] | select(.name == env(NEW_NAME)) | .obfs, .proxies[] | select(.name == env(NEW_NAME)) | ."obfs-password")' || return 1
            fi
            if [ -n "$hop" ]; then
                _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))).ports = env(NODE_HOP)' || return 1
            else
                _atomic_modify_yaml "$CLASH_YAML_FILE" 'del(.proxies[] | select(.name == env(NEW_NAME)) | .ports)' || return 1
            fi
            _show_node_link "$variant" "$name" "$client_server" "$client_port" "$tag" "$password" "$sni" "$obfs_password" "$hop" "$skip_verify" || return 1
            ;;
        tuic)
            uuid=$(printf '%s' "$node" | jq -r '.users[0].uuid')
            password=$(printf '%s' "$node" | jq -r '.users[0].password')
            sni=$(printf '%s' "$node" | jq -r '.tls.server_name // empty')
            [ -n "$sni" ] || sni=$(_get_proxy_field "$name" '.sni // ""')
            cert_path=$(printf '%s' "$node" | jq -r '.tls.certificate_path // empty')
            key_path=$(printf '%s' "$node" | jq -r '.tls.key_path // empty')
            skip_verify=$(_get_proxy_field "$name" '.["skip-cert-verify"] // true')
            export NODE_UUID="$uuid" NODE_PASSWORD="$password" NODE_SNI="$sni" NODE_SKIP_VERIFY="$skip_verify"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))) |= (.uuid = env(NODE_UUID) | .password = env(NODE_PASSWORD) | .sni = env(NODE_SNI) | ."skip-cert-verify" = (env(NODE_SKIP_VERIFY) == "true"))' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$client_port" "$tag" "$uuid" "$password" "$sni" "$skip_verify" || return 1
            ;;
        shadowsocks)
            method=$(printf '%s' "$node" | jq -r '.method')
            password=$(printf '%s' "$node" | jq -r '.password')
            export NODE_METHOD="$method" NODE_PASSWORD="$password"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))) |= (.cipher = env(NODE_METHOD) | .password = env(NODE_PASSWORD))' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$client_port" "$tag" "$method" "$password" || return 1
            ;;
        shadowsocks-shadowtls)
            inner_tag=$(printf '%s' "$node" | jq -r '.detour // empty')
            shadow_password=$(printf '%s' "$node" | jq -r '.users[0].password')
            sni=$(printf '%s' "$node" | jq -r '.handshake.server // empty')
            method=$(jq -r --arg tag "$inner_tag" '.inbounds[]? | select(.tag == $tag) | .method // empty' "$CONFIG_FILE")
            password=$(jq -r --arg tag "$inner_tag" '.inbounds[]? | select(.tag == $tag) | .password // empty' "$CONFIG_FILE")
            export NODE_METHOD="$method" NODE_PASSWORD="$password" NODE_SHADOW_PASSWORD="$shadow_password" NODE_SNI="$sni"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))) |= (.cipher = env(NODE_METHOD) | .password = env(NODE_PASSWORD) | .["plugin-opts"].host = env(NODE_SNI) | .["plugin-opts"].password = env(NODE_SHADOW_PASSWORD))' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$client_port" "$tag" "$method" "$password" "$shadow_password" "$sni" || return 1
            ;;
        socks)
            username=$(printf '%s' "$node" | jq -r '.users[0].username')
            password=$(printf '%s' "$node" | jq -r '.users[0].password')
            export NODE_USERNAME="$username" NODE_PASSWORD="$password"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))) |= (.username = env(NODE_USERNAME) | .password = env(NODE_PASSWORD))' || return 1
            _show_node_link "$variant" "$name" "$client_server" "$client_port" "$tag" "$username" "$password" || return 1
            ;;
        snell)
            # Snell 只有 psk + 版本: 入站 v5 / v6 与 mihomo 的 version 口径一致, 直接透传。
            # 客户端链接走 _show_node_link 的 snell 分支 (snell://psk@ip:port?version=N)。
            local psk ver snell_mode
            psk=$(printf '%s' "$node" | jq -r '.psk // empty')
            ver=$(printf '%s' "$node" | jq -r '.version // 5 | tostring')
            [ -n "$psk" ] || { _error "Snell 节点缺少 psk，无法重建客户端配置。"; return 1; }
            export NODE_PSK="$psk" NODE_SNELL_VER="$ver"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))) |= (.psk = env(NODE_PSK) | .version = (env(NODE_SNELL_VER) | tonumber))' || return 1
            if [ "$ver" = "6" ]; then
                snell_mode=$(printf '%s' "$node" | jq -r '.mode // "default"')
                export NODE_SNELL_MODE="$snell_mode"
                _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME))).mode = env(NODE_SNELL_MODE)' || return 1
            else
                _atomic_modify_yaml "$CLASH_YAML_FILE" 'del(.proxies[] | select(.name == env(NEW_NAME)) | .mode)' || return 1
            fi
            _show_node_link "snell" "$name" "$client_server" "$client_port" "$tag" "$psk" "$ver" || return 1
            ;;
    esac

    if [ -n "${cert_path:-}" ] && [ -n "${key_path:-}" ]; then
        local cert_mode="custom" cert_sha
        if [[ "$cert_path" == "$CERT_STORE_DIR/"* && "$key_path" == "$CERT_STORE_DIR/"* ]]; then
            cert_mode="managed"
        elif [[ "$cert_path" == "$SINGBOX_DIR/"* && "$key_path" == "$SINGBOX_DIR/"* ]]; then
            cert_mode="self_signed"
        fi
        cert_sha=$(_cert_sha256_hex "$cert_path" 2>/dev/null || true)
        _atomic_modify_json "$METADATA_FILE" '.[$tag] += {serverName:$sni,certMode:$mode,certificatePath:$cert,keyPath:$key,certSha256:$sha,skipVerify:($skip == "true")}' \
            --arg tag "$tag" --arg sni "${sni:-}" --arg mode "$cert_mode" --arg cert "$cert_path" --arg key "$key_path" --arg sha "$cert_sha" --arg skip "${skip_verify:-false}" || return 1
    elif [ -n "${sni:-}" ]; then
        _atomic_modify_json "$METADATA_FILE" '.[$tag].serverName = $sni' --arg tag "$tag" --arg sni "$sni" || return 1
    fi
}

_modify_port() (
    local preset_tag="${1:-}"
    local primary_nodes
    primary_nodes=$(_list_main_primary_inbounds)
    if [ -z "$primary_nodes" ]; then
        _warning "当前没有可由主节点菜单修改的节点（Argo 请在 Argo 菜单管理）。"
        return
    fi
    
    _info "--- 修改节点端口 ---"
    
    # 列出所有节点
    local inbound_tags=()
    local inbound_ports=()
    local inbound_types=()
    local display_names=()
    
    local i=1 preset_num=""
    # [资源优化] 合并3次jq为1次 + 使用公共函数 _find_proxy_name 替代内联查找
    local node
    while IFS= read -r node; do
        [ -n "$node" ] || continue
        local tag type port
        IFS=$'\t' read -r tag type port <<< "$(printf '%s' "$node" | jq -r '[.tag,.type,(.listen_port|tostring)] | @tsv')"

        inbound_tags+=("$tag")
        inbound_ports+=("$port")
        inbound_types+=("$type")
        
        # [M1] 使用公共函数替代内联重复的代理名查找逻辑
        local proxy_name_to_find=$(_find_proxy_name "$port" "$type" "$tag")
        
        local meta_name=$(jq -r --arg t "$tag" '.[$t].name // empty' "$METADATA_FILE" 2>/dev/null)
        local display_name=${proxy_name_to_find:-${meta_name:-$tag}}
        display_names+=("$display_name")
        [ -n "$preset_tag" ] && [ "$tag" = "$preset_tag" ] && preset_num="$i"
        
        echo -e "  ${CYAN}$i)${NC} ${display_name} (${YELLOW}${type}${NC}) @ ${GREEN}${port}${NC}"
        ((i++))
    done <<< "$primary_nodes"
    
    local num=""
    if [ -n "$preset_tag" ]; then
        [ -n "$preset_num" ] || { _error "指定的节点不存在或不可修改。"; return 1; }
        num="$preset_num"
    else
        read -p "请输入要修改端口的节点编号 (输入 0 返回): " num
    fi
    
    [[ ! "$num" =~ ^[0-9]+$ ]] || [ "$num" -eq 0 ] && return
    
    local count=${#inbound_tags[@]}
    if [ "$num" -gt "$count" ]; then
        _error "编号超出范围。"
        return
    fi
    
    local index=$((10#$num - 1))
    local tag_to_modify=${inbound_tags[$index]}
    local type_to_modify=${inbound_types[$index]}
    local old_port=${inbound_ports[$index]}
    local display_name_to_modify=${display_names[$index]}
    local selected_detour selected_metadata
    if ! selected_detour=$(jq -r --arg tag "$tag_to_modify" '.inbounds[]? | select(.tag == $tag) | .detour // empty' "$CONFIG_FILE" 2>/dev/null); then
        _error "无法读取所选节点的 detour 信息。"
        return 1
    fi
    selected_metadata=$(jq -cS --arg tag "$tag_to_modify" '.[$tag] // {}' "$METADATA_FILE" 2>/dev/null) || {
        _error "无法读取所选节点元数据。"
        return 1
    }
    local shadowtls_inner_tag=""
    if [ "$type_to_modify" = "shadowtls" ]; then
        shadowtls_inner_tag="$selected_detour"
        [ -n "$shadowtls_inner_tag" ] || { _error "ShadowTLS 外层缺少 detour，拒绝修改以避免产生孤儿节点。"; return 1; }
    fi
    local hop_info=""
    local hop_mode=""
    local hop_range_input=""
    local final_hop_info=""
    local final_hop_start=""
    local final_hop_end=""
    
    # 暴露端口与内部监听端口分离 (NAT) 时, 改内部端口保留暴露端口不变;
    # 内外一致时暴露端口跟随新内部端口。
    local old_client_port new_client_port=""
    old_client_port=$(printf '%s' "$selected_metadata" | jq -r '.clientPort // empty')
    if ! [[ "$old_client_port" =~ ^[0-9]+$ ]]; then
        old_client_port=$(_legacy_link_port "$(printf '%s' "$selected_metadata" | jq -r '.share_link // empty')" 2>/dev/null || true)
    fi
    if ! [[ "$old_client_port" =~ ^[0-9]+$ ]]; then
        local _ocp_proxy_name
        _ocp_proxy_name=$(_find_proxy_name "$old_port" "$type_to_modify" "$tag_to_modify")
        [ -n "$_ocp_proxy_name" ] && old_client_port=$(_get_proxy_field "$_ocp_proxy_name" '.port // ""')
    fi
    [[ "$old_client_port" =~ ^[0-9]+$ ]] && [ "$old_client_port" -ge 1 ] && [ "$old_client_port" -le 65535 ] || old_client_port="$old_port"

    _info "当前节点: ${display_name_to_modify} (${type_to_modify})"
    _info "当前端口: ${old_port}"
    if [ "$old_client_port" != "$old_port" ]; then
        _info "当前暴露端口: ${old_client_port} (NAT 映射, 改内部端口时保持不变)"
    fi
    
    if [ "$type_to_modify" = "hysteria2" ] && [ -f "$METADATA_FILE" ] && jq -e --arg tag "$tag_to_modify" 'has($tag)' "$METADATA_FILE" >/dev/null 2>&1; then
        hop_info=$(jq -r --arg tag "$tag_to_modify" '.[$tag].portHopping // ""' "$METADATA_FILE" 2>/dev/null)
        hop_mode=$(jq -r --arg tag "$tag_to_modify" '.[$tag].portHoppingMode // ""' "$METADATA_FILE" 2>/dev/null)
        if [ -n "$hop_info" ] && [ -z "$hop_mode" ]; then
            if jq -e --arg prefix "${tag_to_modify}-hop-" '.inbounds[] | select(.tag | startswith($prefix))' "$CONFIG_FILE" >/dev/null 2>&1; then
                hop_mode="native"
            else
                hop_mode="nftables"
            fi
        fi
    fi
    
    read -p "请输入新的端口号: " new_port
    
    # 验证端口
    if [[ ! "$new_port" =~ ^[0-9]+$ ]] || [ "$new_port" -lt 1 ] || [ "$new_port" -gt 65535 ]; then
        _error "无效的端口号！"
        return
    fi
    
    if [ "$new_port" -eq "$old_port" ]; then
        _warning "新端口与当前端口相同，无需修改。"
        return
    fi
    if [ "$old_client_port" = "$old_port" ]; then
        new_client_port="$new_port"
    else
        new_client_port="$old_client_port"
    fi
    
    local listen_proto="tcp"
    [[ "$type_to_modify" == "hysteria2" || "$type_to_modify" == "tuic" ]] && listen_proto="udp"
    [ "$type_to_modify" = "shadowsocks" ] && listen_proto="tcp+udp"
    if _check_port_conflict "$new_port" "$listen_proto" "false" "$tag_to_modify"; then return; fi

    if [[ "$type_to_modify" == "hysteria2" || "$type_to_modify" == "tuic" ]]; then
        local new_port_hop_conflict
        new_port_hop_conflict=$(_find_udp_hop_conflict_in_range "$new_port" "$new_port" "$tag_to_modify")
        if [ -n "$new_port_hop_conflict" ]; then
            local c_tag c_name c_range c_mode
            IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$new_port_hop_conflict"
            _error "新端口 ${new_port} 落在已有 HY2 端口跳跃范围 ${c_range} 内。"
            _error "冲突节点: ${c_name} (${c_tag}, ${c_mode})。请换端口。"
            return
        fi
    fi
    
    if [ -n "$hop_info" ]; then
        _info "检测到当前 HY2 节点启用了端口跳跃 (${hop_mode:-unknown}): ${hop_info}"
        read -p "请输入新的端口跳跃范围（直接回车保留原范围，输入 none 关闭）: " hop_range_input
        if [ -z "$hop_range_input" ]; then
            final_hop_info="$hop_info"
        elif [ "$hop_range_input" = "none" ]; then
            final_hop_info=""
        else
            if [[ ! "$hop_range_input" =~ ^[0-9]+-[0-9]+$ ]]; then
                _error "端口跳跃范围格式无效，应为 start-end。"
                return
            fi
            final_hop_start="${hop_range_input%-*}"
            final_hop_end="${hop_range_input#*-}"
            if [ "$final_hop_start" -lt 1 ] || [ "$final_hop_end" -gt 65535 ] || [ "$final_hop_start" -gt "$final_hop_end" ]; then
                _error "端口跳跃范围无效。"
                return
            fi
            local pf_conflict
            pf_conflict=$(_find_pf_udp_conflict_in_range "$final_hop_start" "$final_hop_end")
            if [ -n "$pf_conflict" ]; then
                local c_port c_name c_net c_target
                IFS=$'\t' read -r c_port c_name c_net c_target <<< "$pf_conflict"
                _error "端口跳跃范围 ${hop_range_input} 覆盖了已有 ${c_net} 端口转发入口 ${c_port}（${c_name} -> ${c_target}）。"
                _error "请调整跳跃范围或先删除/修改该端口转发规则。"
                return
            fi
            local hop_conflict
            hop_conflict=$(_find_udp_hop_conflict_in_range "$final_hop_start" "$final_hop_end" "$tag_to_modify")
            if [ -n "$hop_conflict" ]; then
                local c_tag c_name c_range c_mode
                IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
                _error "端口跳跃范围 ${hop_range_input} 与已有跳跃范围 ${c_range} 重叠。"
                _error "冲突节点: ${c_name} (${c_tag}, ${c_mode})。请调整跳跃范围。"
                return
            fi
            final_hop_info="$hop_range_input"
        fi
    fi
    
    if [ -n "$final_hop_info" ]; then
        final_hop_start="${final_hop_info%-*}"
        final_hop_end="${final_hop_info#*-}"
        if [ "$hop_mode" = "native" ] && [ $((final_hop_end - final_hop_start + 1)) -gt 1000 ]; then
            _error "原生 HY2 跳跃最多允许 1000 个端口；当前范围包含 $((final_hop_end - final_hop_start + 1)) 个。"
            return 1
        fi
    fi

    local modify_lock_owned="false"
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" != "1" ]; then
        if ! command -v flock &>/dev/null; then
            _error "缺少 flock，拒绝无锁修改节点端口。"
            return 1
        fi
        exec 8>"${SINGBOX_DIR}/.singboxlite.lock" || return 1
        if ! _flock_wait 8 30; then exec 8>&-; _error "等待状态锁超时。"; return 1; fi
        export SINGBOXLITE_LOCK_HELD=1
        modify_lock_owned="true"
    fi

    local modify_backup_dir modify_restart_attempted=0
    modify_backup_dir=$(mktemp -d /tmp/.singbox-modify-port.XXXXXX) || {
        if [ "$modify_lock_owned" = "true" ]; then export SINGBOXLITE_LOCK_HELD=0; flock -u 8; exec 8>&-; fi
        return 1
    }
    if ! _main_create_tx_snapshot "$modify_backup_dir"; then
        _error "无法完整创建改端口事务快照，操作尚未开始。"
        rm -rf -- "$modify_backup_dir"
        if [ "$modify_lock_owned" = "true" ]; then export SINGBOXLITE_LOCK_HELD=0; flock -u 8; exec 8>&-; fi
        return 1
    fi
    local modify_committed=0
    trap 'modify_rc=$?; trap - EXIT INT TERM; if [ "$modify_committed" -ne 1 ]; then if ! _rollback_port_modify_state "$modify_backup_dir" "$modify_restart_attempted"; then modify_rc=1; fi; fi; if [ "$modify_lock_owned" = "true" ]; then export SINGBOXLITE_LOCK_HELD=0; flock -u 8; exec 8>&-; fi; exit "$modify_rc"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    _validate_protected_yaml_metadata || return 1

    # 用户交互留在锁外；持锁后必须重新读取并严格比对所选对象，拒绝基于旧状态提交。
    local locked_count locked_node locked_type locked_port locked_detour locked_metadata locked_fields
    local locked_hop_info="" locked_hop_mode=""
    locked_count=$(jq -r --arg tag "$tag_to_modify" '[.inbounds[]? | select(.tag == $tag)] | length' "$CONFIG_FILE" 2>/dev/null) || return 1
    [ "$locked_count" = "1" ] || { _error "目标节点在选择后已删除或 tag 不唯一，请重新操作。"; return 1; }
    locked_node=$(jq -c --arg tag "$tag_to_modify" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" 2>/dev/null) || return 1
    locked_fields=$(printf '%s' "$locked_node" | jq -r '[.type // "", (.listen_port // "" | tostring), (.detour // "")] | @tsv') || return 1
    IFS=$'\t' read -r locked_type locked_port locked_detour <<< "$locked_fields"
    if [ "$locked_type" != "$type_to_modify" ] || [ "$locked_port" != "$old_port" ] || [ "$locked_detour" != "$selected_detour" ]; then
        _error "目标节点的类型、旧端口或 detour 在选择后已变化，请重新操作。"
        return 1
    fi
    _is_argo_inbound_tag "$tag_to_modify" && { _error "目标已变为 Argo 受保护节点，拒绝修改。"; return 1; }
    [[ "$tag_to_modify" == *"-hop-"* ]] && { _error "端口跳跃辅助节点不能单独修改。"; return 1; }
    _is_shadowtls_inner_tag "$tag_to_modify" && { _error "ShadowTLS 内层节点不能单独修改。"; return 1; }
    if [ "$type_to_modify" = "shadowtls" ]; then
        [ "$(jq -r --arg tag "$shadowtls_inner_tag" '[.inbounds[]? | select(.tag == $tag)] | length' "$CONFIG_FILE" 2>/dev/null)" = "1" ] || {
            _error "ShadowTLS 内层节点在选择后发生变化，拒绝修改。"
            return 1
        }
    fi
    locked_metadata=$(jq -cS --arg tag "$tag_to_modify" '.[$tag] // {}' "$METADATA_FILE" 2>/dev/null) || return 1
    if [ "$locked_metadata" != "$selected_metadata" ]; then
        _error "目标节点元数据在选择后已变化，请重新操作。"
        return 1
    fi
    if [ "$type_to_modify" = "hysteria2" ]; then
        locked_hop_info=$(printf '%s' "$locked_metadata" | jq -r '.portHopping // empty') || return 1
        locked_hop_mode=$(printf '%s' "$locked_metadata" | jq -r '.portHoppingMode // empty') || return 1
        if [ -n "$locked_hop_info" ] && [ -z "$locked_hop_mode" ]; then
            if jq -e --arg prefix "${tag_to_modify}-hop-" '.inbounds[]? | select((.tag // "") | startswith($prefix))' "$CONFIG_FILE" >/dev/null 2>&1; then
                locked_hop_mode="native"
            else
                locked_hop_mode="nftables"
            fi
        fi
        if [ "$locked_hop_info" != "$hop_info" ] || [ "$locked_hop_mode" != "$hop_mode" ]; then
            _error "目标节点的端口跳跃状态在选择后已变化，请重新操作。"
            return 1
        fi
    fi

    # 锁内重新执行所有端口和跳跃范围冲突检查，消除交互期间的 TOCTOU。
    if _check_port_conflict "$new_port" "$listen_proto" "false" "$tag_to_modify"; then
        _error "新端口在等待锁期间出现冲突，已取消修改。"
        return 1
    fi
    if [[ "$type_to_modify" == "hysteria2" || "$type_to_modify" == "tuic" ]]; then
        local locked_new_port_hop_conflict
        locked_new_port_hop_conflict=$(_find_udp_hop_conflict_in_range "$new_port" "$new_port" "$tag_to_modify")
        [ -z "$locked_new_port_hop_conflict" ] || { _error "新端口在等待锁期间落入其他 HY2 跳跃范围，已取消修改。"; return 1; }
    fi
    if [ -n "$final_hop_info" ]; then
        local locked_pf_conflict locked_hop_conflict
        locked_pf_conflict=$(_find_pf_udp_conflict_in_range "$final_hop_start" "$final_hop_end")
        [ -z "$locked_pf_conflict" ] || { _error "新跳跃范围在等待锁期间出现端口转发冲突，已取消修改。"; return 1; }
        locked_hop_conflict=$(_find_udp_hop_conflict_in_range "$final_hop_start" "$final_hop_end" "$tag_to_modify")
        [ -z "$locked_hop_conflict" ] || { _error "新跳跃范围在等待锁期间与其他节点冲突，已取消修改。"; return 1; }
    fi

    local proposed_new_tag proposed_new_inner proposed_old_proxy_name proposed_new_proxy_name
    proposed_new_tag=$(_replace_port_token "$tag_to_modify" "$old_port" "$new_port")
    if [ "$proposed_new_tag" != "$tag_to_modify" ] && jq -e --arg tag "$proposed_new_tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" >/dev/null 2>&1; then
        _error "新 tag 已被其他节点占用: $proposed_new_tag"
        return 1
    fi
    if [ "$proposed_new_tag" != "$tag_to_modify" ] && jq -e --arg tag "$proposed_new_tag" 'has($tag)' "$METADATA_FILE" >/dev/null 2>&1; then
        _error "新 tag 已被其他元数据占用: $proposed_new_tag"
        return 1
    fi
    if [ "$type_to_modify" = "shadowtls" ]; then
        if [[ "$shadowtls_inner_tag" == "$tag_to_modify"* ]]; then
            proposed_new_inner="${proposed_new_tag}${shadowtls_inner_tag#${tag_to_modify}}"
        else
            proposed_new_inner=$(_replace_port_token "$shadowtls_inner_tag" "$old_port" "$new_port")
        fi
        if [ "$proposed_new_inner" != "$shadowtls_inner_tag" ] && jq -e --arg tag "$proposed_new_inner" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" >/dev/null 2>&1; then
            _error "新的 ShadowTLS 内层 tag 已被占用: $proposed_new_inner"
            return 1
        fi
    fi

    if [ "$proposed_new_tag" != "$tag_to_modify" ] \
        && [[ "$type_to_modify" == "hysteria2" || "$type_to_modify" == "tuic" || "$type_to_modify" == "anytls" ]]; then
        local proposed_old_cert="${SINGBOX_DIR}/${tag_to_modify}.pem"
        local proposed_old_key="${SINGBOX_DIR}/${tag_to_modify}.key"
        local proposed_new_cert="${SINGBOX_DIR}/${proposed_new_tag}.pem"
        local proposed_new_key="${SINGBOX_DIR}/${proposed_new_tag}.key"
        local old_cert_present=0 old_key_present=0
        { [ -e "$proposed_old_cert" ] || [ -L "$proposed_old_cert" ]; } && old_cert_present=1
        { [ -e "$proposed_old_key" ] || [ -L "$proposed_old_key" ]; } && old_key_present=1
        if [ "$old_cert_present" -ne "$old_key_present" ]; then
            _error "旧证书与私钥不成对，拒绝修改端口。"
            return 1
        fi
        if [ "$old_cert_present" -eq 1 ] && { [ ! -f "$proposed_old_cert" ] || [ -L "$proposed_old_cert" ] || [ ! -f "$proposed_old_key" ] || [ -L "$proposed_old_key" ]; }; then
            _error "旧证书或私钥不是可安全迁移的普通文件，拒绝修改端口。"
            return 1
        fi
        if [ -e "$proposed_new_cert" ] || [ -L "$proposed_new_cert" ] || [ -e "$proposed_new_key" ] || [ -L "$proposed_new_key" ]; then
            _error "新 tag 对应的证书或私钥路径已存在，拒绝覆盖。"
            return 1
        fi
    fi

    proposed_old_proxy_name=$(_find_proxy_name "$old_port" "$type_to_modify" "$tag_to_modify")
    if [ -n "$proposed_old_proxy_name" ]; then
        if _is_protected_yaml_name "$proposed_old_proxy_name"; then
            _error "该 Clash 节点名仍被 Argo/Xray/中转共享引用，拒绝原地改名或改端口: $proposed_old_proxy_name"
            return 1
        fi
        proposed_new_proxy_name=$(_replace_port_token "$proposed_old_proxy_name" "$old_client_port" "$new_client_port")
        if [ "$proposed_new_proxy_name" != "$proposed_old_proxy_name" ]; then
            export PROXY_NAME="$proposed_new_proxy_name"
            if ${YQ_BINARY} eval '.proxies[] | select(.name == env(PROXY_NAME)) | .name' "$CLASH_YAML_FILE" 2>/dev/null | grep -Fxq "$proposed_new_proxy_name"; then
                _error "共享 Clash YAML 已存在目标节点名: $proposed_new_proxy_name"
                return 1
            fi
        fi
    fi

    # 在完整 nft 快照之后执行探针；探针清理失败也必须触发整表回滚。
    if [ "$hop_mode" = "nftables" ] && [ -n "$hop_info" ] && [ ! -f "${modify_backup_dir}/nft.available" ]; then
        _error "无法快照 nftables 状态，拒绝修改使用 nftables 端口跳跃的节点。"
        return 1
    fi
    if [ "$hop_mode" = "nftables" ] && [ -n "$final_hop_info" ]; then
        local nft_probe_comment="singboxlite-hy2-hop-probe-$$"
        if ! _nft_apply_redirect_rule add "$final_hop_start" "$final_hop_end" "$new_port" "$nft_probe_comment" \
            || ! _nft_apply_redirect_rule delete "$final_hop_start" "$final_hop_end" "$new_port" "$nft_probe_comment"; then
            _error "新的 HY2 nftables 跳跃规则探针未能完整创建并清理。"
            return 1
        fi
    fi
    
    _info "正在修改端口: ${old_port} -> ${new_port}"
    
    # 1. 修改 config.json 主节点端口（按 tag 精确匹配，避免过滤 hop 子节点后索引错位）
    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .listen_port) = ($port | tonumber)' --arg tag "$tag_to_modify" --arg port "$new_port" || return
    
    # 2. 修改 clash.yaml (全链路同步模式)
    local old_proxy_name="$proposed_old_proxy_name"
    if [ -n "$old_proxy_name" ]; then
        # 生成新名字：将名字中的旧端口替换为新端口
        local new_proxy_name="$proposed_new_proxy_name"
        
        export OLD_NAME="$old_proxy_name"
        export NEW_NAME="$new_proxy_name"
        export NEW_PORT_VAL="$new_client_port"
        
        # 原子改名与改端口
        _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(OLD_NAME)) | .name) = env(NEW_NAME)' || return 1
        _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME)) | .port) = (env(NEW_PORT_VAL)|tonumber)' || return 1
        
        # 全局同步更新所有分组中的引用
        _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxy-groups[].proxies[] | select(. == env(OLD_NAME))) = env(NEW_NAME)' || return 1
        
        if [ -n "$final_hop_info" ]; then
            export NEW_PORTS_VAL="$final_hop_info"
            _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(NEW_NAME)) | .ports) = env(NEW_PORTS_VAL)' || return 1
        elif [ -n "$hop_info" ]; then
            _atomic_modify_yaml "$CLASH_YAML_FILE" 'del(.proxies[] | select(.name == env(NEW_NAME)) | .ports)' || return 1
        fi
        
        _info "Clash 节点名同步: ${old_proxy_name} -> ${new_proxy_name}"
    fi
    
    # 3. 同步更新元数据中的备注名与 HY2 跳跃状态。分享链接在所有
    # 服务端、YAML 和 tag 变更完成后由统一构建器重新生成。
    if [ -f "$METADATA_FILE" ]; then
        if jq -e --arg tag "$tag_to_modify" 'has($tag)' "$METADATA_FILE" >/dev/null 2>&1; then
            local current_meta_name
            current_meta_name=$(jq -r --arg tag "$tag_to_modify" '.[$tag].name // ""' "$METADATA_FILE")
            if [ -n "$current_meta_name" ]; then
                local new_meta_name
                new_meta_name=$(_replace_port_token "$current_meta_name" "$old_client_port" "$new_client_port")
                if [ "$new_meta_name" != "$current_meta_name" ]; then
                    _atomic_modify_json "$METADATA_FILE" '.[$tag].name = $name' --arg tag "$tag_to_modify" --arg name "$new_meta_name" || return
                fi
            fi
            _atomic_modify_json "$METADATA_FILE" '.[$tag].clientPort = ($port | tonumber)' --arg tag "$tag_to_modify" --arg port "$new_client_port" || return
            if [ -n "$hop_info" ]; then
                if [ -n "$final_hop_info" ]; then
                    _atomic_modify_json "$METADATA_FILE" '.[$tag].portHopping = $hop' --arg tag "$tag_to_modify" --arg hop "$final_hop_info" || return
                    if [ -n "$hop_mode" ]; then
                        _atomic_modify_json "$METADATA_FILE" '.[$tag].portHoppingMode = $mode' --arg tag "$tag_to_modify" --arg mode "$hop_mode" || return
                    fi
                else
                    _atomic_modify_json "$METADATA_FILE" 'del(.[$tag].portHopping, .[$tag].portHoppingMode)' --arg tag "$tag_to_modify" || return
                fi
            fi
        fi
    fi

    # 4. 通用 tag 重命名（所有含端口的 tag 都可能需要更新）
    local new_tag=$(_replace_port_token "$tag_to_modify" "$old_port" "$new_port")
    if [ "$new_tag" != "$tag_to_modify" ]; then
        # 4a. 处理证书文件重命名（仅 Hysteria2, TUIC, AnyTLS 有独立证书）
        if [ "$type_to_modify" == "hysteria2" ] || [ "$type_to_modify" == "tuic" ] || [ "$type_to_modify" == "anytls" ]; then
            local old_cert="${SINGBOX_DIR}/${tag_to_modify}.pem"
            local old_key="${SINGBOX_DIR}/${tag_to_modify}.key"
            local new_cert="${SINGBOX_DIR}/${new_tag}.pem"
            local new_key="${SINGBOX_DIR}/${new_tag}.key"
            if [ -f "$old_cert" ] && [ -f "$old_key" ]; then
                mv -- "$old_cert" "$new_cert" || return 1
                mv -- "$old_key" "$new_key" || return 1
                _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .tls.certificate_path) = $path' --arg tag "$tag_to_modify" --arg path "$new_cert" || return
                _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .tls.key_path) = $path' --arg tag "$tag_to_modify" --arg path "$new_key" || return
            fi
        fi
        
        # 4b. 更新 config.json 中主节点的 tag；ShadowTLS 同步迁移内层 tag 和 detour。
        local new_shadowtls_inner_tag="$shadowtls_inner_tag"
        if [ "$type_to_modify" = "shadowtls" ]; then
            if [[ "$shadowtls_inner_tag" == "$tag_to_modify"* ]]; then
                new_shadowtls_inner_tag="${new_tag}${shadowtls_inner_tag#${tag_to_modify}}"
            else
                new_shadowtls_inner_tag=$(_replace_port_token "$shadowtls_inner_tag" "$old_port" "$new_port")
            fi
            _atomic_modify_json "$CONFIG_FILE" '
                (.inbounds[] | select(.tag == $outer) | .tag) = $new_outer
                | (.inbounds[] | select(.tag == $new_outer) | .detour) = $new_inner
                | (.inbounds[] | select(.tag == $old_inner) | .tag) = $new_inner
                | .route = (.route // {"rules":[]})
                | .route.rules = ((.route.rules // []) | map(
                    if .inbound == $outer then .inbound = $new_outer
                    elif .inbound == $old_inner then .inbound = $new_inner
                    elif ((.inbound // null) | type) == "array" then
                        .inbound |= map(if . == $outer then $new_outer elif . == $old_inner then $new_inner else . end)
                    else . end
                  ))
            ' --arg outer "$tag_to_modify" --arg new_outer "$new_tag" --arg old_inner "$shadowtls_inner_tag" --arg new_inner "$new_shadowtls_inner_tag" || return
        else
            _atomic_modify_json "$CONFIG_FILE" '
                (.inbounds[] | select(.tag == $old) | .tag) = $new
                | .route = (.route // {"rules":[]})
                | .route.rules = ((.route.rules // []) | map(
                    if .inbound == $old then .inbound = $new
                    elif ((.inbound // null) | type) == "array" then .inbound |= map(if . == $old then $new else . end)
                    else . end
                  ))
            ' \
                --arg old "$tag_to_modify" --arg new "$new_tag" || return
        fi
        
        # 4c. 迁移 metadata.json 中的 key (旧tag -> 新tag)
        if [ -f "$METADATA_FILE" ] && jq -e --arg tag "$tag_to_modify" 'has($tag)' "$METADATA_FILE" >/dev/null 2>&1; then
            local meta_content=$(jq --arg tag "$tag_to_modify" '.[$tag]' "$METADATA_FILE")
            if [ "$type_to_modify" = "shadowtls" ]; then
                meta_content=$(printf '%s' "$meta_content" | jq --arg inner "$new_shadowtls_inner_tag" '.inner_tag = $inner')
            fi
            _atomic_modify_json "$METADATA_FILE" 'del(.[$old]) | . + {($new):$meta}' \
                --arg old "$tag_to_modify" --arg new "$new_tag" --argjson meta "$meta_content" || return
        fi
        
        _info "Tag 同步: ${tag_to_modify} -> ${new_tag}"
    fi
    
    # 5. 联动更新端口跳跃规则
    local final_tag="${new_tag:-$tag_to_modify}"
    if [ -n "$hop_info" ]; then
        if [ "$hop_mode" = "nftables" ]; then
            local old_hop_start="${hop_info%-*}"
            local old_hop_end="${hop_info#*-}"

            if [ -n "$final_hop_info" ]; then
                if [ "$final_tag" != "$tag_to_modify" ]; then
                    # 新注释先创建成功，再删除旧规则，始终保留一条可用映射。
                    _nft_apply_redirect_rule add "$final_hop_start" "$final_hop_end" "$new_port" "singboxlite-hy2-hop-${final_tag}" || {
                        _error "创建新的端口跳跃 nftables 规则失败。"
                        return 1
                    }
                    _nft_apply_redirect_rule delete "$old_hop_start" "$old_hop_end" "$old_port" "singboxlite-hy2-hop-${tag_to_modify}" || {
                        _error "删除旧的端口跳跃 nftables 规则失败。"
                        return 1
                    }
                else
                    _nft_apply_redirect_rule delete "$old_hop_start" "$old_hop_end" "$old_port" "singboxlite-hy2-hop-${tag_to_modify}" || {
                        _error "删除旧的端口跳跃 nftables 规则失败。"
                        return 1
                    }
                    if ! _nft_apply_redirect_rule add "$final_hop_start" "$final_hop_end" "$new_port" "singboxlite-hy2-hop-${final_tag}"; then
                        _error "创建新的端口跳跃 nftables 规则失败。"
                        return 1
                    fi
                fi
                _save_nftables_rules || {
                    _error "持久化端口跳跃 nftables 规则失败。"
                    return 1
                }
                _info "已将端口跳跃映射从 ${old_port} 联动更新到 ${new_port}，范围: ${final_hop_info}"
            else
                # === 无新跳跃范围：仅删除旧规则 ===
                _nft_apply_redirect_rule delete "$old_hop_start" "$old_hop_end" "$old_port" "singboxlite-hy2-hop-${tag_to_modify}" || {
                    _error "删除端口跳跃 nftables 规则失败。"
                    return 1
                }
                _save_nftables_rules || {
                    _error "持久化端口跳跃 nftables 规则失败。"
                    return 1
                }
                _info "已移除端口跳跃映射。"
            fi
        elif [ "$hop_mode" = "native" ]; then
            _atomic_modify_json "$CONFIG_FILE" '.inbounds |= map(select((.tag // "") | startswith($prefix) | not))' --arg prefix "${tag_to_modify}-hop-" || return
            if [ -n "$new_tag" ] && [ "$new_tag" != "$tag_to_modify" ]; then
                _atomic_modify_json "$CONFIG_FILE" '.inbounds |= map(select((.tag // "") | startswith($prefix) | not))' --arg prefix "${new_tag}-hop-" || return
            fi
            if [ -n "$final_hop_info" ]; then
                # 证书路径必须沿用主节点 (可能是 [6] 申请的受管证书), 不能重新拼自签路径
                local cert_path key_path
                cert_path=$(jq -r --arg t "$final_tag" '.inbounds[] | select(.tag == $t) | .tls.certificate_path // empty' "$CONFIG_FILE")
                key_path=$(jq -r --arg t "$final_tag" '.inbounds[] | select(.tag == $t) | .tls.key_path // empty' "$CONFIG_FILE")
                [ -n "$cert_path" ] || cert_path="${SINGBOX_DIR}/${final_tag}.pem"
                [ -n "$key_path" ] || key_path="${SINGBOX_DIR}/${final_tag}.key"
                local hy2_password=$(jq -r --arg t "$final_tag" '.inbounds[] | select(.tag == $t) | .users[0].password // ""' "$CONFIG_FILE")
                local hy2_obfs_password=$(jq -r --arg t "$final_tag" '.inbounds[] | select(.tag == $t) | .obfs.password // ""' "$CONFIG_FILE")
                local batch_array="[]"
                local skipped=0
                local p
                for ((p=final_hop_start; p<=final_hop_end; p++)); do
                    if [ "$p" -eq "$new_port" ]; then continue; fi
                    local skip_live="false"
                    if [ "$p" -ge "${hop_info%-*}" ] && [ "$p" -le "${hop_info#*-}" ]; then skip_live="true"; fi
                    # metadata key 已在上方迁移为 final_tag；排除旧 tag 会把节点
                    # 自己的跳跃范围误判为冲突，导致所有原生子入站被跳过。
                    if _check_port_conflict "$p" "udp" "true" "$final_tag" "$skip_live"; then ((skipped++)); continue; fi
                    local hop_tag="${final_tag}-hop-${p}"
                    batch_array=$(echo "$batch_array" | jq --arg t "$hop_tag" --arg p "$p" --arg pw "$hy2_password" --arg cert "$cert_path" --arg key "$key_path" --arg op "$hy2_obfs_password" '. += [{"type":"hysteria2","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"password":$pw}],"tls":{"enabled":true,"alpn":["h3"],"certificate_path":$cert,"key_path":$key}} | if $op != "" then .obfs={"type":"salamander","password":$op} else . end]')
                done
                if [ "$(echo "$batch_array" | jq 'length')" -gt 0 ]; then
                    _merge_new_inbounds "$batch_array" || return
                fi
                _info "已重建原生端口跳跃子节点，范围: ${final_hop_info}"
                if [ "$skipped" -gt 0 ]; then
                    _warning "有 ${skipped} 个跳跃端口因冲突被跳过。"
                fi
            else
                _info "已移除原生端口跳跃子节点。"
            fi
        fi
    fi

    # 不再对旧链接做字符串替换；从最终配置和元数据完整重建，避免端口数字
    # 误伤密码/UUID，也确保证书指纹、SNI、认证信息与 HY2 跳跃参数一致。
    local final_proxy_name="${proposed_new_proxy_name:-$proposed_old_proxy_name}"
    _refresh_modified_node_artifacts "$final_tag" "$final_proxy_name" || return 1
    
    local modify_check_result
    if ! modify_check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
        _error "端口修改后的组合配置校验失败："
        echo "$modify_check_result"
        return 1
    fi
    modify_restart_attempted=1
    if ! _manage_service restart; then
        _error "端口修改后服务重启失败。"
        return 1
    fi
    modify_committed=1
    trap - EXIT INT TERM
    rm -rf -- "$modify_backup_dir" || _warn "端口修改事务快照目录清理失败: $modify_backup_dir"
    if [ "$modify_lock_owned" = "true" ]; then
        export SINGBOXLITE_LOCK_HELD=0
        flock -u 8
        exec 8>&-
    fi
    _success "端口修改成功: ${old_port} -> ${new_port}"
)

_modify_node_apply() (
    local tag="$1" expected_node="$2" expected_metadata="$3" old_proxy_name="$4" action="$5"
    shift 5
    local arg1="${1:-}" arg2="${2:-}" arg3="${3:-}" arg4="${4:-}" arg5="${5:-}"
    local lock_owned="false"
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" != "1" ]; then
        command -v flock >/dev/null 2>&1 || { _error "缺少 flock，拒绝无锁修改节点。"; return 1; }
        exec 8>"${SINGBOX_DIR}/.singboxlite.lock" || return 1
        if ! _flock_wait 8 30; then exec 8>&-; _error "等待状态锁超时。"; return 1; fi
        export SINGBOXLITE_LOCK_HELD=1
        lock_owned="true"
    fi

    local backup_dir restart_attempted=0 restart_needed=0 committed=0
    backup_dir=$(mktemp -d /tmp/.singbox-modify-node.XXXXXX) || return 1
    if ! _main_create_tx_snapshot "$backup_dir"; then
        _error "无法完整创建节点修改事务快照，操作尚未开始。"
        rm -rf -- "$backup_dir"
        if [ "$lock_owned" = "true" ]; then export SINGBOXLITE_LOCK_HELD=0; flock -u 8; exec 8>&-; fi
        return 1
    fi
    export MAIN_CREATE_TX_ACTIVE=1
    if [ -f "${backup_dir}/nft.available" ]; then
        export MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE=1
    else
        export MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE=0
    fi
    trap 'modify_rc=$?; trap - EXIT INT TERM; if [ "$committed" -ne 1 ]; then if ! _restore_full_transaction_snapshot "$backup_dir" "$restart_attempted" "节点修改"; then modify_rc=1; fi; fi; export MAIN_CREATE_TX_ACTIVE=0 MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE=0; if [ "$lock_owned" = "true" ]; then export SINGBOXLITE_LOCK_HELD=0; flock -u 8; exec 8>&-; fi; exit "$modify_rc"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    _validate_protected_yaml_metadata || return 1
    _is_argo_inbound_tag "$tag" && { _error "Argo 节点只能在 Argo 菜单修改。"; return 1; }
    [[ "$tag" == *"-hop-"* ]] && { _error "HY2 跳跃辅助入站不能单独修改。"; return 1; }
    _is_shadowtls_inner_tag "$tag" && { _error "ShadowTLS 内层不能单独修改。"; return 1; }

    local current_node current_metadata variant type port
    current_node=$(jq -cS --arg tag "$tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" 2>/dev/null | head -n 1) || return 1
    current_metadata=$(jq -cS --arg tag "$tag" '.[$tag] // {}' "$METADATA_FILE" 2>/dev/null) || return 1
    if [ "$current_node" != "$expected_node" ] || [ "$current_metadata" != "$expected_metadata" ]; then
        _error "节点在选择后已被其他操作修改，请重新进入菜单。"
        return 1
    fi
    variant=$(_detect_main_node_variant "$tag")
    type=$(printf '%s' "$current_node" | jq -r '.type')
    port=$(printf '%s' "$current_node" | jq -r '.listen_port')
    [ "$variant" != "unsupported" ] || { _error "暂不支持修改该节点类型。"; return 1; }

    case "$action" in
        name)
            if [ -n "$old_proxy_name" ] && [ "$arg1" != "$old_proxy_name" ]; then
                export PROXY_NAME="$arg1"
                if ${YQ_BINARY} eval '.proxies[] | select(.name == env(PROXY_NAME)) | .name' "$CLASH_YAML_FILE" 2>/dev/null | grep -Fxq "$arg1"; then
                    _error "共享 Clash YAML 已存在同名节点: $arg1"
                    return 1
                fi
            fi
            _atomic_modify_json "$METADATA_FILE" '.[$tag].name = $value' --arg tag "$tag" --arg value "$arg1" || return 1
            ;;
        address)
            _atomic_modify_json "$METADATA_FILE" '.[$tag].clientServer = $value' --arg tag "$tag" --arg value "$arg1" || return 1
            ;;
        auth)
            case "$variant" in
                vless-*) _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .users[0].uuid) = $value' --arg tag "$tag" --arg value "$arg1" || return 1 ;;
                trojan-ws-tls|hysteria2|anytls|any-reality)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .users[0].password) = $value' --arg tag "$tag" --arg value "$arg1" || return 1 ;;
                tuic)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .users[0]) |= (.uuid = $uuid | .password = $password)' --arg tag "$tag" --arg uuid "$arg1" --arg password "$arg2" || return 1 ;;
                shadowsocks)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .password) = $value' --arg tag "$tag" --arg value "$arg1" || return 1 ;;
                snell)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .psk) = $value' --arg tag "$tag" --arg value "$arg1" || return 1 ;;
                shadowsocks-shadowtls)
                    local inner_tag
                    inner_tag=$(printf '%s' "$current_node" | jq -r '.detour // empty')
                    [ -n "$inner_tag" ] || { _error "ShadowTLS 内层 tag 缺失。"; return 1; }
                    _atomic_modify_json "$CONFIG_FILE" '
                        (.inbounds[] | select(.tag == $tag) | .users[0].password) = $outer
                        | (.inbounds[] | select(.tag == $inner) | .password) = $inner_password
                    ' --arg tag "$tag" --arg inner "$inner_tag" --arg outer "$arg1" --arg inner_password "$arg2" || return 1
                    ;;
                socks)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .users[0]) |= (.username = $username | .password = $password)' --arg tag "$tag" --arg username "$arg1" --arg password "$arg2" || return 1 ;;
            esac
            restart_needed=1
            ;;
        identity)
            case "$variant" in
                vless-reality|any-reality)
                    _atomic_modify_json "$CONFIG_FILE" '
                        (.inbounds[] | select(.tag == $tag) | .tls.server_name) = $sni
                        | (.inbounds[] | select(.tag == $tag) | .tls.reality.handshake.server) = $sni
                    ' --arg tag "$tag" --arg sni "$arg1" || return 1
                    ;;
                shadowsocks-shadowtls)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .handshake.server) = $sni' --arg tag "$tag" --arg sni "$arg1" || return 1
                    ;;
                vless-ws-tls|vless-grpc-tls|trojan-ws-tls|anytls|hysteria2|tuic)
                    local cert_path key_path skip_verify
                    if [ "$arg2" = "self_signed" ]; then
                        cert_path="${SINGBOX_DIR}/${tag}.pem"
                        key_path="${SINGBOX_DIR}/${tag}.key"
                        _generate_self_signed_cert "$arg1" "$cert_path" "$key_path" || return 1
                        skip_verify="true"
                    else
                        cert_path="$arg3"
                        key_path="$arg4"
                        skip_verify="$arg5"
                        _validate_tls_key_pair "$cert_path" "$key_path" || return 1
                    fi
                    _atomic_modify_json "$CONFIG_FILE" '
                        (.inbounds[] | select(.tag == $tag) | .tls) |=
                            (.server_name = $sni | .certificate_path = $cert | .key_path = $key)
                    ' --arg tag "$tag" --arg sni "$arg1" --arg cert "$cert_path" --arg key "$key_path" || return 1
                    if [ -n "$old_proxy_name" ]; then
                        export OLD_NAME="$old_proxy_name" NODE_SKIP_VERIFY="$skip_verify"
                        _atomic_modify_yaml "$CLASH_YAML_FILE" '(.proxies[] | select(.name == env(OLD_NAME)))."skip-cert-verify" = (env(NODE_SKIP_VERIFY) == "true")' || return 1
                    fi
                    ;;
            esac
            restart_needed=1
            ;;
        transport)
            case "$variant" in
                vless-ws-tls|trojan-ws-tls)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .transport.path) = $value' --arg tag "$tag" --arg value "$arg1" || return 1 ;;
                vless-grpc-tls)
                    _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .transport.service_name) = $value' --arg tag "$tag" --arg value "$arg1" || return 1 ;;
                *) _error "该节点没有可修改的传输路径。"; return 1 ;;
            esac
            restart_needed=1
            ;;
        reality_keys)
            [[ "$variant" == "vless-reality" || "$variant" == "any-reality" ]] || return 1
            local keypair private_key public_key short_id
            keypair=$(${SINGBOX_BIN} generate reality-keypair) || return 1
            private_key=$(printf '%s\n' "$keypair" | awk '/PrivateKey/ {print $2; exit}')
            public_key=$(printf '%s\n' "$keypair" | awk '/PublicKey/ {print $2; exit}')
            short_id=$(${SINGBOX_BIN} generate rand --hex 8) || return 1
            [ -n "$private_key" ] && [ -n "$public_key" ] && [ -n "$short_id" ] || { _error "Reality 密钥生成失败。"; return 1; }
            _atomic_modify_json "$CONFIG_FILE" '
                (.inbounds[] | select(.tag == $tag) | .tls.reality.private_key) = $private
                | (.inbounds[] | select(.tag == $tag) | .tls.reality.short_id) = [$sid]
            ' --arg tag "$tag" --arg private "$private_key" --arg sid "$short_id" || return 1
            _atomic_modify_json "$METADATA_FILE" '.[$tag] |= (. + {publicKey:$public,shortId:$sid})' --arg tag "$tag" --arg public "$public_key" --arg sid "$short_id" || return 1
            restart_needed=1
            ;;
        hy2_obfs)
            [ "$variant" = "hysteria2" ] || return 1
            if [ -n "$arg1" ]; then
                _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag) | .obfs) = {type:"salamander",password:$password}' --arg tag "$tag" --arg password "$arg1" || return 1
                _atomic_modify_json "$METADATA_FILE" '.[$tag].obfsPassword = $password' --arg tag "$tag" --arg password "$arg1" || return 1
            else
                _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag)) |= del(.obfs)' --arg tag "$tag" || return 1
                _atomic_modify_json "$METADATA_FILE" 'del(.[$tag].obfsPassword)' --arg tag "$tag" || return 1
            fi
            restart_needed=1
            ;;
        hy2_bandwidth)
            [ "$variant" = "hysteria2" ] || return 1
            _atomic_modify_json "$METADATA_FILE" '.[$tag] |= (. + {up:$up,down:$down})' --arg tag "$tag" --arg up "$arg1" --arg down "$arg2" || return 1
            ;;
        hy2_hop)
            [ "$variant" = "hysteria2" ] || return 1
            local old_hop old_mode start end count pf_conflict hop_conflict new_mode=""
            old_hop=$(printf '%s' "$current_metadata" | jq -r '.portHopping // empty')
            old_mode=$(printf '%s' "$current_metadata" | jq -r '.portHoppingMode // empty')
            if [ -n "$old_hop" ] && [ -z "$old_mode" ]; then
                if jq -e --arg prefix "${tag}-hop-" '.inbounds[]? | select((.tag // "") | startswith($prefix))' "$CONFIG_FILE" >/dev/null 2>&1; then old_mode="native"; else old_mode="nftables"; fi
            fi
            if [ -n "$arg1" ]; then
                start="${arg1%-*}"; end="${arg1#*-}"; count=$((end - start + 1))
                pf_conflict=$(_find_pf_udp_conflict_in_range "$start" "$end" || true)
                [ -z "$pf_conflict" ] || { _error "跳跃范围覆盖已有端口转发入口。"; return 1; }
                hop_conflict=$(_find_udp_hop_conflict_in_range "$start" "$end" "$tag" || true)
                [ -z "$hop_conflict" ] || { _error "跳跃范围与其他 HY2 节点冲突。"; return 1; }
            fi
            _atomic_modify_json "$CONFIG_FILE" '.inbounds |= map(select((((.tag // "") | startswith($prefix))) | not))' --arg prefix "${tag}-hop-" || return 1
            if [ "$old_mode" = "nftables" ] && [ -n "$old_hop" ]; then
                _nft_apply_redirect_rule delete "${old_hop%-*}" "${old_hop#*-}" "$port" "singboxlite-hy2-hop-${tag}" || return 1
            fi
            if [ -n "$arg1" ]; then
                if _nft_apply_redirect_rule add "$start" "$end" "$port" "singboxlite-hy2-hop-${tag}" && _save_nftables_rules; then
                    new_mode="nftables"
                else
                    _nft_delete_rules_by_comment "singboxlite-hy2-hop-${tag}" >/dev/null 2>&1 || true
                    [ "$count" -le 1000 ] || { _error "当前环境不能使用 nftables，原生跳跃最多允许 1000 个端口。"; return 1; }
                    local main_node password obfs_password cert_path key_path batch_array="[]" p hop_tag
                    main_node=$(jq -c --arg tag "$tag" '.inbounds[] | select(.tag == $tag)' "$CONFIG_FILE")
                    password=$(printf '%s' "$main_node" | jq -r '.users[0].password')
                    obfs_password=$(printf '%s' "$main_node" | jq -r '.obfs.password // empty')
                    cert_path=$(printf '%s' "$main_node" | jq -r '.tls.certificate_path')
                    key_path=$(printf '%s' "$main_node" | jq -r '.tls.key_path')
                    for ((p=start; p<=end; p++)); do
                        [ "$p" -eq "$port" ] && continue
                        _check_port_conflict "$p" "udp" "true" "$tag" && continue
                        hop_tag="${tag}-hop-${p}"
                        batch_array=$(printf '%s' "$batch_array" | jq --arg t "$hop_tag" --argjson p "$p" --arg pw "$password" --arg cert "$cert_path" --arg key "$key_path" --arg op "$obfs_password" '. += [{type:"hysteria2",tag:$t,listen:"::",listen_port:$p,users:[{password:$pw}],tls:{enabled:true,alpn:["h3"],certificate_path:$cert,key_path:$key}} | if $op != "" then .obfs={type:"salamander",password:$op} else . end]') || return 1
                    done
                    _atomic_modify_json "$CONFIG_FILE" '.inbounds += $nodes' --argjson nodes "$batch_array" || return 1
                    new_mode="native"
                fi
                _atomic_modify_json "$METADATA_FILE" '.[$tag] |= (. + {portHopping:$hop,portHoppingMode:$mode})' --arg tag "$tag" --arg hop "$arg1" --arg mode "$new_mode" || return 1
            else
                [ "$old_mode" != "nftables" ] || _save_nftables_rules || return 1
                _atomic_modify_json "$METADATA_FILE" 'del(.[$tag].portHopping, .[$tag].portHoppingMode)' --arg tag "$tag" || return 1
            fi
            restart_needed=1
            ;;
        snell_version)
            [ "$variant" = "snell" ] || return 1
            case "$arg1" in
                5|6) ;;
                *) _error "Snell 版本仅支持 5 / 6。"; return 1 ;;
            esac
            # v6 要求 psk 12-255 字节; 手动改过短 psk 的节点切过去会启动失败, 先挡住
            if [ "$arg1" = "6" ]; then
                local snell_psk_len
                snell_psk_len=$(printf '%s' "$(printf '%s' "$current_node" | jq -r '.psk // empty')" | wc -c | tr -d ' ')
                [ "${snell_psk_len:-0}" -ge 12 ] || { _error "当前 psk 只有 ${snell_psk_len} 字节, 切到 v6 需要 12 字节以上, 请先修改认证信息。"; return 1; }
                # v6 用 mode 取代 v5 的 obfs_mode, 两个字段互斥
                _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag)) |= (.version = 6 | .mode = "default" | del(.obfs_mode))' --arg tag "$tag" || return 1
            else
                _atomic_modify_json "$CONFIG_FILE" '(.inbounds[] | select(.tag == $tag)) |= (.version = 5 | .obfs_mode = "none" | del(.mode))' --arg tag "$tag" || return 1
            fi
            restart_needed=1
            ;;
        *) _error "未知节点修改动作。"; return 1 ;;
    esac

    # HY2 原生跳跃的所有子入站必须跟随主节点的密码、混淆和证书变化。
    if [ "$variant" = "hysteria2" ]; then
        local main_after hy2_password hy2_obfs cert_after key_after sni_after
        main_after=$(jq -c --arg tag "$tag" '.inbounds[] | select(.tag == $tag)' "$CONFIG_FILE") || return 1
        hy2_password=$(printf '%s' "$main_after" | jq -r '.users[0].password')
        hy2_obfs=$(printf '%s' "$main_after" | jq -r '.obfs.password // empty')
        cert_after=$(printf '%s' "$main_after" | jq -r '.tls.certificate_path')
        key_after=$(printf '%s' "$main_after" | jq -r '.tls.key_path')
        sni_after=$(printf '%s' "$main_after" | jq -r '.tls.server_name // empty')
        _atomic_modify_json "$CONFIG_FILE" '
            .inbounds |= map(
                if ((.tag // "") | startswith($prefix)) then
                    .users = [{password:$password}]
                    | .tls.certificate_path = $cert | .tls.key_path = $key
                    | if $sni != "" then .tls.server_name = $sni else . end
                    | if $obfs != "" then .obfs = {type:"salamander",password:$obfs} else del(.obfs) end
                else . end)
        ' --arg prefix "${tag}-hop-" --arg password "$hy2_password" --arg obfs "$hy2_obfs" --arg cert "$cert_after" --arg key "$key_after" --arg sni "$sni_after" || return 1
    fi

    _refresh_modified_node_artifacts "$tag" "$old_proxy_name" || return 1
    local check_result
    if ! check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
        _error "节点修改后的组合配置校验失败："
        echo "$check_result"
        return 1
    fi
    if [ "$restart_needed" -eq 1 ]; then
        restart_attempted=1
        _manage_service restart || { _error "节点修改后服务重启失败。"; return 1; }
    fi
    committed=1
    trap - EXIT INT TERM
    rm -rf -- "$backup_dir" || _warn "节点修改事务快照清理失败: $backup_dir"
    export MAIN_CREATE_TX_ACTIVE=0 MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE=0
    if [ "$lock_owned" = "true" ]; then export SINGBOXLITE_LOCK_HELD=0; flock -u 8; exec 8>&-; fi
    _success "节点修改已保存并通过配置校验。"
)

_confirm_node_change() {
    local confirm=""
    if ! read -r -p "确认保存并应用本次修改？[y/N]: " confirm; then
        _info "输入已结束 (EOF)，修改已取消。"
        return 1
    fi
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        _info "修改已取消。"
        return 1
    fi
    _modify_node_apply "$@"
}

_modify_node() {
    local primary_nodes node i=1 num count index tag type port display_name proxy_name variant
    local tags=() types=() ports=() names=()
    primary_nodes=$(_list_main_primary_inbounds)
    [ -n "$primary_nodes" ] || { _warning "当前没有可修改的主节点。"; return; }
    _info "--- 修改直连节点配置 ---"
    while IFS= read -r node; do
        [ -n "$node" ] || continue
        IFS=$'\t' read -r tag type port <<< "$(printf '%s' "$node" | jq -r '[.tag,.type,(.listen_port|tostring)] | @tsv')"
        proxy_name=$(_find_proxy_name "$port" "$type" "$tag")
        display_name=$(jq -r --arg tag "$tag" '.[$tag].name // empty' "$METADATA_FILE" 2>/dev/null)
        display_name=${display_name:-${proxy_name:-$tag}}
        tags+=("$tag"); types+=("$type"); ports+=("$port"); names+=("$display_name")
        variant=$(_detect_main_node_variant "$tag")
        echo -e "  ${CYAN}${i})${NC} ${display_name} (${YELLOW}${variant}${NC}) @ ${GREEN}${port}${NC}"
        ((i++))
    done <<< "$primary_nodes"
    read -r -p "请输入要修改的节点编号 (输入 0 返回): " num
    [[ "$num" =~ ^[0-9]+$ ]] || { _error "请输入有效编号。"; return 1; }
    [ "$num" -ne 0 ] || return
    count=${#tags[@]}; [ "$num" -le "$count" ] || { _error "编号超出范围。"; return 1; }
    index=$((10#$num - 1)); tag=${tags[$index]}; type=${types[$index]}; port=${ports[$index]}; display_name=${names[$index]}
    variant=$(_detect_main_node_variant "$tag")
    proxy_name=$(_find_proxy_name "$port" "$type" "$tag")
    local expected_node expected_metadata choice
    expected_node=$(jq -cS --arg tag "$tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE") || return 1
    expected_metadata=$(jq -cS --arg tag "$tag" '.[$tag] // {}' "$METADATA_FILE") || return 1

    echo ""
    _info "当前节点: ${display_name} (${variant})"
    echo "  1) 修改节点名称"
    echo "  2) 修改客户端连接地址"
    echo "  3) 修改监听端口"
    case "$variant" in
        tuic) echo "  4) 修改 UUID 和密码" ;;
        shadowsocks-shadowtls) echo "  4) 修改 ShadowTLS 与内部 SS 密码" ;;
        socks) echo "  4) 修改用户名和密码" ;;
        snell) echo "  4) 修改 PSK (预共享密钥)" ;;
        *) echo "  4) 修改认证信息" ;;
    esac
    case "$variant" in
        vless-reality|any-reality|shadowsocks-shadowtls) echo "  5) 修改伪装域名/SNI" ;;
        vless-ws-tls|vless-grpc-tls|trojan-ws-tls|anytls|hysteria2|tuic) echo "  5) 修改 SNI 与证书" ;;
        snell) echo "  5) 切换协议版本 (v5 / v6)" ;;
    esac
    case "$variant" in
        vless-reality|any-reality) echo "  6) 重新生成 Reality 密钥和 Short ID" ;;
        vless-ws-tls|trojan-ws-tls) echo "  6) 修改 WebSocket 路径" ;;
        vless-grpc-tls) echo "  6) 修改 gRPC serviceName" ;;
        hysteria2) echo "  6) 修改 Salamander 混淆"; echo "  7) 修改端口跳跃"; echo "  8) 修改客户端带宽参数" ;;
    esac
    echo "  0) 返回"
    read -r -p "请选择修改项: " choice

    local value value2 current method cert_choice cert_path key_path skip_verify confirm
    case "$choice" in
        1)
            read -r -p "请输入新节点名称: " value
            [ -n "$value" ] && [[ "$value" != *$'\n'* ]] || { _error "节点名称不能为空或包含换行。"; return 1; }
            _info "节点名称: ${display_name} -> ${value}"
            _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" name "$value"
            ;;
        2)
            current=$(jq -r --arg tag "$tag" '.[$tag].clientServer // empty' "$METADATA_FILE")
            [ -n "$current" ] || current=$(_get_proxy_field "$proxy_name" '.server // ""')
            read -r -p "请输入新的客户端连接地址 (当前: ${current}): " value
            value=$(_normalize_client_server "$value")
            [ -n "$value" ] && [[ "$value" != *[[:space:]]* ]] && [[ "$value" != *"://"* ]] || { _error "连接地址格式无效，请只输入 IP 或域名。"; return 1; }
            _info "客户端连接地址: ${current} -> ${value}"
            _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" address "$value"
            ;;
        3) _modify_port "$tag" ;;
        4)
            case "$variant" in
                vless-*)
                    read -r -p "请输入新 UUID (回车随机生成): " value; value=${value:-$(${SINGBOX_BIN} generate uuid)}
                    [[ "$value" =~ ^[0-9A-Fa-f-]{36}$ ]] || { _error "UUID 格式无效。"; return 1; }
                    ;;
                trojan-ws-tls|hysteria2|anytls|any-reality)
                    read -r -s -p "请输入新密码 (回车随机生成): " value; echo ""; value=${value:-$(${SINGBOX_BIN} generate rand --hex 16)}
                    ;;
                tuic)
                    read -r -p "请输入新 UUID (回车随机生成): " value; value=${value:-$(${SINGBOX_BIN} generate uuid)}
                    [[ "$value" =~ ^[0-9A-Fa-f-]{36}$ ]] || { _error "UUID 格式无效。"; return 1; }
                    read -r -s -p "请输入新密码 (回车随机生成): " value2; echo ""; value2=${value2:-$(${SINGBOX_BIN} generate rand --hex 16)}
                    ;;
                shadowsocks)
                    method=$(printf '%s' "$expected_node" | jq -r '.method')
                    read -r -s -p "请输入新密钥/密码 (回车按当前算法随机生成): " value; echo ""
                    [ -n "$value" ] || value=$(_generate_shadowsocks_password "$method") || return 1
                    ;;
                shadowsocks-shadowtls)
                    read -r -s -p "请输入新 ShadowTLS 密码 (回车随机生成): " value; echo ""; value=${value:-$(${SINGBOX_BIN} generate rand --hex 16)}
                    read -r -s -p "请输入新内部 SS 密钥 (回车随机生成): " value2; echo ""; value2=${value2:-$(${SINGBOX_BIN} generate rand --base64 32)}
                    ;;
                snell)
                    read -r -s -p "请输入新 PSK (回车随机生成 32 位十六进制): " value; echo ""
                    value=${value:-$(${SINGBOX_BIN} generate rand --hex 16)}
                    [[ ${#value} -ge 12 && ${#value} -le 255 ]] || { _error "PSK 长度必须在 12-255 字节之间。"; return 1; }
                    ;;
                socks)
                    read -r -p "请输入新用户名 (回车随机生成): " value; value=${value:-$(${SINGBOX_BIN} generate rand --hex 8)}
                    read -r -s -p "请输入新密码 (回车随机生成): " value2; echo ""; value2=${value2:-$(${SINGBOX_BIN} generate rand --hex 16)}
                    ;;
            esac
            [ -n "$value" ] || { _error "认证信息不能为空。"; return 1; }
            _info "认证信息将被更新（新凭据不会在确认信息中显示）。"
            _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" auth "$value" "$value2"
            ;;
        5)
            case "$variant" in
                vless-reality|any-reality)
                    current=$(printf '%s' "$expected_node" | jq -r '.tls.reality.handshake.server // .tls.server_name // empty')
                    read -r -p "请输入新伪装域名/SNI (当前: ${current}): " value
                    [[ "$value" =~ ^[A-Za-z0-9._-]+$ ]] || { _error "域名/SNI 格式无效。"; return 1; }
                    _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" identity "$value"
                    ;;
                shadowsocks-shadowtls)
                    current=$(printf '%s' "$expected_node" | jq -r '.handshake.server // empty')
                    read -r -p "请输入新伪装域名 (当前: ${current}): " value
                    [[ "$value" =~ ^[A-Za-z0-9._-]+$ ]] || { _error "伪装域名格式无效。"; return 1; }
                    _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" identity "$value"
                    ;;
                vless-ws-tls|vless-grpc-tls|trojan-ws-tls|anytls|hysteria2|tuic)
                    current=$(printf '%s' "$expected_node" | jq -r '.tls.server_name // empty')
                    [ -n "$current" ] || current=$(_get_proxy_field "$proxy_name" '.sni // .servername // ""')
                    read -r -p "请输入新 SNI/证书域名 (当前: ${current}): " value
                    [[ "$value" =~ ^[A-Za-z0-9._-]+$ ]] || { _error "域名/SNI 格式无效。"; return 1; }
                    echo "  1) 重新生成脚本管理的自签证书"
                    echo "  2) 使用已申请证书 (Let's Encrypt, 自动续期)"
                    echo "  3) 使用自定义证书和私钥"
                    read -r -p "请选择证书方式 [1-3] (默认: 1): " cert_choice; cert_choice=${cert_choice:-1}
                    if [ "$cert_choice" = "1" ]; then
                        _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" identity "$value" self_signed
                    elif [ "$cert_choice" = "2" ]; then
                        if ! _cert_managed_select; then
                            _error "没有可用的已申请证书，请先到 [1]→[7] 申请证书。"
                            return 1
                        fi
                        value="$_CERT_SEL_DOMAIN"
                        _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" identity "$value" custom "$_CERT_SEL_CERT" "$_CERT_SEL_KEY" false
                    elif [ "$cert_choice" = "3" ]; then
                        read -r -p "请输入证书完整路径: " cert_path
                        read -r -p "请输入私钥完整路径: " key_path
                        _validate_tls_key_pair "$cert_path" "$key_path" || return 1
                        read -r -p "客户端是否跳过证书链验证？[y/N]: " confirm
                        skip_verify=false; [[ "$confirm" =~ ^[Yy]$ ]] && skip_verify=true
                        _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" identity "$value" custom "$cert_path" "$key_path" "$skip_verify"
                    else
                        _error "无效选择。"; return 1
                    fi
                    ;;
                snell)
                    current=$(printf '%s' "$expected_node" | jq -r '.version // 5 | tostring')
                    echo "  当前版本: v${current}"
                    echo "  1) v5  (线路层等价 v4, Surge / 小火箭 / Stash / mihomo 都支持)"
                    echo "  2) v6  (新版, 客户端要求高, 与 v5 不互通)"
                    read -r -p "请选择 [1-2] (回车保持不变): " value2
                    case "$value2" in
                        1) value=5 ;;
                        2) value=6 ;;
                        "") value="$current" ;;
                        *) _error "无效选择。"; return 1 ;;
                    esac
                    if [ "$value" = "$current" ]; then _info "协议版本未变化 (v${current})。"; sleep 1; return 0; fi
                    _info "协议版本: v${current} -> v${value} (客户端需同步更新)"
                    _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" snell_version "$value"
                    ;;
                *) _error "该节点没有 SNI/证书修改项。"; return 1 ;;
            esac
            ;;
        6)
            case "$variant" in
                vless-reality|any-reality)
                    read -r -p "重新生成后旧客户端将立即失效，确认继续？[y/N]: " confirm
                    [[ "$confirm" =~ ^[Yy]$ ]] || return
                    _modify_node_apply "$tag" "$expected_node" "$expected_metadata" "$proxy_name" reality_keys
                    ;;
                vless-ws-tls|trojan-ws-tls)
                    current=$(printf '%s' "$expected_node" | jq -r '.transport.path // "/"')
                    read -r -p "请输入新 WebSocket 路径 (当前: ${current}): " value
                    [ -n "$value" ] || { _error "路径不能为空。"; return 1; }; [[ "$value" == /* ]] || value="/$value"
                    _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" transport "$value"
                    ;;
                vless-grpc-tls)
                    current=$(printf '%s' "$expected_node" | jq -r '.transport.service_name // empty')
                    read -r -p "请输入新 gRPC serviceName (当前: ${current}): " value
                    [ -n "$value" ] && [[ "$value" != *[[:space:]]* ]] || { _error "serviceName 不能为空或包含空白。"; return 1; }
                    _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" transport "$value"
                    ;;
                hysteria2)
                    echo "  1) 开启/重新生成 Salamander 密码"; echo "  2) 关闭混淆"
                    read -r -p "请选择 [1-2]: " value2
                    if [ "$value2" = "1" ]; then read -r -s -p "请输入混淆密码 (回车随机): " value; echo ""; value=${value:-$(${SINGBOX_BIN} generate rand --hex 16)}; elif [ "$value2" = "2" ]; then value=""; else _error "无效选择。"; return 1; fi
                    _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" hy2_obfs "$value"
                    ;;
                *) _error "该节点没有此修改项。"; return 1 ;;
            esac
            ;;
        7)
            [ "$variant" = "hysteria2" ] || { _error "该节点没有端口跳跃。"; return 1; }
            current=$(jq -r --arg tag "$tag" '.[$tag].portHopping // "未启用"' "$METADATA_FILE")
            read -r -p "请输入新跳跃范围 start-end，输入 none 关闭 (当前: ${current}): " value
            if [ "$value" = "none" ]; then value=""; else
                [[ "$value" =~ ^([0-9]+)-([0-9]+)$ ]] || { _error "范围格式无效。"; return 1; }
                [ "${BASH_REMATCH[1]}" -ge 1 ] && [ "${BASH_REMATCH[2]}" -le 65535 ] && [ "${BASH_REMATCH[1]}" -le "${BASH_REMATCH[2]}" ] || { _error "跳跃范围无效。"; return 1; }
            fi
            _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" hy2_hop "$value"
            ;;
        8)
            [ "$variant" = "hysteria2" ] || { _error "该节点没有带宽参数。"; return 1; }
            read -r -p "请输入客户端上行 Mbps: " value
            read -r -p "请输入客户端下行 Mbps: " value2
            [[ "$value" =~ ^[0-9]+$ && "$value2" =~ ^[0-9]+$ ]] && [ "$value" -ge 1 ] && [ "$value2" -ge 1 ] || { _error "带宽必须是正整数。"; return 1; }
            _confirm_node_change "$tag" "$expected_node" "$expected_metadata" "$proxy_name" hy2_bandwidth "$value" "$value2"
            ;;
        0) return ;;
        *) _error "无效选择。"; return 1 ;;
    esac
}

# --- 更新管理脚本 ---
# SX: CRLF 行尾自愈 —— Windows 上传的 .sh 若带 CRLF, Linux 下 `bash -n` 必报语法错误。
#     后果是 [18] 进阶脚本被"拒绝执行"后闪回主菜单、[13] 整组更新被拒绝覆盖 (都只来得及看一眼就被 clear)。
#     下载完成后、执行之前统一把 CRLF 转回 LF。
_ensure_lf() {
    local f="$1" tmp sz_old sz_new
    [ -f "$f" ] || return 1
    tmp=$(mktemp "${f}.crlf.XXXXXX") || return 1
    # 不依赖 grep 的文本/二进制模式差异: 直接比字节数, 少了的就是 CR
    if ! LC_ALL=C tr -d '\r' < "$f" > "$tmp"; then
        rm -f -- "$tmp"
        return 1
    fi
    sz_old=$(wc -c < "$f" 2>/dev/null | tr -d ' ')
    sz_new=$(wc -c < "$tmp" 2>/dev/null | tr -d ' ')
    if [ -z "$sz_old" ] || [ -z "$sz_new" ] || [ "$sz_new" -eq "$sz_old" ]; then
        rm -f -- "$tmp"
        return 0
    fi
    chmod 755 "$tmp" 2>/dev/null || true
    if ! mv -f -- "$tmp" "$f"; then
        rm -f -- "$tmp"
        return 1
    fi
    _warn "已修正 CRLF 行尾: $(basename "$f") (${sz_old} → ${sz_new} 字节)"
    return 0
}

_download_bash_script_atomic() {
    local url="$1" target="$2" label="${3:-脚本}"
    [[ "$url" == https://* ]] || { _error "拒绝从非 HTTPS 地址下载 ${label}。"; return 1; }
    mkdir -p "$(dirname "$target")" || return 1
    local tmp
    tmp=$(mktemp "$(dirname "$target")/.${label}.new.XXXXXX") || return 1
    # SX: no-cache 头强制 CDN 回源 —— 绕过 raw.githubusercontent.com 的 Fastly 缓存, 推送后立即可更新
    if ! wget -qO "$tmp" --header='Cache-Control: no-cache' "$url" || [ ! -s "$tmp" ]; then
        rm -f "$tmp"
        _error "${label} 下载失败或内容为空。"
        return 1
    fi
    # SX: 先转 LF 再校验 —— 否则上游只要有一个 CRLF 文件, 这里就会误判成语法错误
    if ! _ensure_lf "$tmp"; then
        rm -f "$tmp"
        _error "${label} 行尾规范化失败。"
        return 1
    fi
    # SX修复: 兼容 #!/bin/bash 与 #!/usr/bin/env bash 两种 shebang (cf_lite.sh 用后者, 曾导致整组更新被永久拒绝)
    if ! head -n 1 "$tmp" | grep -qE '^#!/(bin/bash|usr/bin/env bash)' || ! bash -n "$tmp" 2>/dev/null; then
        rm -f "$tmp"
        _error "${label} 未通过 Bash 脚本格式/语法校验，已拒绝覆盖。"
        return 1
    fi
    chmod 755 "$tmp" || { rm -f "$tmp"; return 1; }
    mv -f "$tmp" "$target" || { rm -f "$tmp"; return 1; }
}

# SX: 点分版本比较 (1.0/1.1 兼容) —— 返回 lt / gt / eq; awk 通用 (GNU/mawk/busybox 均可)
_ver_cmp() {
    awk -v _a="$1" -v _b="$2" 'BEGIN{
        n=split(_a,pa,"."); m=split(_b,pb,"."); if(m>n)n=m;
        for(i=1;i<=n;i++){a=pa[i]+0; b=pb[i]+0;
            if(a<b){print "lt"; exit} else if(a>b){print "gt"; exit}}
        print "eq"}'
}

_update_script_locked() {
    _info "--- 更新脚本 ---"

    if [ "$SCRIPT_UPDATE_URL" == "YOUR_GITHUB_RAW_URL_HERE/singbox.sh" ]; then
        _error "错误：您尚未在脚本中配置 SCRIPT_UPDATE_URL 变量。"
        _warning "请编辑此脚本，找到 SCRIPT_UPDATE_URL 并填入您正确的 GitHub raw 链接。"
        return 1
    fi

    local cache_bust downloaded_version script_name script_path script_url stage backup i j
    local names=("singbox.sh" "advanced_relay.sh" "parser.sh" "cf_lite.sh" "singbox-lite_tunnel.sh")
    local targets=("$SELF_SCRIPT_PATH")
    local urls=()
    local stages=() backups=() had_original=()
    cache_bust=$(date +%s)

    # SX: 先用 GitHub API 取 main HEAD sha, 按 sha 下载 —— sha 内容不可变, 天然绕过 CDN 缓存, 且全组文件同一版本
    # (raw 的 ?v=时间戳 与 no-cache 头均被 Fastly 忽略, 推送后数分钟内 main 引用仍返回旧版)
    local head_sha raw_sha_base
    head_sha=$(wget -qO- --timeout=15 --tries=1 --header='Accept: application/vnd.github+json' --header='User-Agent: sx-lite-updater' \
        "${GITHUB_REPO_API}/commits/main" 2>/dev/null | jq -r '.sha // empty' 2>/dev/null)
    if [ -n "$head_sha" ]; then
        raw_sha_base="https://raw.githubusercontent.com/XIEBROxzz/sx-cf-lite/${head_sha}"
        _info "仓库 HEAD: ${head_sha:0:10} (按 commit sha 下载, 绕过 CDN 缓存)"
        urls+=("${raw_sha_base}/singbox.sh")
    else
        _warning "GitHub API 获取 HEAD 失败, 回退 main 引用 (CDN 缓存可能滞后数分钟)..."
        urls+=("${SCRIPT_UPDATE_URL}?v=${cache_bust}")
    fi

    for script_name in "${names[@]:1}"; do
        script_path="${SINGBOX_DIR}/${script_name}"
        # 与实际执行路径一致：开发/当前目录存在时优先更新它，否则更新生产副本。
        [ -f "${SCRIPT_DIR}/${script_name}" ] && script_path="${SCRIPT_DIR}/${script_name}"
        targets+=("$script_path")
        if [ -n "$head_sha" ]; then
            urls+=("${raw_sha_base}/${script_name}")
        else
            urls+=("${GITHUB_RAW_BASE}/${script_name}?v=${cache_bust}")
        fi
    done

    _info "正在预下载并校验全部脚本组件..."
    for i in "${!names[@]}"; do
        script_name=${names[$i]}
        script_path=${targets[$i]}
        script_url=${urls[$i]}
        mkdir -p "$(dirname "$script_path")" || return 1
        stage=$(mktemp "$(dirname "$script_path")/.${script_name}.stage.XXXXXX") || return 1
        rm -f -- "$stage"
        if ! _download_bash_script_atomic "$script_url" "$stage" "$script_name"; then
            rm -f -- "$stage" "${stages[@]}"
            _error "脚本组件 ${script_name} 下载或校验失败；本地文件均未修改。"
            return 1
        fi
        stages+=("$stage")
    done

    downloaded_version=$(sed -n 's/^export SCRIPT_VERSION="\([^"]*\)".*/\1/p' "${stages[0]}" | head -n 1)
    if [ -z "$downloaded_version" ]; then
        rm -f -- "${stages[@]}"
        _error "下载的主脚本缺少 SCRIPT_VERSION，已拒绝更新。"
        return 1
    fi
    # SX v1.0: 版本比较改为 _ver_cmp (点分), 保留防降级语义 —— 仓库版本低于本地则拒绝
    case "$(_ver_cmp "$SCRIPT_VERSION" "$downloaded_version")" in
        gt)
            rm -f -- "${stages[@]}"
            _error "仓库版本 v${downloaded_version} 低于本地 v${SCRIPT_VERSION}，已拒绝自动降级。"
            return 1
            ;;
        eq)
            _info "仓库版本与本地一致 (v${SCRIPT_VERSION})，将作为完整性校验重装组件..."
            ;;
        lt|*)
            # 仓库版本高于本地, 正常更新
            ;;
    esac

    # 所有组件都验证成功后再建立回滚副本。任何一个替换失败都会恢复整组文件。
    for i in "${!targets[@]}"; do
        script_path=${targets[$i]}
        if [ -e "$script_path" ] || [ -L "$script_path" ]; then
            backup=$(mktemp "$(dirname "$script_path")/.${names[$i]}.rollback.XXXXXX") || {
                rm -f -- "${stages[@]}" "${backups[@]}"
                return 1
            }
            if ! cp -p -- "$script_path" "$backup"; then
                rm -f -- "$backup" "${stages[@]}" "${backups[@]}"
                return 1
            fi
            backups+=("$backup")
            had_original+=(1)
        else
            backups+=("")
            had_original+=(0)
        fi
    done

    local commit_failed=0
    for i in "${!targets[@]}"; do
        if ! chmod 755 "${stages[$i]}" || ! mv -f -- "${stages[$i]}" "${targets[$i]}"; then
            commit_failed=1
            break
        fi
    done
    if [ "$commit_failed" -ne 0 ]; then
        _error "脚本组提交失败，正在恢复更新前的全部组件。"
        for j in "${!targets[@]}"; do
            if [ "${had_original[$j]}" -eq 1 ] && [ -n "${backups[$j]}" ]; then
                mv -f -- "${backups[$j]}" "${targets[$j]}" 2>/dev/null || true
            else
                rm -f -- "${targets[$j]}"
            fi
        done
        rm -f -- "${stages[@]}" "${backups[@]}"
        return 1
    fi

    rm -f -- "${stages[@]}" "${backups[@]}"
    _success "脚本组件已作为一个事务完成更新：v${SCRIPT_VERSION} -> v${downloaded_version}"

    # yq 是独立工具，不参与脚本文件事务；失败时明确提示，不伪报全部成功。
    if ! _install_yq; then
        _warning "脚本已更新，但 yq 检查/更新失败，请检查网络后重试。"
    fi

    _info "请重新运行脚本以应用所有变更："
    echo -e "${YELLOW}bash ${SELF_SCRIPT_PATH}${NC}"
    return 0
}

_update_script() {
    _with_state_lock _update_script_locked
    local rc=$?
    [ "$rc" -eq 0 ] && exit 0
    return "$rc"
}

# 守卫函数：检查 sing-box 核心是否已安装
_require_singbox() {
    if [ ! -f "${SINGBOX_BIN}" ]; then
        # SX: 未装核心 → 直接自动安装, 不再提示用户去菜单
        _info "未检测到 Sing-box 核心, 自动安装中..."
        if ! _do_update_singbox latest; then
            _error "Sing-box 核心自动安装失败, 请到主菜单 [15] 手动安装或检查网络。"
            return 1
        fi
    fi
    return 0
}

# [安装/更新 Sing-box 核心] — 最新稳定版或永久固定 v1.13.21
_install_or_update_singbox() {
    local auto_target="${1:-}"
    if [ -n "$auto_target" ]; then
        case "$auto_target" in
            latest)
                if _singbox_core_is_locked; then
                    _error "当前核心已固定为 v${SINGBOX_FIXED_VERSION}，不允许升级到其他版本。"
                    return 1
                fi
                _do_update_singbox latest
                return $?
                ;;
            fixed)
                if ! _singbox_core_is_locked; then
                    _warn "安装完成后，脚本将永久锁定 v${SINGBOX_FIXED_VERSION}，后续菜单不再允许核心升级。"
                fi
                _do_update_singbox "$SINGBOX_FIXED_VERSION"
                return $?
                ;;
            *) _error "无效的 sing-box 安装目标: $auto_target"; return 1 ;;
        esac
    fi
    local current_ver="未安装" choice confirm
    if [ -f "${SINGBOX_BIN}" ]; then
        current_ver=$(${SINGBOX_BIN} version 2>/dev/null | head -n1 | awk '{print $3}')
        [ -n "$current_ver" ] || current_ver="未知"
    fi

    clear
    echo -e "${CYAN}"
    echo '  ╔═══════════════════════════════════════╗'
    echo '  ║       安装/更新 Sing-box 核心         ║'
    echo '  ╚═══════════════════════════════════════╝'
    echo -e "${NC}"
    if [ "$current_ver" = "未安装" ]; then
        echo -e "  当前版本: ${YELLOW}未安装${NC}"
    else
        echo -e "  当前版本: ${GREEN}v${current_ver}${NC}"
    fi

    if _singbox_core_is_locked; then
        echo -e "  版本策略: ${YELLOW}固定 v${SINGBOX_FIXED_VERSION}（禁止升级）${NC}"
        if [ "$current_ver" != "$SINGBOX_FIXED_VERSION" ]; then
            _warn "检测到固定锁与当前核心版本不一致，请选择 [2] 恢复固定版。"
        fi
    else
        echo -e "  版本策略: ${GREEN}跟随最新稳定版${NC}"
    fi
    echo ""
    echo -e "    ${GREEN}[1]${NC} 安装/更新最新稳定版"
    echo -e "    ${GREEN}[2]${NC} 安装固定版 v${SINGBOX_FIXED_VERSION}（安装后禁止升级）"
    echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
    echo ""
    read -r -p "  请选择 [0-2]: " choice
    case "$choice" in
        1)
            if _singbox_core_is_locked; then
                _error "当前核心已固定为 v${SINGBOX_FIXED_VERSION}，不允许升级到其他版本。"
                _info "如需修复或重装，请选择 [2] 重新安装固定版。"
                return 1
            fi
            _do_update_singbox latest
            ;;
        2)
            if ! _singbox_core_is_locked; then
                _warn "安装完成后，脚本将永久锁定 v${SINGBOX_FIXED_VERSION}，后续菜单不再允许核心升级。"
                read -r -p "  确认安装并锁定固定版？(y/N): " confirm
                [[ "$confirm" =~ ^[Yy]$ ]] || { _info "已取消固定版安装。"; return 0; }
            fi
            _do_update_singbox "$SINGBOX_FIXED_VERSION"
            ;;
        0) return 0 ;;
        *) _error "无效输入，请选择 [0-2]。"; return 1 ;;
    esac
}

# 执行 sing-box 核心的安装/更新
_do_update_singbox() {
    local install_target="${1:-latest}"
    if [ "$install_target" = "latest" ] && _singbox_core_is_locked; then
        _error "固定版锁已启用，拒绝执行 sing-box 核心升级。"
        return 1
    fi
    case "$install_target" in
        latest|"$SINGBOX_FIXED_VERSION") ;;
        *) _error "无效的 sing-box 安装目标: ${install_target}"; return 1 ;;
    esac

    _info "--- 安装/更新 Sing-box 核心 ---"
    # 更新核心时复用已验证的依赖缓存，避免在 128M 容器中再次触发 apk
    # 的高峰内存占用；缓存缺项时 _install_dependencies 仍会自愈安装。
    _install_dependencies
    if ! _install_sing_box "$install_target"; then
        _error "Sing-box 核心安装/更新失败。"
        return 1
    fi

    _success "sing-box 核心已暂存，正在执行配置和服务验证。"
    if [ ! -f "${CONFIG_FILE}" ] || [ ! -f "${CLASH_YAML_FILE}" ]; then
        _info "检测到主配置文件缺失，正在初始化..."
        _initialize_config_files || { _rollback_singbox_binary; return 1; }
    fi
    _init_relay_config
    _ensure_relay_config || { _rollback_singbox_binary; return 1; }
    _secure_state_permissions

    local check_result
    if ! check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
        _error "新核心未通过 config.json + relay.json 组合校验，正在恢复旧核心："
        echo "$check_result"
        _rollback_singbox_binary
        return 1
    fi

    _create_service_files
    _setup_log_cleanup
    _info "正在启动/重启 [主] 服务 (sing-box)..."
    if ! _manage_service restart; then
        _error "新核心启动失败，正在恢复旧核心。"
        _rollback_singbox_binary
        if [ -x "$SINGBOX_BIN" ]; then _manage_service restart >/dev/null 2>&1 || true; fi
        return 1
    fi

    if [ "$install_target" = "$SINGBOX_FIXED_VERSION" ]; then
        if ! _write_singbox_core_lock; then
            _error "固定版本锁写入失败，正在恢复旧核心。"
            _manage_service stop >/dev/null 2>&1 || true
            _rollback_singbox_binary
            if [ -x "$SINGBOX_BIN" ]; then _manage_service restart >/dev/null 2>&1 || true; fi
            return 1
        fi
        _secure_state_permissions
    fi
    _commit_singbox_binary
    if [ "$install_target" = "$SINGBOX_FIXED_VERSION" ]; then
        _success "[主] 服务已使用固定核心 v${SINGBOX_FIXED_VERSION} 启动，版本升级锁已生效。"
    else
        _success "[主] 服务已使用最新稳定核心 v${SINGBOX_STAGED_VERSION:-未知} 启动，更新已提交。"
    fi
}

# --- 进阶功能 (子脚本) ---
_advanced_features() {
    local script_name="advanced_relay.sh"
    local script_path="${SINGBOX_DIR}/${script_name}"
    
    _info "正在进入进阶功能，脚本路径: ${script_path}"
    
    # 优先检测当前目录 (开发者/测试点优先)
    if [ -f "$SCRIPT_DIR/$script_name" ]; then
        script_path="$SCRIPT_DIR/$script_name"
        _info "使用当前目录脚本: ${script_path}"
    fi

    # 如果都不存在，则下载
    if [ ! -f "$script_path" ]; then
        _info "本地未检测到进阶脚本，正在尝试下载..."
        local download_url="${GITHUB_RAW_BASE}/${script_name}"
        
        if _download_bash_script_atomic "$download_url" "$script_path" "$script_name"; then
            _success "下载成功！"
        else
            _error "下载失败！请检查网络或确认 GitHub 仓库地址。"
            # 清理可能的空文件
            rm -f "$script_path"
            return 1
        fi
    fi

    # 执行脚本
    if [ -f "$script_path" ]; then
        _info "正在执行脚本: ${script_path}"
        # SX: 本地已有副本可能是历史 CRLF 版本 —— 就地修正, 免得被下面的语法检查一票否决
        _ensure_lf "$script_path" || _warn "行尾规范化失败, 若语法检查不通过请手动重装该文件"
        if ! bash -n "$script_path" 2>/dev/null; then
            _error "进阶脚本未通过 Bash 语法检查，已拒绝执行: ${script_path}"
            _error "请尝试手动执行以下命令获取错误信息:"
            _error "bash -n \"${script_path}\""
            return 1
        fi
        # 赋予权限并执行
        chmod 755 "$script_path"
        _info "脚本执行完成，正在启动进阶功能..."
        bash "$script_path"
        local exit_code=$?
        if [ $exit_code -ne 0 ]; then
            _error "进阶脚本执行失败，退出码: $exit_code"
            _error "请尝试手动执行以下命令获取错误信息:"
            _error "\"${script_path}\""
            _error "或者查看系统日志: journalctl -u sing-box-relay.service"
            return 1
        fi
        _success "进阶功能已正常退出"
    else
        _error "找不到进阶脚本文件: ${script_path}"
        _error "请确保脚本文件存在于以下位置之一:"
        _error "1. 当前目录: ${SCRIPT_DIR}/${script_name}"
        _error "2. 默认目录: ${SINGBOX_DIR}/${script_name}"
        return 1
    fi
}

_main_menu() {
    while true; do
        clear
        # ASCII Logo
        echo -e "${CYAN}"
        echo '  ____  _             ____            '
        echo ' / ___|(_)_ __   __ _| __ )  _____  __'
        echo ' \___ \| | '\''_ \ / _` |  _ \ / _ \ \/ /'
        echo '  ___) | | | | | (_| | |_) | (_) >  < '
        echo ' |____/|_|_| |_|\__, |____/ \___/_/\_\'
        echo '                |___/    Lite Manager '
        echo -e "${NC}"
        
        # 版本标题
        # 快捷命令提示 (替代旧版本横幅)
        echo "  ┌─────────────────── 快捷命令 ───────────────────┐"
        echo -e "  │  ${CYAN}sx${NC} = 主菜单   ${CYAN}s${NC} = 固定隧道   ${CYAN}x${NC} = CF 橙云中转  │"
        echo "  └────────────────────────────────────────────────┘"
        echo -e "  ${CYAN}版本: v${SCRIPT_VERSION}${NC}"
        echo -e "${NC}"
        echo ""
        
        # 获取系统信息
        local os_info="未知"
        if [ -f /etc/os-release ]; then
            os_info=$(grep -E "^PRETTY_NAME=" /etc/os-release 2>/dev/null | cut -d'"' -f2 | head -1)
            [ -z "$os_info" ] && os_info=$(grep -E "^NAME=" /etc/os-release 2>/dev/null | cut -d'"' -f2 | head -1)
        fi
        [ -z "$os_info" ] && os_info=$(uname -s)
        
        # 获取 Sing-box 版本和状态
        local sb_version=""
        local service_status="○ 未知"
        if [ -f "$SINGBOX_BIN" ]; then
            sb_version=" v$($SINGBOX_BIN version 2>/dev/null | head -n1 | awk '{print $3}')"
            if _singbox_core_is_locked; then
                sb_version="${sb_version} [固定]"
            fi
            if [ "$INIT_SYSTEM" == "systemd" ]; then
                if systemctl is-active --quiet sing-box 2>/dev/null; then
                    service_status="${GREEN}● 运行中${NC}"
                else
                    service_status="${RED}○ 已停止${NC}"
                fi
            elif [ "$INIT_SYSTEM" == "openrc" ]; then
                if rc-service sing-box status 2>/dev/null | grep -q "started"; then
                    service_status="${GREEN}● 运行中${NC}"
                else
                    service_status="${RED}○ 已停止${NC}"
                fi
            elif [ "$INIT_SYSTEM" == "direct" ]; then
                if _is_pid_file_running_cmd "$PID_FILE" "$SINGBOX_BIN"; then
                    service_status="${GREEN}● 运行中${NC}"
                else
                    service_status="${RED}○ 已停止${NC}"
                fi
            fi
        else
            service_status="${RED}○ 未安装${NC}"
        fi
        
        # 获取 Argo 状态 (修复 Alpine/BusyBox 的 ps 截断问题：优先使用 PID 文件检测)
        local argo_status="${RED}○ 未安装${NC}"
        if [ -f "$CLOUDFLARED_BIN" ]; then
            local argo_running=false
            # 先迁移元数据中记录的旧 /tmp PID，再遍历受保护运行目录。
            if [ -s "$ARGO_METADATA_FILE" ]; then
                local argo_port
                while IFS= read -r argo_port; do
                    [[ "$argo_port" =~ ^[0-9]+$ ]] || continue
                    _migrate_legacy_argo_state "$argo_port" >/dev/null 2>&1 || true
                done < <(jq -r '.[].local_port // empty' "$ARGO_METADATA_FILE" 2>/dev/null)
            fi
            # 方式1 (精准): 遍历 PID 文件，与守护进程 _argo_keepalive 使用相同的检测方式
            for pid_file in "$RUNTIME_DIR"/argo-*.pid; do
                [ -f "$pid_file" ] || continue
                local pid=$(cat "$pid_file" 2>/dev/null)
                if _is_pid_running_cmd "$pid" "$CLOUDFLARED_BIN"; then
                    argo_running=true
                    break
                fi
            done
            # 方式2 (兜底): PID 文件不存在时，尝试 pgrep 或 ps 匹配进程名
            if [ "$argo_running" = false ]; then
                if command -v pgrep &>/dev/null; then
                    pgrep -x cloudflared &>/dev/null && argo_running=true
                elif ps w 2>/dev/null | grep -v "grep" | grep -q "cloudflared"; then
                    argo_running=true
                fi
            fi
            if [ "$argo_running" = true ]; then
                argo_status="${GREEN}● 运行中${NC}"
            else
                argo_status="${YELLOW}○ 已安装 (未运行)${NC}"
            fi
        fi
        
        # 获取 CF-A 状态 (CF-A 入站并入主 config, 节点数按 cfa-* tag 统计)
        local cf_nodes; cf_nodes=$(jq '[.inbounds[]? | select((.tag // "") | startswith("cfa-"))] | length' "$CONFIG_FILE" 2>/dev/null || echo 0)
        cf_nodes=${cf_nodes:-0}
        local cfa_status=""
        if [ "${cf_nodes:-0}" -gt 0 ] && [ -f "$SINGBOX_BIN" ]; then
            cfa_status=" |  CF-A: ${cf_nodes}节点 (随主服务)"
        fi
        
        echo -e "  系统: ${CYAN}${os_info}${NC}  |  模式: ${CYAN}${INIT_SYSTEM}${NC}"
        echo -e "  Sing-box${CYAN}${sb_version}${NC}: ${service_status}  |  Argo: ${argo_status}${cfa_status}"
        # SX: 本机地址一览 (读网卡, 瞬时; 双栈有则都显示)
        echo -e "  本机 IP: ${CYAN}$(_local_ip_line)${NC}"
        echo ""
        
        # 节点管理
        echo -e "  ${CYAN}【节点管理】${NC}"
        echo -e "    ${GREEN}[1]${NC} 创建直连节点(singbox)   ${GREEN}[2]${NC} 一键套CF"
        echo -e "    ${GREEN}[3]${NC} 查看节点链接（全局）    ${GREEN}[4]${NC} 删除节点（全局）"
        echo -e "    ${GREEN}[5]${NC} 修改节点配置"
        echo ""

        # 服务控制
        echo -e "  ${CYAN}【服务控制】${NC}"
        echo -e "    ${GREEN}[6]${NC} 重启服务           ${GREEN}[7]${NC} 停止服务"
        echo -e "    ${GREEN}[8]${NC} 查看运行状态       ${GREEN}[9]${NC} 查看实时日志"
        echo -e "    ${GREEN}[10]${NC} 定时重启设置      ${GREEN}[11]${NC} 时间诊断/校时"
        echo ""

        # 配置与更新
        echo -e "  ${CYAN}【配置与更新】${NC}"
        echo -e "    ${GREEN}[12]${NC} 检查配置文件      ${GREEN}[13]${NC} 更新脚本"
        echo -e "    ${GREEN}[14]${NC} DNS 设置"
        echo ""

        # 核心管理
        echo -e "  ${CYAN}【核心管理】${NC}"
        echo -e "    ${GREEN}[15]${NC} 安装/更新 Sing-box 核心"
        echo ""

        # 进阶功能
        echo -e "  ${CYAN}【进阶功能】${NC}"
        echo -e "    ${GREEN}[16]${NC} 落地/中转/第三方节点导入"
        echo -e "    ${GREEN}[17]${NC} CF 节点优选订阅"
        echo ""
        echo -e "  ${CYAN}【维护】${NC}"
        echo -e "    ${RED}[18]${NC} 卸载脚本"
        echo ""
        
        echo -e "  ─────────────────────────────────────────────────"
        echo -e "    ${YELLOW}[0]${NC} 退出脚本"
        echo ""
        
        if ! read -p "  请输入选项 [0-18]: " choice; then
            echo
            exit 0   # SX: stdin 已 EOF (管道/非交互), 直接退出, 免得在 clear 循环里空转
        fi

        local _menu_rc=0
        case $choice in
            1) _require_singbox && _show_add_node_menu ;;
            2) _cf_wrap_menu ;;
            3) _view_nodes_dispatch ;;
            4) _delete_node_dispatch; _pause_back ;;
            5) _require_singbox && _modify_node_dispatch ;;
            6) _service_action_menu "restart" ;;
            7) _service_action_menu "stop" ;;
            # SX: 状态输出必须停留 —— 旧版打印完立刻 return, 下一轮 clear 把它擦掉, 表现为"打不开"
            8) _manage_all_services "status"; _pause_back ;;
            9) _require_singbox && _view_log ;;
            10) _require_singbox && _scheduled_restart_menu ;;
            11) _time_menu ;;
            12) _require_singbox && _check_config; _pause_back ;;
            13) _update_script ;;
            14) _require_singbox && _dns_config_menu ;;
            15) _install_or_update_singbox ;;
            16) _require_singbox && _advanced_features ;;
            17) _cf_preferred_sub ;;
            18) _uninstall ;;
            # SX: 快捷直达 —— s/x 在主菜单内直接拉起对应子界面, 输入 sx 刷新
            sx) : ;;
            s) _quick_launch tunnel ;;
            x) _quick_launch xcf ;;
            0) exit 0 ;;
            *) _error "无效输入，请重试。" ;;
        esac
        _menu_rc=$?
        # SX: 子功能报到失败时先停留 —— 否则下一轮循环顶部的 clear 会把报错瞬间擦掉,
        #     表现为 [18]/[19] 这类"闪一下就回主菜单"。错误详情在这里必读一次。
        if [ "$_menu_rc" -ne 0 ]; then
            echo ""
            _warn "操作未完成 (退出码 ${_menu_rc})，请查看上方提示"
            _pause_back
        fi
        echo
    done
}

# SX: _xray_features (旧 [19] Xray 节点管理) 已移除 —— 其能力由新体系全覆盖:
# ============================================================================
# SX [19] CF节点优选订阅 —— 聚合所有「过 CF CDN」的节点:
#   · CF-B Argo 固定隧道 / Argo 临时隧道 (argo_metadata.json share_link)
#   · CF-A 橙云 VLESS-WSS+OriginRules (/etc/sing-box-cf-lite/state.json .links)
#   直连/Reality 等真实IP节点不纳入 (优选IP对直连无意义)
# 流程: 列出全部 CF 类节点 → 选取(空格分隔,回车=全部) → 直接生成优选订阅 URL
# ============================================================================
# SX: 主菜单内快捷直达 —— bash 拉起对应完整子界面, 退出后自然回到 sx 主菜单
_quick_launch() {
    local which="$1" cand=""
    if [ "$which" = "tunnel" ]; then
        [ -f "${SINGBOX_DIR}/singbox-lite_tunnel.sh" ] && cand="${SINGBOX_DIR}/singbox-lite_tunnel.sh"
        [ -z "$cand" ] && [ -f "${SCRIPT_DIR}/singbox-lite_tunnel.sh" ] && cand="${SCRIPT_DIR}/singbox-lite_tunnel.sh"
    else
        [ -f "${SINGBOX_DIR}/cf_lite.sh" ] && cand="${SINGBOX_DIR}/cf_lite.sh"
        [ -z "$cand" ] && [ -f "${SCRIPT_DIR}/cf_lite.sh" ] && cand="${SCRIPT_DIR}/cf_lite.sh"
    fi
    if [ -z "$cand" ]; then _error "未找到对应脚本, 请先运行 [13] 更新脚本的最新版。"; return 1; fi
    _ensure_lf "$cand" || true   # SX: 历史 CRLF 副本就地修正, 否则 bash 会报 $'\r' 语法错误
    bash "$cand"
}

_cf_preferred_sub() {
    clear
    local PREFERRED_SUB_BASE="https://sub.eooce.xx.kg"
    local proto_arr=() label_arr=() link_arr=()
    local idx=0 row_kind row_name row_link row_proto

    # --- 1. Argo 节点 (固定 + 临时) ---
    if [ -f "$ARGO_METADATA_FILE" ] && [ "$(jq 'length' "$ARGO_METADATA_FILE" 2>/dev/null || echo 0)" -gt 0 ]; then
        while IFS=$'\t' read -r row_kind row_name row_link; do
            [[ -n "$row_link" && "$row_link" != "null" ]] || continue
            [ "$row_kind" == "fixed" ] && kind="CF-B Argo-固定" || kind="CF-B Argo-临时"
            idx=$((idx+1))
            label_arr+=("$kind  $row_name")
            link_arr+=("$row_link")
        done < <(jq -r 'to_entries[] | [.value.type // "temp", (.value.name // .key), (.value.share_link // "")] | @tsv' "$ARGO_METADATA_FILE" 2>/dev/null)
    fi

    # --- 2. CF-A 橙云节点 (VLESS-WSS + OriginRules) ---
    local state_path="/etc/sing-box-cf-lite/state.json"
    if [ -f "$state_path" ]; then
        while IFS=$'\t' read -r row_proto row_link; do
            [[ -n "$row_link" && "$row_link" != "null" ]] || continue
            idx=$((idx+1))
            label_arr+=("CF-A 橙云  $row_proto")
            link_arr+=("$row_link")
        done < <(jq -r '.links // {} | to_entries[] | [.key, .value] | @tsv' "$state_path" 2>/dev/null)
    fi

    [ "$idx" -gt 0 ] || { _error "未检测到任何 CF 类节点 (Argo 固定/临时 或 CF 橙云)。请先用 s/x 部署。"; return 1; }

    echo -e "${CYAN}  ───────── CF 节点优选订阅 ─────────${NC}"
    echo -e "  ${YELLOW}仅列出过 CF CDN 的节点 (直连真实IP节点优选无意义, 不纳入)${NC}"
    echo ""
    local n kind
    for ((n=0; n<idx; n++)); do
        echo -e "  ${GREEN}[$((n+1))]${NC} ${label_arr[$n]}"
        echo -e "      ${CYAN}${link_arr[$n]}${NC}"
    done
    echo ""
    read -p "  选取节点编号 (空格分隔, 回车=全部): " sel
    [ -n "$sel" ] || sel=$(seq -s ' ' 1 "$idx")

    # 服务端实测 (sub.eooce.xx.kg):
    #   · link=<裸链接> 有损 —— ws 的 host/path/sni 全部回填成服务器地址/根路径, 节点不可用
    #   · host/uuid/path 参数模式无损 (host/sni/path 完整保留), 但仅支持 vless、一次一个节点
    #   · 整体 @uri 编码 → 服务端解析失败抛 "Missing host and uuid" (旧版 [19] 失效根因)
    # 因此: vless 节点逐个生成无损参数订阅; 其余协议走 link= 透传并明示局限。
    local sub_enc_url sub_fallback=false items=() one ok=true n1 label1 link1
    _sub_enc() { jq -rnj --arg v "$1" '$v|@uri'; }
    _sub_dec() { local s="${1//+/ }"; printf '%b' "${s//%/\\x}"; }
    for one in $sel; do
        [[ "$one" =~ ^[0-9]+$ && "$one" -ge 1 && "$one" -le "$idx" ]] || { _error "无效选择: ${one}"; ok=false; continue; }
        n1=$((one-1)); label1="${label_arr[$n1]}"; link1="${link_arr[$n1]}"
        local ws_type="" body addr q kv key val uuidv="" hostv="" sniv="" pathv=""
        if [[ "$link1" == vless://* ]]; then
            body="${link1#vless://}"; body="${body%%#*}"
            uuidv="${body%%@*}"; body="${body#*@}"
            if [[ "$body" == *'?'* ]]; then
                addr="${body%%\?*}"; q="${body#*\?}"
            else
                addr="$body"; q=""
            fi
            hostv="${addr%:*}"   # 缺省: ws host/sni = 连接地址 (CF 部署本就 host==address)
            # query 按 '&' 切分 —— for+word-splitting 只切 IFS 空白切不动 '&';
            # 且 bash 5.2+/5.3 对 case 模式里的裸 '&' 会语法报错, 全部用字符串操作实现
            local rest="$q" kv
            while [ -n "$rest" ]; do
                if [ "${rest%%&*}" = "$rest" ]; then
                    kv="$rest"; rest=""
                else
                    kv="${rest%%&*}"
                    rest="${rest#*&}"
                fi
                [ -n "$kv" ] || continue
                key="${kv%%=*}"; val="${kv#*=}"
                case "$key" in
                    host) [ -n "$val" ] && hostv=$(_sub_dec "$val") ;;
                    sni)  [ -n "$val" ] && sniv=$(_sub_dec "$val") ;;
                    path) [ -n "$val" ] && [ "$val" != "/" ] && pathv=$(_sub_dec "$val") ;;
                    type) ws_type="$val" ;;
                esac
            done
            [ -n "$hostv" ] || hostv="$sniv"
        fi
        if [[ "$link1" == vless://* && ( -z "$ws_type" || "$ws_type" == "ws" || "$ws_type" == "xhttp" || "$ws_type" == "httpupgrade" ) ]]; then
            # 无损参数模式 (host/uuid/path)
            sub_enc_url="${PREFERRED_SUB_BASE}/sub?host=$(_sub_enc "$hostv")&uuid=$(_sub_enc "$uuidv")&path=$(_sub_enc "${pathv:-/}")"
        elif [[ "$link1" == vless://* ]]; then
            sub_fallback=true
            sub_enc_url="${PREFERRED_SUB_BASE}/sub?link=$(printf '%s' "$link1" | sed -e 's/#/%23/g' -e 's/?/%3F/g')"
        else
            sub_fallback=true
            sub_enc_url="${PREFERRED_SUB_BASE}/sub?link=$(printf '%s' "$link1" | sed -e 's/#/%23/g' -e 's/?/%3F/g')"
        fi
        items+=("${label1}@@${sub_enc_url}")
    done
    $ok || return 1
    [ ${#items[@]} -gt 0 ] || { _error "未选中任何节点。"; return 1; }

    echo ""
    _success "已生成 CF 优选订阅 (${#items[@]} 条, 每个节点一条):"
    echo ""
    local i2=0 item2 lab2 u2
    for item2 in "${items[@]}"; do
        i2=$((i2+1))
        lab2="${item2%%@@*}"; u2="${item2#*@@}"
        echo -e "  ${GREEN}[${i2}]${NC} ${lab2}"
        echo "      ${u2}"
    done
    [ "$sub_fallback" = true ] && _warn "提示: trojan/ss 等非参数模式入口走 link= 透传, 该入口下 ws host/path/sni 由服务端回填, 可能被服务端重置, 建议以直连地址为准。"
    echo ""
    echo -e "  ${YELLOW}用法:${NC} 导入支持「优选IP订阅」的客户端, 客户端自动测速挑选最快 CF 边缘 IP。"
    # 订阅链接输出后停留, 防主菜单 clear 瞬跳
    read -n 1 -s -r -p "$(echo -e ${YELLOW}"  按任意键返回主菜单..."${NC})"
    echo ""
    return 0
}
#     CF-A 建 → [2] 一键套CF / 看 → [3] / 删 → [4] / 改 → [5]; xray 安装与服务由 cf_lite 自管。

    # 定时重启功能 - 零依赖版本 (Systemd Timer & OpenRC Logic)
    _scheduled_restart_menu() {
        clear
        echo -e "${CYAN}"
        echo '  ╔═══════════════════════════════════════╗'
        echo '  ║         定时重启 sing-box             ║'
        echo '  ╚═══════════════════════════════════════╝'
        echo -e "${NC}"
        echo ""
        
        # [!] 零依赖策略：不再安装 cron
        # 仅简单的环境预判
        if [ "$INIT_SYSTEM" == "direct" ]; then
            _error "未能识别系统初始化环境 (systemd/openrc)，定时重启功能暂不可用。"
            return
        fi

    
    # 获取服务器时间信息
    local server_time=$(date '+%Y-%m-%d %H:%M:%S')
    local server_tz_offset=$(date +%z)  # 如: +0800, +0000, -0500
    local server_tz_name=$(date +%Z 2>/dev/null || echo "Unknown")  # 如: CST, UTC
    
    # 解析时区偏移 (格式: +0800 或 -0500)
    local offset_sign="${server_tz_offset:0:1}"
    local offset_hours="${server_tz_offset:1:2}"
    local offset_mins="${server_tz_offset:3:2}"
    
    # 去除前导零
    offset_hours=$((10#$offset_hours))
    offset_mins=$((10#$offset_mins))
    
    # 计算总偏移分钟数
    local server_offset_mins=$((offset_hours * 60 + offset_mins))
    if [ "$offset_sign" == "-" ]; then
        server_offset_mins=$((-server_offset_mins))
    fi
    
    # 北京时间 = UTC+8 = +480 分钟
    local beijing_offset_mins=480
    local diff_mins=$((beijing_offset_mins - server_offset_mins))
    local diff_hours=$((diff_mins / 60))
    local diff_remaining_mins=$((diff_mins % 60))
    
    # 格式化显示
    local diff_display=""
    if [ $diff_mins -gt 0 ]; then
        diff_display="北京时间比服务器快 ${diff_hours} 小时"
        if [ $diff_remaining_mins -ne 0 ]; then
            diff_display="${diff_display} ${diff_remaining_mins} 分钟"
        fi
    elif [ $diff_mins -lt 0 ]; then
        diff_display="北京时间比服务器慢 $((-diff_hours)) 小时"
        if [ $diff_remaining_mins -ne 0 ]; then
            diff_display="${diff_display} $((-diff_remaining_mins)) 分钟"
        fi
    else
        diff_display="服务器与北京时间同步"
    fi
    
    # 检查当前定时任务状态
    local cron_status="未设置"
    local cron_time=""
    
    if [ "$INIT_SYSTEM" == "systemd" ]; then
        if [ -f "/etc/systemd/system/sing-box-restart.timer" ]; then
            cron_time=$(grep "OnCalendar" /etc/systemd/system/sing-box-restart.timer | cut -d' ' -f2 | cut -d: -f1,2)
            cron_status="已启用 (每天 ${cron_time} 重启 - Systemd)"
        fi
    elif [ "$INIT_SYSTEM" == "openrc" ]; then
        if [ -f "/etc/init.d/sing-box-timer" ] && rc-service sing-box-timer status &>/dev/null; then
            cron_time=$(grep "RESTART_TIME=" /etc/init.d/sing-box-timer | cut -d'"' -f2)
            cron_status="已启用 (每天 ${cron_time} 重启 - OpenRC)"
        fi
    fi
    
    echo -e "  ${CYAN}【服务器时间信息】${NC}"
    echo -e "    当前时间: ${GREEN}${server_time}${NC}"
    echo -e "    时区: ${GREEN}${server_tz_name} (UTC${server_tz_offset})${NC}"
    echo -e "    与北京时间: ${YELLOW}${diff_display}${NC}"
    echo ""
    echo -e "  ${CYAN}【定时重启状态】${NC}"
    if [ "$cron_status" != "未设置" ]; then
        echo -e "    状态: ${GREEN}${cron_status}${NC}"
    else
        echo -e "    状态: ${YELLOW}${cron_status}${NC}"
    fi
    echo ""
    echo -e "  ─────────────────────────────────────────"
    echo -e "    ${GREEN}[1]${NC} 设置定时重启"
    echo -e "    ${GREEN}[2]${NC} 查看当前设置"
    echo -e "    ${RED}[3]${NC} 取消定时重启"
    echo ""
    echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
    echo ""
    
    read -p "  请输入选项 [0-3]: " choice
    
    case $choice in
        1)
            echo ""
            echo -e "  ${CYAN}设置定时重启时间${NC}"
            echo -e "  提示: 输入服务器时区的时间 (24小时制)"
            echo ""
            read -p "  请输入重启时间 (格式 HH:MM, 如 04:30): " restart_time
            
            # 验证时间格式
            if [[ ! "$restart_time" =~ ^([0-1]?[0-9]|2[0-3]):([0-5][0-9])$ ]]; then
                _error "时间格式错误！请使用 HH:MM 格式 (如 04:30)"
                return
            fi
            
            local hour=$(echo "$restart_time" | cut -d: -f1)
            local min=$(echo "$restart_time" | cut -d: -f2)
            local time_str=$(printf "%02d:%02d" "$((10#$hour))" "$((10#$min))")

            if [ "$INIT_SYSTEM" == "systemd" ]; then
                # Systemd Timer 方案
                cat > /etc/systemd/system/sing-box-restart.service <<EOF
[Unit]
Description=Sing-box Scheduled Restart
[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl restart sing-box
EOF
                cat > /etc/systemd/system/sing-box-restart.timer <<EOF
[Unit]
Description=Sing-box Scheduled Restart Timer
[Timer]
OnCalendar=*-*-* ${time_str}:00
Persistent=true
[Install]
WantedBy=timers.target
EOF
                systemctl daemon-reload
                systemctl enable --now sing-box-restart.timer
            elif [ "$INIT_SYSTEM" == "openrc" ]; then
                # OpenRC 调度服务方案
                cat > /usr/local/bin/sb-timer.sh <<EOF
#!/bin/bash
TARGET_TIME="\$1"
while true; do
    [ "\$(date +%H:%M)" == "\$TARGET_TIME" ] && rc-service sing-box restart && sleep 61
    sleep 30
done
EOF
                chmod +x /usr/local/bin/sb-timer.sh
                cat > /etc/init.d/sing-box-timer <<EOF
#!/sbin/openrc-run
description="Sing-box Scheduled Restart Timer"
command="/usr/local/bin/sb-timer.sh"
command_args="${time_str}"
pidfile="/run/sing-box-timer.pid"
command_background=true
RESTART_TIME="${time_str}"
EOF
                chmod +x /etc/init.d/sing-box-timer
                rc-service sing-box-timer restart 2>/dev/null
                rc-update add sing-box-timer default 2>/dev/null
            fi
            
            _success "定时重启已通过 ${INIT_SYSTEM} 原生组件设置完成！"
            echo ""
            echo -e "  重启时间: ${GREEN}每天 ${time_str}${NC} (服务器时区)"
                
                # 计算对应的北京时间
                local beijing_hour=$((10#$hour + diff_hours))
                local beijing_min=$((10#$min + diff_remaining_mins))
                
                # 处理分钟溢出
                if [ $beijing_min -ge 60 ]; then
                    beijing_min=$((beijing_min - 60))
                    beijing_hour=$((beijing_hour + 1))
                elif [ $beijing_min -lt 0 ]; then
                    beijing_min=$((beijing_min + 60))
                    beijing_hour=$((beijing_hour - 1))
                fi
                
                # 处理小时溢出
                if [ $beijing_hour -ge 24 ]; then
                    beijing_hour=$((beijing_hour - 24))
                elif [ $beijing_hour -lt 0 ]; then
                    beijing_hour=$((beijing_hour + 24))
                fi
                
                echo -e "  对应北京时间: ${YELLOW}$(printf "%02d:%02d" "$beijing_hour" "$beijing_min")${NC}"
            ;;
        2)
            echo ""
            echo -e "  ${CYAN}当前定时任务详情:${NC}"
            if [ "$INIT_SYSTEM" == "systemd" ]; then
                systemctl list-timers sing-box-restart.timer --no-pager
            elif [ "$INIT_SYSTEM" == "openrc" ]; then
                rc-service sing-box-timer status
            fi
            ;;
        3)
            echo ""
            if [ "$cron_status" == "未设置" ]; then
                _warning "当前没有设置定时重启"
            else
                read -p "$(echo -e ${YELLOW}"  确定取消定时重启? (y/N): "${NC})" confirm
                if [[ "$confirm" == "y" || "$confirm" == "Y" ]]; then
                    _remove_scheduled_restart_components
                    _success "定时重启已取消，相关系统组件已清理。"
                else
                    _info "已取消操作"
                fi
            fi
            ;;
        0)
            return
            ;;
        *)
            _error "无效输入"
            ;;
    esac
    
    echo ""
}

# 主节点创建必须作为一个整体提交：协议生成器会依次修改 JSON、YAML、
# 凭据和 nftables；任一步失败都恢复创建前状态，且只在组合校验通过后重启一次。
_main_create_tx_snapshot_file() {
    local tx_dir="$1" label="$2" source_file="$3"
    if [ -e "$source_file" ] || [ -L "$source_file" ]; then
        [ -f "$source_file" ] || { _error "事务快照目标不是普通文件: $source_file"; return 1; }
        cp -p "$source_file" "${tx_dir}/${label}" || return 1
        : > "${tx_dir}/${label}.present" || return 1
    fi
}

_main_create_tx_restore_file() {
    local tx_dir="$1" label="$2" target_file="$3"
    if [ -f "${tx_dir}/${label}.present" ]; then
        mkdir -p "$(dirname "$target_file")" || return 1
        cp -p "${tx_dir}/${label}" "$target_file" || return 1
    else
        rm -f -- "$target_file" || return 1
    fi
}

_main_create_tx_snapshot() {
    local tx_dir="$1" credential credential_name nft_tables
    mkdir -p "${tx_dir}/credentials" || return 1

    _main_create_tx_snapshot_file "$tx_dir" config.json "$CONFIG_FILE" || return 1
    _main_create_tx_snapshot_file "$tx_dir" metadata.json "$METADATA_FILE" || return 1
    _main_create_tx_snapshot_file "$tx_dir" clash.yaml "$CLASH_YAML_FILE" || return 1
    _main_create_tx_snapshot_file "$tx_dir" argo_metadata.json "$ARGO_METADATA_FILE" || return 1
    _main_create_tx_snapshot_file "$tx_dir" relay.json "$RELAY_CONFIG_FILE" || return 1
    _main_create_tx_snapshot_file "$tx_dir" nft-persist.nft "$NFT_PERSIST_FILE" || return 1
    _main_create_tx_snapshot_file "$tx_dir" nftables.conf /etc/nftables.conf || return 1

    for credential in "$SINGBOX_DIR"/*.pem "$SINGBOX_DIR"/*.key; do
        [ -f "$credential" ] && [ ! -L "$credential" ] || continue
        credential_name="${credential##*/}"
        cp -p "$credential" "${tx_dir}/credentials/${credential_name}" || return 1
    done

    # 该表只归 singboxlite 使用。能够枚举 nftables 时保存完整可回放快照；
    # 不支持 nftables 的容器会由 HY2 自身安全降级为原生多监听。
    if command -v nft >/dev/null 2>&1 && nft_tables=$(nft list tables 2>/dev/null); then
        : > "${tx_dir}/nft.available" || return 1
        if printf '%s\n' "$nft_tables" | grep -Eq "^[[:space:]]*table[[:space:]]+inet[[:space:]]+${NFT_TABLE}[[:space:]]*$"; then
            nft list table inet "$NFT_TABLE" > "${tx_dir}/nft-table.nft" 2>/dev/null || return 1
            : > "${tx_dir}/nft.present" || return 1
        fi
    else
        : > "${tx_dir}/nft.unavailable" || return 1
    fi
}

_main_create_tx_restore_credentials() {
    local tx_dir="$1" credential credential_name restore_failed=0
    while IFS= read -r -d '' credential; do
        credential_name="${credential##*/}"
        if [ ! -f "${tx_dir}/credentials/${credential_name}" ]; then
            rm -f -- "$credential" || restore_failed=1
        fi
    done < <(find "$SINGBOX_DIR" -maxdepth 1 -type f \( -name '*.pem' -o -name '*.key' \) -print0 2>/dev/null)

    for credential in "${tx_dir}/credentials"/*.pem "${tx_dir}/credentials"/*.key; do
        [ -f "$credential" ] || continue
        cp -p "$credential" "${SINGBOX_DIR}/${credential##*/}" || restore_failed=1
    done
    [ "$restore_failed" -eq 0 ]
}

_main_create_tx_remove_new_nft_comments() {
    local tx_dir="$1" tag cleanup_failed=0
    [ -s "$CONFIG_FILE" ] || return 0

    if [ -f "${tx_dir}/config.json.present" ]; then
        while IFS= read -r tag; do
            [ -n "$tag" ] || continue
            _nft_delete_rules_by_comment "singboxlite-hy2-hop-${tag}" || cleanup_failed=1
        done < <(jq -r --slurpfile before "${tx_dir}/config.json" '
            ($before[0].inbounds // [] | map(.tag // "")) as $old
            | .inbounds[]? | (.tag // "") as $tag
            | select($tag != "" and (($old | index($tag)) == null)) | $tag
        ' "$CONFIG_FILE" 2>/dev/null)
    else
        while IFS= read -r tag; do
            [ -n "$tag" ] || continue
            _nft_delete_rules_by_comment "singboxlite-hy2-hop-${tag}" || cleanup_failed=1
        done < <(jq -r '.inbounds[]?.tag // empty' "$CONFIG_FILE" 2>/dev/null)
    fi
    [ "$cleanup_failed" -eq 0 ]
}

_main_create_tx_restore() {
    local tx_dir="$1" restart_required="$2" restore_failed=0

    # nft 可枚举时以整表快照恢复；否则按新增 tag 精确清理可能创建的 HY2 规则。
    if [ -f "${tx_dir}/nft.available" ]; then
        if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
            nft delete table inet "$NFT_TABLE" >/dev/null 2>&1 || restore_failed=1
        fi
        if [ -f "${tx_dir}/nft.present" ]; then
            nft -f "${tx_dir}/nft-table.nft" >/dev/null 2>&1 || restore_failed=1
        fi
    elif [ ! -f "${tx_dir}/nft.unavailable" ]; then
        _main_create_tx_remove_new_nft_comments "$tx_dir" || restore_failed=1
    fi

    _main_create_tx_restore_file "$tx_dir" config.json "$CONFIG_FILE" || restore_failed=1
    _main_create_tx_restore_file "$tx_dir" metadata.json "$METADATA_FILE" || restore_failed=1
    _main_create_tx_restore_file "$tx_dir" clash.yaml "$CLASH_YAML_FILE" || restore_failed=1
    _main_create_tx_restore_file "$tx_dir" argo_metadata.json "$ARGO_METADATA_FILE" || restore_failed=1
    _main_create_tx_restore_file "$tx_dir" relay.json "$RELAY_CONFIG_FILE" || restore_failed=1
    _main_create_tx_restore_file "$tx_dir" nft-persist.nft "$NFT_PERSIST_FILE" || restore_failed=1
    _main_create_tx_restore_file "$tx_dir" nftables.conf /etc/nftables.conf || restore_failed=1
    _main_create_tx_restore_credentials "$tx_dir" || restore_failed=1
    _secure_state_permissions

    if [ "$restart_required" -eq 1 ]; then
        _manage_service restart >/dev/null 2>&1 || restore_failed=1
    fi
    [ "$restore_failed" -eq 0 ]
}

_run_main_create_transaction_locked() (
    local tx_dir committed=0 restart_attempted=0 target_rc=0 check_result
    tx_dir=$(mktemp -d /tmp/.singbox-create.XXXXXX) || return 1
    if ! _main_create_tx_snapshot "$tx_dir"; then
        _error "无法完整创建主节点事务快照，操作尚未开始。"
        rm -rf -- "$tx_dir"
        return 1
    fi

    export MAIN_CREATE_TX_ACTIVE=1
    if [ -f "${tx_dir}/nft.available" ]; then
        export MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE=1
    else
        export MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE=0
    fi
    trap 'tx_exit_rc=$?; trap - EXIT INT TERM; if [ "$committed" -ne 1 ]; then if _main_create_tx_restore "$tx_dir" "$restart_attempted"; then _error "主节点创建未提交，已恢复创建前状态。"; rm -rf -- "$tx_dir" || _warn "创建事务已恢复，但快照目录清理失败: $tx_dir"; else _error "主节点创建失败且回滚不完整，请立即检查配置、凭据与 nftables。"; _error "为便于人工恢复，事务快照已保留: $tx_dir"; tx_exit_rc=1; fi; fi; exit "$tx_exit_rc"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    "$@"
    target_rc=$?
    if [ "$target_rc" -ne 0 ]; then
        _error "节点生成步骤失败，正在回滚本次创建事务。"
        return "$target_rc"
    fi

    _ensure_relay_config || return 1
    if ! check_result=$(_check_combined_config_files "$SINGBOX_BIN" "$CONFIG_FILE" "$RELAY_CONFIG_FILE" 2>&1); then
        _error "新节点未通过 config.json + relay.json 组合校验："
        echo "$check_result"
        return 1
    fi

    restart_attempted=1
    if ! _manage_service restart; then
        _error "新节点配置重启失败，正在恢复创建前运行状态。"
        return 1
    fi

    committed=1
    trap - EXIT INT TERM
    rm -rf -- "$tx_dir"
    unset MAIN_CREATE_TX_ACTIVE MAIN_CREATE_TX_NFT_SNAPSHOT_AVAILABLE
    _success "主节点创建事务已通过组合校验并提交。"
    return 0
)

_run_main_create_transaction() {
    _with_state_lock _run_main_create_transaction_locked "$@"
}

# ── 三合一快捷创建 ──────────────────────────────────────────
# [1] Reality(TCP) + [2] Hysteria2(UDP) 共用同一端口号 (TCP/UDP 端号空间独立);
# [3] 临时Argo 全自动 (内部口随机 + ws 路径随机 + 域名临时分配), 零输入。
# 端口输入: "内部" 或 "内部:暴露" (如 8443:36000); 回车 = 随机统一内外 30000-50000。
_add_trio_quick() {
    _resolve_server_ip   # SX: 偏好可能在本次会话被改过, 每次比对后按新偏好重解析

    echo ""
    _info "三合一 = Reality + Hysteria2 + 临时Argo, 全自动部署"
    echo ""
    echo "  [1] VLESS-Reality Vision   TCP 端口"
    echo "  [2] Hysteria2              UDP 同号"
    echo "  [3] 临时Argo               内部随机口 + 随机域名, 免填"
    echo ""
    _info "NAT 机器请让转发商对外口同时开 TCP+UDP 映射到内部端口。"
    echo ""

    local in_port="" out_port=""
    while true; do
        local p_input=""
        if ! read -p "填端口 (内部:暴露, 单填=内外一致, 回车=随机 30000-50000): " p_input; then
            _error "输入已结束 (EOF)，三合一已取消，未部署任何节点。"
            return 1
        fi
        # SX: 兼容 半角/全角 冒号与逗号、多余空格, 去掉 SSH 客户端可能带入的 CR;
        #     不依赖 tr/xargs (busybox 与 GNU 行为差异会把 "443:36000" 误判成格式错误)
        p_input="${p_input//：/:}"
        p_input="${p_input//，/,}"
        p_input="${p_input//,/ }"
        p_input="${p_input//:/ }"
        p_input=$(printf '%s' "$p_input" | tr -d '\r' | tr -s ' ' | sed 's/^ *//; s/ *$//')

        if [ -z "$p_input" ]; then
            local tries=0 p
            while [ "$tries" -lt 200 ]; do
                p=$(( $(od -An -tu2 -N2 /dev/urandom | tr -d ' ') % 20001 + 30000 ))
                if ! _check_port_conflict "$p" "tcp" && ! _check_port_conflict "$p" "udp"; then
                    in_port="$p"; out_port="$p"; break
                fi
                tries=$((tries + 1))
            done
            if [ -z "$in_port" ]; then
                _error "随机分配 200 次均遇占用，请手动指定端口。"
                continue
            fi
            _info "已随机分配统一端口: ${in_port}"
        else
            in_port=""
            out_port=""
            local -a _pparts=()
            read -r -a _pparts <<< "$p_input"
            if [ "${#_pparts[@]}" -eq 1 ] && [[ "${_pparts[0]}" =~ ^[0-9]+$ ]]; then
                in_port="${_pparts[0]}"
                out_port="${_pparts[0]}"
            elif [ "${#_pparts[@]}" -eq 2 ] \
                 && [[ "${_pparts[0]}" =~ ^[0-9]+$ ]] && [[ "${_pparts[1]}" =~ ^[0-9]+$ ]]; then
                in_port="${_pparts[0]}"
                out_port="${_pparts[1]}"
            else
                _error "格式不对: 填 内部 或 内部:暴露 (如 8443 或 8443:36000)。收到: [${p_input}]"
                continue
            fi
        fi

        if ! [[ "$in_port" =~ ^[0-9]+$ ]] || [ "$in_port" -lt 1 ] || [ "$in_port" -gt 65535 ]; then
            _error "内部端口 ${in_port} 无效 (1-65535)。"
            in_port=""; out_port=""
            continue
        fi
        if ! [[ "$out_port" =~ ^[0-9]+$ ]] || [ "$out_port" -lt 1 ] || [ "$out_port" -gt 65535 ]; then
            _error "暴露端口 ${out_port} 无效 (1-65535)。"
            in_port=""; out_port=""
            continue
        fi
        if _check_port_conflict "$in_port" "tcp" || _check_port_conflict "$in_port" "udp"; then
            _error "内部端口 ${in_port} 已被占用 (TCP 或 UDP), 换一个。"
            in_port=""; out_port=""
            continue
        fi
        break
    done

    _info "开始部署: [Reality+Hy2 内口 ${in_port} / 暴露 ${out_port}] + [临时Argo 全自动] ..."
    echo ""

    # SX: Reality 不用证书, 三合一里只有 HY2 用 —— 已申请证书时问一次
    _batch_cert_choose

    export BATCH_MODE="true"
    export BATCH_IP="$server_ip"
    export BATCH_SNI="${DEFAULT_SNI:-www.kyoto-u.ac.jp}"
    export BATCH_HY2_OBFS="none"
    export BATCH_HY2_HOP=""
    export BATCH_PORT="$in_port"
    export BATCH_LINK_PORT="$out_port"

    if ! _add_vless_reality; then
        unset BATCH_MODE BATCH_IP BATCH_SNI BATCH_HY2_OBFS BATCH_HY2_HOP BATCH_PORT BATCH_LINK_PORT BATCH_CERT_MODE BATCH_CERT_PATH BATCH_CERT_KEY_PATH BATCH_CERT_DOMAIN 2>/dev/null || true
        _error "三合一 Reality 环节失败，整单回滚。"
        _pause_back
        return 1
    fi
    echo ""
    if ! _add_hysteria2; then
        unset BATCH_MODE BATCH_IP BATCH_SNI BATCH_HY2_OBFS BATCH_HY2_HOP BATCH_PORT BATCH_LINK_PORT BATCH_CERT_MODE BATCH_CERT_PATH BATCH_CERT_KEY_PATH BATCH_CERT_DOMAIN 2>/dev/null || true
        _error "三合一 Hysteria2 环节失败，整单回滚。"
        _pause_back
        return 1
    fi
    echo ""

if _add_argo_node vless auto; then
        echo ""
        _success "三合一部署完成: Reality + Hysteria2 + 临时Argo 三条链接见上。"
    else
        echo ""
        _warning "临时Argo 创建失败 (Reality/Hysteria2 已就绪不受影响); 可单独重跑 [3] 一键临时argo 补齐。"
    fi

    unset BATCH_MODE BATCH_IP BATCH_SNI BATCH_HY2_OBFS BATCH_HY2_HOP BATCH_PORT BATCH_LINK_PORT BATCH_CERT_MODE BATCH_CERT_PATH BATCH_CERT_KEY_PATH BATCH_CERT_DOMAIN 2>/dev/null || true
    _pause_back   # SX: 三合一输出不大, 但同样防上层 menu clear 瞬擦结果
    return 0
}

# 批量创建节点 (v11.3 深度向导版)
_batch_create_nodes() {
    local input_str="$1"
    if [ -z "$input_str" ]; then
        _info "请输入协议编号 (空格或逗号分隔，如: 1,6,10)"
        _warn "注：虫虫版批量仅支持 1=Reality / 6=Hysteria2 / 10=SOCKS5"
        read -p "协议列表: " input_str
    fi
    [ -z "$input_str" ] && return 1

    # 1. 解析协议列表
    local proto_ids
    proto_ids=$(printf '%s' "$input_str" | tr ',' ' ' | xargs)
    local proto_count=0
    local has_complex=false 
    local has_sni_req=false 
    local has_hy2=false     
    local has_ss=false      
    local ss_occurences=0

    for pid in $proto_ids; do
        if [[ ! "$pid" =~ ^(1|6|10)$ ]]; then
            _error "协议 ID $pid 不在虫虫版白名单内 (仅支持 1=Reality / 6=Hysteria2 / 10=SOCKS5)。"
            return 1
        fi
        ((proto_count++))
        if [[ "$pid" == "8" ]]; then
            has_ss=true
            ((ss_occurences++))
        fi
        [[ "$pid" =~ ^(6|8)$ ]] && has_complex=true
        [[ "$pid" =~ ^(1|4|5|6|7)$ ]] && has_sni_req=true
        [[ "$pid" == "6" ]] && has_hy2=true
    done

    [ $proto_count -eq 0 ] && { _error "未选择任何协议"; return 1; }

    # 2. 引导向导
    _info "--- 批量部署引导向导 ---"
    
    # [修复] 强制初始化服务器 IP，防止各协议函数因变量未定义生成空配置
    _resolve_server_ip   # SX: 偏好可能在本次会话被改过, 每次比对后按新偏好重解析
    local batch_ip="${server_ip}"
    read -p "请输入批量节点绑定的IP地址 (回车默认: ${server_ip}): " custom_batch_ip
    batch_ip=${custom_batch_ip:-$server_ip}
    export BATCH_IP="$batch_ip"
    
    # 2.1 SNI 收集 (强制净化处理)
    export BATCH_SNI="$DEFAULT_SNI"
    if [ "$has_sni_req" = true ]; then
        read -p "请输入统一伪装域名 (SNI) [默认: $BATCH_SNI]: " input_sni
        input_sni=$(echo "$input_sni" | xargs)
        [ -n "$input_sni" ] && BATCH_SNI="$input_sni"
    fi

    # 2.2 Hy2 专项
    local hy2_obfs="none"
    local hy2_hop="false"
    local hy2_hop_range=""
    if [ "$has_hy2" = true ]; then
        read -p "是否开启 Hysteria2 QUIC 混淆? (y/N): " hy2_q_choice
        [[ "$hy2_q_choice" == "y" ]] && hy2_obfs="salamander"
        read -p "是否开启 Hysteria2 端口跳跃? (y/N): " hy2_h_choice
        if [[ "$hy2_h_choice" == "y" ]]; then
            hy2_hop="true"
            read -p "请输入端口跳跃范围 (如 20000-30000): " hy2_hop_range
        fi
    fi

    # 2.4 SS 专项 (支持多选)
    local ss_variant="1"
    if [ "$has_ss" = true ]; then
        echo "选择 Shadowsocks 批量加密方式 (支持多选，如 1,2,5,6):"
        echo " 1) aes-128-gcm"
        echo " 2) aes-256-gcm"
        echo " 3) chacha20-ietf-poly1305"
        echo " 4) xchacha20-ietf-poly1305"
        echo " 5) 2022-blake3-aes-128-gcm"
        echo " 6) 2022-blake3-aes-256-gcm"
        echo " 7) 2022-blake3-chacha20-poly1305"
        echo " 8) 2022-blake3-aes-256-gcm (带 Padding)"
        read -r -p "选择 [1-8] (默认1): " ss_choice
        ss_variant=${ss_choice:-1}
        local normalized_ss variant
        normalized_ss=$(printf '%s' "$ss_variant" | tr ',' ' ' | xargs)
        for variant in $normalized_ss; do
            [[ "$variant" =~ ^[1-8]$ ]] || { _error "Shadowsocks 加密方式无效，请选择 1-8。"; return 1; }
        done
        [ -n "$normalized_ss" ] || { _error "未选择 Shadowsocks 加密方式。"; return 1; }
        ss_variant=$(printf '%s' "$normalized_ss" | tr ' ' ',')
        # 计算 SS 实际需要的端口数
        local ss_needed
        ss_needed=$(printf '%s' "$normalized_ss" | wc -w)
        # 每个 Shadowsocks 协议 ID (8) 额外需要 (ss_needed - 1) 个端口
        proto_count=$((proto_count + (ss_needed - 1) * ss_occurences))
    fi

    # 与实际创建顺序一一对应，避免此前把 HY2/TUIC 误按 TCP 检查。
    local planned_protocols=()
    local planned_pid planned_variant
    for planned_pid in $proto_ids; do
        case "$planned_pid" in
            6|7) planned_protocols+=("udp") ;;
            8)
                for planned_variant in $(echo "$ss_variant" | tr ',' ' '); do
                    planned_protocols+=("tcp+udp")
                done
                ;;
            *) planned_protocols+=("tcp") ;;
        esac
    done

    # 3. 端口规划
    local ports_list=()
    _info "共需规划 $proto_count 个批量监听端口。"
    while true; do
        read -p "请输入端口号 (范围如 10001-10010 或空格分隔): " p_input
        local current_p_list=()
        local invalid_port=false
        local duplicate_port=false
        local occupied_port=false
        local seen_ports=" "
        p_input=$(printf '%s' "$p_input" | tr ',' ' ' | xargs)
        [ -z "$p_input" ] && { _error "端口不能为空，请重新输入。"; continue; }
        if [[ "$p_input" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            local start_p=$((10#${BASH_REMATCH[1]}))
            local end_p=$((10#${BASH_REMATCH[2]}))
            if [ "$start_p" -lt 1 ] || [ "$end_p" -gt 65535 ] || [ "$start_p" -gt "$end_p" ]; then
                _error "端口范围无效，应为 1-65535 内的 start-end。"
                continue
            fi
            for ((p=start_p; p<=end_p; p++)); do current_p_list+=("$p"); done
        elif [[ "$p_input" == *"-"* ]]; then
            _error "端口范围格式无效，应使用单一的 start-end。"
            continue
        else
            read -r -a current_p_list <<< "$p_input"
        fi

        local p port_index=0
        for p in "${current_p_list[@]}"; do
            if [[ ! "$p" =~ ^[0-9]+$ ]] || [ "$p" -lt 1 ] || [ "$p" -gt 65535 ]; then
                _error "端口 ${p} 无效，应为 1-65535。"
                invalid_port=true
                break
            fi
            if [[ "$seen_ports" == *" $p "* ]]; then
                _error "端口 ${p} 重复，请重新输入。"
                duplicate_port=true
                break
            fi
            seen_ports="${seen_ports}${p} "
            # 多余端口不会被使用；仅按计划中的协议检查前 proto_count 个。
            if [ "$port_index" -ge "$proto_count" ]; then break; fi
            local planned_proto="${planned_protocols[$port_index]:-tcp}"
            if _check_port_conflict "$p" "$planned_proto" "true"; then
                _error "端口 ${p} 已被占用，请重新输入。"
                occupied_port=true
                break
            fi
            ((port_index++))
        done
        if [ "$invalid_port" = true ] || [ "$duplicate_port" = true ] || [ "$occupied_port" = true ]; then
            continue
        fi
        
        if [ "${#current_p_list[@]}" -lt "$proto_count" ]; then
            _error "输入端口数量不足（仅 ${#current_p_list[@]} 个），请重新输入。"
        else
            ports_list=("${current_p_list[@]}")
            break
        fi
    done

    # SX: 批量白名单里只有 HY2 需要证书 (Reality 不用 / SOCKS5 不用)
    if [ "$has_hy2" = true ]; then
        _batch_cert_choose
    fi

    # 4. 执行安装循环
    local bulk_idx=0
    local proto_array=()
    read -r -a proto_array <<< "$proto_ids"
    local batch_failed=false
    for i in "${!proto_array[@]}"; do
        local pid=${proto_array[$i]}
        
        if [ "$pid" == "8" ]; then
            local ss_variants=$(echo "$ss_variant" | tr ',' ' ')
            for v in $ss_variants; do
                local current_port=${ports_list[$bulk_idx]}
                _info "正在安装 Shadowsocks (变体 $v) 到端口 $current_port..."
                export BATCH_MODE="true"
                export BATCH_PORT="$current_port"
                export BATCH_SS_VARIANT="$v"
                if ! _add_shadowsocks_menu; then
                    batch_failed=true
                    break
                fi
                ((bulk_idx++))
            done
            [ "$batch_failed" = false ] || break
        else
            local current_port=${ports_list[$bulk_idx]}
            _info "正在安装协议 [$pid] 到端口 $current_port..."
            
            export BATCH_MODE="true"
            export BATCH_PORT="$current_port"
            export BATCH_HY2_OBFS="$hy2_obfs"
            export BATCH_HY2_HOP="$hy2_hop_range"

            case $pid in
                1) _add_vless_reality || batch_failed=true ;;
                6) _add_hysteria2 || batch_failed=true ;;
                10) _add_socks || batch_failed=true ;;
                # SX: 白名单只放行 1/6/10 —— 原 2/3/4/5/7/9 分支永远不可达
                #     (7 是 _add_tuic, 看着像支持批量建 TUIC, 实际被白名单拒), 已删除
            esac
            [ "$batch_failed" = false ] || break
            ((bulk_idx++))
        fi
    done

    unset BATCH_MODE BATCH_PORT BATCH_LINK_PORT BATCH_SNI BATCH_HY2_OBFS BATCH_HY2_HOP BATCH_SS_VARIANT BATCH_ANYTLS_MODE BATCH_IP BATCH_GRPC_TLS_DOMAIN BATCH_GRPC_SERVICE_NAME BATCH_CERT_MODE BATCH_CERT_PATH BATCH_CERT_KEY_PATH BATCH_CERT_DOMAIN

    if [ "$batch_failed" != false ]; then
        _error "批量创建在第 $((bulk_idx + 1)) 个节点失败，整批操作将回滚。"
        return 1
    fi
    
    echo ""
    echo -e "${YELLOW}══════════════════ 批量创建完成提示 ══════════════════${NC}"
    _success "所有节点已按直连模式部署完毕。"
    _info "所有批量节点已就绪，您可以运行 sx 查看具体配置。"
    echo -e "${YELLOW}══════════════════════════════════════════════════════${NC}"

    _success "批量创建任务已全部完成。"
    return 0
}

# --- SX: 一键套CF (CF-A OriginRules / CF-B Argo 直调) ---
_cf_wrap_menu() {
    clear
    echo -e "  ${CYAN}【一键套 CF】${NC}"
    echo -e "    ${GREEN}[1]${NC} CF Origin Rules 版 (sing-box + DNS/证书/规则重建, 需公网IP)"
    echo -e "    ${GREEN}[2]${NC} CF Argo 隧道版 (cloudflared 全出站, 免端口放行)"
    echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
    echo ""
    read -p "  请输入选项 [0-2]: " c
    local cf_script=""
    if [ -f "${SINGBOX_DIR}/cf_lite.sh" ]; then
        cf_script="${SINGBOX_DIR}/cf_lite.sh"
    elif [ -f "${SCRIPT_DIR}/cf_lite.sh" ]; then
        cf_script="${SCRIPT_DIR}/cf_lite.sh"
    fi
    case $c in
        1)
            if [ -n "$cf_script" ]; then
                bash "$cf_script"
                # 子脚本退出后停留, 防主菜单 clear 瞬跳 (创建结果/链接来不及看)
                read -n 1 -s -r -p "$(echo -e ${YELLOW}"  按任意键返回主菜单..."${NC})"
                echo ""
            else
                _error "未找到 cf_lite.sh, 请先运行 [13] 更新脚本或手动放入 ${SINGBOX_DIR}/"
            fi ;;
        2)
            # SX: CF-B 换用仓库自有 tunnel 版 (singbox-lite_tunnel.sh)
            local tn_script=""
            [ -f "${SINGBOX_DIR}/singbox-lite_tunnel.sh" ] && tn_script="${SINGBOX_DIR}/singbox-lite_tunnel.sh"
            [ -z "$tn_script" ] && [ -f "${SCRIPT_DIR}/singbox-lite_tunnel.sh" ] && tn_script="${SCRIPT_DIR}/singbox-lite_tunnel.sh"
            if [ -n "$tn_script" ]; then
                bash "$tn_script"
                # 子脚本退出后停留, 防主菜单 clear 瞬跳
                read -n 1 -s -r -p "$(echo -e ${YELLOW}"  按任意键返回主菜单..."${NC})"
                echo ""
            else
                _error "未找到 singbox-lite_tunnel.sh, 请先运行 [13] 更新脚本或手动放入 ${SINGBOX_DIR}/"
            fi ;;
        0) return ;;
        *) _error "无效输入，请重试。" ;;
    esac
}

_show_more_protocols_menu() {
    while true; do
        clear
        echo -e "  ${CYAN}╔═══════════════════════════════════════╗"
        echo -e "  ║           更多协议 (手动创建)         ║"
        echo -e "  ╚═══════════════════════════════════════╝${NC}"
        echo ""
        echo -e "  ${CYAN}【可选协议】${NC}"
        if _sx_snell_supported; then
            echo -e "    ${GREEN}[1]${NC} Snell v5 / v6 (Surge 系首选; 免证书, 无 TLS)"
        else
            echo -e "    ${YELLOW}[1]${NC} Snell ${RED}(当前内核 v$(_sx_core_version) 不支持, 需 1.14.0+)${NC}"
        fi
        echo -e "    ${GREEN}[2]${NC} AnyTLS / Any-Reality (Any-Reality 免证书, AnyTLS 需证书)"
        echo -e "    ${GREEN}[3]${NC} TUIC (自签 / 已申请证书, 需 UDP 可用)"
        echo -e "    ${YELLOW}[4]${NC} VLESS + WS + TLS (自签 / 已申请证书)"
        echo -e "    ${YELLOW}[5]${NC} Trojan + WS + TLS (自签 / 已申请证书)"
        echo -e "    ${YELLOW}[6]${NC} Shadowsocks-2022 (含 ShadowTLS v3, 免证书)"
        echo ""
        # SX: 证书入口已上移到 [1] 添加节点菜单, 这里只留一行指路, 不重复列菜单
        echo -e "  ${YELLOW}证书: 申请/管理请返回上级 → [7] 一键申请 / [8] 证书管理${NC}"
        echo ""
        echo -e "  ${YELLOW}提示: 直连首选仍是主菜单 [1] VLESS + Reality;${NC}"
        echo -e "  ${YELLOW}      本页 [2] 的 Any-Reality 同属 Reality 系, 也可直连。${NC}"
        echo -e "  ${YELLOW}      [3] TUIC 走 UDP (需放行 UDP); [6] SS-2022 靠 ShadowTLS 伪装, 不依赖证书。${NC}"
        echo -e "  ${YELLOW}      [1] Snell 免证书、握手开销最小, 但抗封锁弱于 Reality, 且 v2rayN 不支持。${NC}"
        echo -e "  ${YELLOW}      套 CF / CDN 请用主菜单 [2] 一键套 CF —— CF-A 橙云 / CF-B Argo 均只建 VLESS。${NC}"
        echo ""
        echo -e "  ───────────────────────────────────────"
        echo -e "    ${YELLOW}[0]${NC} 返回"
        echo ""
        local c
        if ! read -p "  请输入选项 [0-6]: " c; then return; fi
        case $c in
            1) _run_main_create_transaction _add_snell; _pause_back ;;
            2) _run_main_create_transaction _add_anytls; _pause_back ;;
            3) _run_main_create_transaction _add_tuic; _pause_back ;;
            4) _run_main_create_transaction _add_vless_ws_tls; _pause_back ;;
            5) _run_main_create_transaction _add_trojan_ws_tls; _pause_back ;;
            6) _run_main_create_transaction _add_shadowsocks_menu; _pause_back ;;
            0) return ;;
            *) _error "无效输入，请重试。"; _pause_back ;;
        esac
    done
}

# SX: 伪装域名(SNI)优选 —— 设定后成为所有直连创建流程的默认 SNI
# 预设列表: 只选"国内可直连 + TLS1.3 + 不带 SNI 白名单"的真实站点
# 防偷流提示: Reality 的 dest 在共享 CDN 后面会被人当 CDN 入口中转下大文件,
# 包仓库(pypi/crates/debian/alpine 等)与大厂 CDN(amd/microsoft)风险高, 慎选;
# 大学/学校站相对保险。预设保留全部, 由使用者按需选。
_SNI_PRESETS=(
    "www.amd.com"
    "www.microsoft.com"
    "pypi.org"
    "crates.io"
    "addons.mozilla.org"
    "deb.debian.org"
    "dl-cdn.alpinelinux.org"
    "rubygems.org"
    "formulae.brew.sh"
    "static.rust-lang.org"
    "cpan.org"
    "www.stanford.edu"
    "www.harvard.edu"
    "www.cornell.edu"
    "www.cam.ac.uk"
    "www.ethz.ch"
    "www.kyoto-u.ac.jp"
    "www.nus.edu.sg"
    "www.hku.hk"
    "www.hkust.edu.hk"
    "www.utoronto.ca"
    "a-star.edu.sg"
    "hci.edu.sg"
    "ite.edu.sg"
    "np.edu.sg"
    "ri.edu.sg"
    "acjc.moe.edu.sg"
    "acsindep.moe.edu.sg"
    "shingaku.mynavi.jp"
    "kango.mynavi.jp"
    "www.ipmu.jp"
    "www.yozemi.ac.jp"
    "www.ecc.co.jp"
    "www.hosei.ac.jp"
    "www.jpf.go.jp"
    "www.swift.org"
)

# SX: 测单个域名的 443 握手 + 延迟 (TLS 握手耗时 ms)
_sni_probe() {
    local d="$1"
    local proto="" tls_ms="" total_ms="" out t0 t1
    if command -v openssl >/dev/null 2>&1; then
        t0=$(date +%s%N 2>/dev/null)
        out=$(echo | timeout 8 openssl s_client -connect "${d}:443" -servername "${d}" 2>/dev/null)
        t1=$(date +%s%N 2>/dev/null)
        if ! printf '%s' "$out" | grep -q "BEGIN CERTIFICATE"; then
            return 1
        fi
        proto=$(printf '%s' "$out" | grep -oE "Protocol *: *[A-Za-z0-9.]+" | head -1 | sed 's/.*: *//')
        if [[ "$t0" =~ ^[0-9]+$ && "$t1" =~ ^[0-9]+$ ]] && [ "$t1" -gt "$t0" ]; then
            tls_ms=$(( (t1 - t0) / 1000000 ))
        fi
    fi
    if command -v curl >/dev/null 2>&1; then
        local cur ta tt
        cur=$(curl -sS -o /dev/null --max-time 8 -w '%{time_appconnect} %{time_total}' "https://${d}/" 2>/dev/null)
        if [ -n "$cur" ]; then
            read -r ta tt <<< "$cur"
            tls_ms=$(awk -v s="$ta" 'BEGIN{ if (s>0) printf "%.0f", s*1000 }')
            total_ms=$(awk -v s="$tt" 'BEGIN{ if (s>0) printf "%.0f", s*1000 }')
        fi
    fi
    printf '%s|%s|%s|%s' "${d}" "${proto:-?}" "${tls_ms:-?}" "${total_ms:-?}"
    return 0
}

_sni_connectivity_test() {
    local d="$1"
    _info "正在检测 ${d}:443 ..."
    if ! command -v openssl >/dev/null 2>&1; then
        _warn "缺少 openssl, 跳过连通性检测"
        return 1
    fi
    local r
    if r=$(_sni_probe "$d"); then
        local name proto tls total
        IFS='|' read -r name proto tls total <<< "$r"
        _success "握手正常: ${name}  协议=${proto}  TLS耗时=${tls}ms  总耗时=${total}ms"
        case "$proto" in
            TLSv1.3) ;;
            *) _warn "该站点协商到 ${proto} (Reality 需要 TLS 1.3, 可能不可用)" ;;
        esac
        return 0
    fi
    _error "握手失败: ${d}:443 不可达, 或该站点拒绝 SNI / 不支持 TLS"
    return 1
}

# SX: 延迟缓存 (总耗时升序; 失败排最后)
_SNI_CACHE="${SINGBOX_DIR}/sni_latency"

# 实测全部预设并写缓存: 每行 "排序键|域名|TLS耗时|总耗时|协议|状态"
_sni_probe_all_save() {
    local d r name proto tls total
    local -a out=()
    local -a _pl=(); mapfile -t _pl < <(_sni_preset_list)
    _info "正在实测 ${#_pl[@]} 个预设的延迟 (约 10-40 秒, 请稍候)..."
    echo ""
    local i=0
    for d in "${_pl[@]}"; do
        i=$((i+1))
        printf '  [%2d/%d] %-30s ' "$i" "${#_pl[@]}" "$d"
        if r=$(_sni_probe "$d"); then
            IFS='|' read -r name proto tls total <<< "$r"
            [ "$total" = "?" ] && total=999998
            printf '总 %5sms\n' "$total"
            out+=("${total}|${name}|${tls}|${total}|${proto}|ok")
        else
            printf '失败\n'
            out+=("999999|${d}|-|-|-|fail")
        fi
    done
    printf '%s\n' "${out[@]}" > "$_SNI_CACHE" 2>/dev/null
    echo ""
    _success "测速完成, 已按总延迟从低到高排序"
}

# 按缓存排序输出 (失败在最后)
_sni_sorted_rows() {
    [ -s "$_SNI_CACHE" ] || return 0
    sort -t'|' -k1,1n "$_SNI_CACHE"
}
# SX: 校验并保存默认伪装域名
_sni_save() {
    local sni
    sni=$(printf '%s' "$1" | tr -d '[:space:]')
    if [ -z "$sni" ]; then
        _error "域名不能为空"; return 1
    fi
    if [[ "$sni" =~ ^[0-9.]+$ ]]; then
        _error "这里要填域名, 不是 IP: ${sni}"; return 1
    fi
    if [[ ! "$sni" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || [[ "$sni" != *.* ]]; then
        _error "域名格式不对: ${sni}"; return 1
    fi
    mkdir -p "$SINGBOX_DIR" 2>/dev/null
    if ! printf '%s\n' "$sni" > "${SINGBOX_DIR}/default_sni"; then
        _error "写入失败: ${SINGBOX_DIR}/default_sni"; return 1
    fi
    export DEFAULT_SNI="$sni"
    _success "默认伪装域名已设为: ${sni}"
    _info "之后新建的直连节点都会默认用它 (已在运行的节点不受影响)"
    return 0
}

# SX: 预设列表(内置兜底) —— 全局数组被清空时仍可正常显示
_sni_preset_list() {
    if [ "${#_SNI_PRESETS[@]}" -gt 0 ]; then
        printf '%s\n' "${_SNI_PRESETS[@]}"
        return 0
    fi
    cat <<'LIST'
www.amd.com
www.microsoft.com
pypi.org
crates.io
addons.mozilla.org
deb.debian.org
dl-cdn.alpinelinux.org
rubygems.org
formulae.brew.sh
static.rust-lang.org
cpan.org
www.stanford.edu
www.harvard.edu
www.cornell.edu
www.cam.ac.uk
www.ethz.ch
www.kyoto-u.ac.jp
www.nus.edu.sg
www.hku.hk
www.hkust.edu.hk
www.utoronto.ca
a-star.edu.sg
hci.edu.sg
ite.edu.sg
np.edu.sg
ri.edu.sg
acjc.moe.edu.sg
acsindep.moe.edu.sg
shingaku.mynavi.jp
kango.mynavi.jp
www.ipmu.jp
www.yozemi.ac.jp
www.ecc.co.jp
www.hosei.ac.jp
www.jpf.go.jp
www.swift.org
LIST
}

# SX: 预设列表子菜单 — 按实测总延迟从低到高编号; 失败排最后
_sni_preset_menu() {
    while true; do
        if [ ! -s "$_SNI_CACHE" ]; then
            clear
            _info "首次进入, 需要先实测各预设的延迟"
            echo ""
            _sni_probe_all_save
            _pause_back
        fi

        local -a rows=()
        mapfile -t rows < <(_sni_sorted_rows)
        local n=${#rows[@]}

        clear
        echo -e "  ${CYAN}预设伪装域名 (SNI)${NC}   当前默认: ${GREEN}${DEFAULT_SNI}${NC}"
        echo -e "  ${YELLOW}按实测总延迟从低到高排序, 失败的排最后${NC}"
        echo ""
        local i half=$(( (n + 1) / 2 )) ln rn d1 d2 tot1 tot2 s1 s2 v1 v2
        for ((i=0; i<half; i++)); do
            ln=$((i+1)); rn=$((i+half+1))
            IFS='|' read -r _key d1 _t1 tot1 _p1 s1 <<< "${rows[$i]}"
            if [ "$s1" = "fail" ]; then v1="失败"; else v1="${tot1}ms"; fi
            if [ "$rn" -le "$n" ]; then
                IFS='|' read -r _key2 d2 _t2 tot2 _p2 s2 <<< "${rows[$((i+half))]}"
                if [ "$s2" = "fail" ]; then v2="失败"; else v2="${tot2}ms"; fi
                if [ "$s2" = "fail" ]; then
                    printf '    \033[0;32m[%2d]\033[0m %-22s %6s    \033[0;32m[%2d]\033[0m %-22s \033[0;31m%s\033[0m\n' \
                        "$ln" "$d1" "$v1" "$rn" "$d2" "失败"
                else
                    printf '    \033[0;32m[%2d]\033[0m %-22s %6s    \033[0;32m[%2d]\033[0m %-22s %6s\n' \
                        "$ln" "$d1" "$v1" "$rn" "$d2" "$v2"
                fi
            else
                printf '    \033[0;32m[%2d]\033[0m %-22s %6s\n' "$ln" "$d1" "$v1"
            fi
        done
        echo ""
        echo -e "    ${YELLOW}注: 显示 = 总耗时 (TLS+HTTP), 排序也按它${NC}"
        echo -e "    ${GREEN}[R]${NC} 重新实测全部 (更新排序)"
        echo -e "    ${YELLOW}[0]${NC} 返回"
        echo ""
        local c
        if ! read -p "  选编号即设为默认 [1-$n / R / 0]: " c; then return; fi
        case "$c" in
            0) return ;;
            R|r) _sni_probe_all_save; _pause_back; continue ;;
            *)
                if [[ "$c" =~ ^[0-9]+$ ]] && [ "$c" -ge 1 ] && [ "$c" -le "$n" ]; then
                    local pick="${rows[$((10#$c - 1))]}"
                    local _k _d _t _tt _p _s
                    IFS='|' read -r _k _d _t _tt _p _s <<< "$pick"
                    if [ "$_s" = "fail" ]; then
                        _warn "${_d} 上次握手失败, 仍要设为默认吗?"
                        local yn
                        read -p "  确认设置? [y/N]: " yn
                        [[ "$yn" =~ ^[Yy]$ ]] || { _pause_back; continue; }
                    fi
                    _sni_save "$_d" && { _pause_back; return 0; }
                    _pause_back; continue
                fi
                _error "无效输入"; _pause_back; continue
                ;;
        esac
    done
}

_set_default_sni() {
    while true; do
        clear
        echo -e "  ${CYAN}╔═══════════════════════════════════════╗"
        echo -e "  ║         伪装域名 (SNI) 优选           ║"
        echo -e "  ╚═══════════════════════════════════════╝${NC}"
        echo ""
        echo -e "  当前默认: ${GREEN}${DEFAULT_SNI}${NC}"
        echo ""
        echo -e "  ${YELLOW}作用: 之后新建的直连节点, 伪装域名默认都用它${NC}"
        echo -e "  ${YELLOW}     (Reality / WS+TLS / Trojan / AnyTLS / HY2 全部生效)${NC}"
        echo -e "  ${YELLOW}要求: 真实可访问的 TLS 1.3 站点, 且国内能直连${NC}"
        echo ""
        echo -e "    ${GREEN}[1]${NC} 默认预设列表 (进入后可一键检测全部)"
        echo -e "    ${GREEN}[2]${NC} 自定义伪装域名"
        echo -e "    ${GREEN}[3]${NC} 检测当前默认域名的连通性与延迟"
        echo ""
        echo -e "    ${YELLOW}[0]${NC} 返回"
        echo ""
        local c
        if ! read -p "  请输入选项 [0-3]: " c; then return; fi
        case "$c" in
            1) _sni_preset_menu ;;
            2)
                local sni
                read -p "  请输入伪装域名 (如 www.example.com): " sni
                if _sni_save "$sni"; then
                    _info "建议按 [3] 测一下握手与延迟"
                fi
                _pause_back
                ;;
            3) _sni_connectivity_test "$DEFAULT_SNI"; _pause_back ;;
            0) return ;;
            *) _error "无效输入"; _pause_back ;;
        esac
    done
}

_show_add_node_menu() {
    [ -z "$server_ip" ] && _init_server_ip
    _resolve_server_ip   # SX: 改过 [16]→[B] 的偏好时, 进菜单即按新族重解析
    clear
    echo -e "${CYAN}"
    echo '  ╔═══════════════════════════════════════╗'
    echo '  ║          sing-box 添加节点            ║'
    echo '  ╚═══════════════════════════════════════╝'
    echo -e "${NC}"
    echo ""
    
    echo -e "  ${CYAN}【协议选择】${NC}"
    echo -e "    ${GREEN}[1]${NC} VLESS + TCP + Reality + Vision (免证书, 推荐)"
    echo -e "    ${GREEN}[2]${NC} Hysteria2 (自签 / 已申请证书, 需 UDP 可用)"
    echo -e "    ${GREEN}[3]${NC} 一键临时argo (全自动)"
    echo -e "    ${GREEN}[4]${NC} 更多协议 (Snell / AnyTLS / TUIC / WS+TLS / Trojan / SS-2022)"
    echo ""
    
    echo -e "  ${CYAN}【快捷功能】${NC}"
    echo -e "    ${GREEN}[5]${NC} 三合一 (填一个端口, 直连双节点+临时Argo)"
    echo ""

    echo -e "  ${CYAN}【其他】${NC}"
    echo -e "    ${GREEN}[6]${NC} 伪装域名 (SNI) 优选: ${CYAN}${DEFAULT_SNI}${NC}"
    echo ""

    # SX: 证书入口放这里 —— 以前只在 [4] 更多协议里, 建 HY2/TUIC 时看不到「暂无证书」,
    #     容易以为节点只能用自签, 还得退出去找
    echo -e "  ${CYAN}【证书】${NC}"
    local cert_count="0"
    cert_count=$(_cert_index_count 2>/dev/null || echo 0)
    echo -e "    ${GREEN}[7]${NC} 一键申请证书 (Cloudflare 自动解析 + 自动续期)"
    if [ "${cert_count:-0}" -gt 0 ] 2>/dev/null; then
        echo -e "    ${GREEN}[8]${NC} 证书管理 (已申请 ${cert_count} 张, 创建节点时可选)"
    else
        echo -e "    ${GREEN}[8]${NC} 证书管理 (暂无已申请证书)"
    fi
    echo ""
    echo -e "  ${YELLOW}端口统一写法: 单填=内外一致 / 内部:暴露 / 回车=随机 30000-50000${NC}"
    echo ""
    
    echo -e "  ─────────────────────────────────────────"
    echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
    echo ""
    
    read -p "  请输入选项 [0-8]: " choice

    case $choice in
        # SX: 建完节点会打印链接, 主菜单下一轮 clear 会瞬间擦掉 → 每个分支后停留
        1) _run_main_create_transaction _add_vless_reality; _pause_back ;;
        2) _run_main_create_transaction _add_hysteria2; _pause_back ;;
        3) _run_main_create_transaction _add_argo_node vless auto; _pause_back ;;
        4) _show_more_protocols_menu ;;
        # 三合一函数尾部自带 _pause_back, 这里不重复
        5) _run_main_create_transaction _add_trio_quick ;;
        6) _set_default_sni ;;
        7) _cert_apply; _pause_back ;;
        8) _cert_menu ;;
        0) return ;;
        *) _error "无效输入，请重试。"; _pause_back; return 1 ;;
    esac
}

# ── CF-A (cf_lite) 无头接入管线 ──────────────────────────
# 用法: bash singbox.sh cfa-apply <payload.json>   # payload: {"inbounds":[sing-box inbound,...]}
#       bash singbox.sh cfa-remove                 # 移除主配置中全部 cfa-* 入站
# 语义: 原子替换/移除 cfa-* 入站 → config.json+relay.json 组合校验 → 重启 → 失败回滚。
# 全程持状态锁, 与主菜单增删改/中转/WARP 修改互斥。
_cfa_headless_init() {
    _check_root
    _detect_init_system
    _require_singbox || exit 1
    # 主配置缺失兜底 (cf_lite 经 x 快捷命令独立调用、主菜单从未进过):
    # 生成最小合法 config, 之后用户进主菜单时 _check_and_fix_dns 会热水补齐 DNS 模块
    if [ ! -s "$CONFIG_FILE" ]; then
        mkdir -p "$SINGBOX_DIR" 2>/dev/null; chmod 700 "$SINGBOX_DIR" 2>/dev/null || true
        printf '%s\n' '{"log":{"level":"warning"},"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[],"final":"direct"}}' > "$CONFIG_FILE" \
            || { _error "无法初始化主配置 ${CONFIG_FILE}"; exit 1; }
        chmod 600 "$CONFIG_FILE" 2>/dev/null || true
        _info "主配置缺失, 已初始化最小配置 (CF-A 入站将注入其中)"
    fi
    [ -s "$RELAY_CONFIG_FILE" ] || { mkdir -p "$SINGBOX_DIR" 2>/dev/null; printf '%s\n' '{"inbounds":[],"outbounds":[],"route":{"rules":[],"final":"direct"}}' > "$RELAY_CONFIG_FILE"; }
}

_cfa_apply_impl() {
    local payload_file="$1"
    if ! jq -e '(.inbounds // []) | type == "array"' "$payload_file" >/dev/null 2>&1; then
        _error "cfa-apply payload 无效 (缺少 inbounds 数组)"
        return 1
    fi
    local new_inbounds
    new_inbounds=$(jq -c '.inbounds // []' "$payload_file")
    [ -z "$new_inbounds" ] && new_inbounds='[]'

    # 1) 候选配置: 移除全部旧 cfa-* 入站, 原位注入新入站
    local candidate
    candidate=$(mktemp "${CONFIG_FILE}.cfaXXXXXX") || { _error "无法创建候选配置临时文件"; return 1; }
    if ! jq --argjson inb "$new_inbounds" '
        .inbounds = ((.inbounds // []) | map(select(((.tag // "") | startswith("cfa-")) | not))) + $inb
    ' "$CONFIG_FILE" > "$candidate" 2>/dev/null; then
        rm -f "$candidate"
        _error "候选配置生成失败 (cfa-apply)"
        return 1
    fi

    # 2) 端口冲突: 新 cfa-* 端口 vs 本配置其余入站 + 中转 relay.json 入站
    local cfa_ports
    cfa_ports=$(jq -c '[.inbounds[]? | select((.tag // "") | startswith("cfa-")) | .listen_port]' "$candidate" 2>/dev/null)
    cfa_ports=${cfa_ports:-'[]'}
    if jq -e -n --argjson ports "$cfa_ports" \
        --slurpfile c "$candidate" --slurpfile r "$RELAY_CONFIG_FILE" '
        ([ ($c[0].inbounds[]? | select(((.tag // "") | startswith("cfa-")) | not) | .listen_port? | select(. != null))
         , ($r[0].inbounds[]? | .listen_port? | select(. != null)) ]) as $others
        | [ $ports[] as $p | select($others | index($p)) ] | length > 0
    ' >/dev/null 2>&1; then
        rm -f "$candidate"
        _error "端口冲突: 新 CF-A 端口与现有节点/中转占用重叠, 已放弃注入"
        return 1
    fi

    # 3) 组合校验 (与真实启动参数一致)
    if ! "$SINGBOX_BIN" check -c "$candidate" -c "$RELAY_CONFIG_FILE" >/dev/null 2>&1; then
        rm -f "$candidate"
        _error "config.json + relay.json 组合校验失败, CF-A 入站未注入"
        return 1
    fi

    # 4) 备份→落位→重启→失败回滚
    local bak="${CONFIG_FILE}.cfa.bak.$$"
    cp -p "$CONFIG_FILE" "$bak" || { rm -f "$candidate"; _error "配置备份失败, 放弃注入"; return 1; }
    if ! mv -f "$candidate" "$CONFIG_FILE"; then
        rm -f "$candidate" "$bak"
        _error "配置替换失败, 放弃注入"
        return 1
    fi
    chmod 600 "$CONFIG_FILE" 2>/dev/null || true
    # 服务文件缺失兜底 (cf_lite 独立调用且主菜单从未进过的极端场景)
    if [ -n "$SERVICE_FILE" ] && [ ! -f "$SERVICE_FILE" ]; then
        _create_service_files
    fi
    if ! _manage_service restart; then
        mv -f "$bak" "$CONFIG_FILE"
        _manage_service restart >/dev/null 2>&1 || true
        rm -f "$bak"
        _error "重启失败, 已回滚原配置"
        return 1
    fi
    rm -f "$bak"
    local n; n=$(printf '%s' "$new_inbounds" | jq 'length')
    _success "CF-A 入站已并入主 sing-box (${n} 个, 随主服务管控; WARP/中转/落地规则自动生效)"
    return 0
}

_cfa_remove_impl() {
    local has
    has=$(jq '[.inbounds[]? | select((.tag // "") | startswith("cfa-"))] | length' "$CONFIG_FILE" 2>/dev/null || echo 0)
    has=${has:-0}
    if [ "$has" -eq 0 ]; then
        _info "主配置中没有 CF-A (cfa-*) 入站"
        return 0
    fi
    local candidate
    candidate=$(mktemp "${CONFIG_FILE}.cfaXXXXXX") || return 1
    if ! jq '.inbounds = ((.inbounds // []) | map(select(((.tag // "") | startswith("cfa-")) | not)))' \
        "$CONFIG_FILE" > "$candidate" 2>/dev/null; then
        rm -f "$candidate"
        return 1
    fi
    if ! "$SINGBOX_BIN" check -c "$candidate" -c "$RELAY_CONFIG_FILE" >/dev/null 2>&1; then
        rm -f "$candidate"
        _error "组合校验失败, 已保持原配置不动"
        return 1
    fi
    local bak="${CONFIG_FILE}.cfa.bak.$$"
    cp -p "$CONFIG_FILE" "$bak" || { rm -f "$candidate"; return 1; }
    if ! mv -f "$candidate" "$CONFIG_FILE"; then
        rm -f "$candidate" "$bak"
        return 1
    fi
    chmod 600 "$CONFIG_FILE" 2>/dev/null || true
    if ! _manage_service restart; then
        mv -f "$bak" "$CONFIG_FILE"
        _manage_service restart >/dev/null 2>&1 || true
        rm -f "$bak"
        _error "重启失败, 已回滚原配置"
        return 1
    fi
    rm -f "$bak"
    _success "已从主配置移除全部 CF-A 入站 (${has} 个)"
    return 0
}

# --- 脚本入口 ---

main() {
    _check_root
    _detect_init_system
    
    # 强制预创建目录，防止后续 cp/mv 因路径不存在报错 (保底机制)
    mkdir -p "${SINGBOX_DIR}" 2>/dev/null
    chmod 700 "${SINGBOX_DIR}" 2>/dev/null || true
    
    # 1. 首次安装或依赖状态失效时才完整检查，避免每次 sb 进入菜单都触发包管理器
    _install_dependencies
    
    # 2. 根据核心安装状态决定初始化路径
    if [ -f "${SINGBOX_BIN}" ]; then
        # --- sing-box 已安装：执行完整的初始化与自愈检测 ---
        
        # 3. 检查配置文件
        if [ ! -f "${CONFIG_FILE}" ] || [ ! -f "${CLASH_YAML_FILE}" ]; then
             _info "检测到主配置文件缺失，正在初始化..."
             _initialize_config_files
        fi

        # 3.1 初始化中转配置 (配置隔离)
        _init_relay_config
        _ensure_relay_config || { _error "无法初始化 relay.json。"; return 1; }
        
        # 3.2 [关键修复] 清理主配置文件中的旧版残留
        local config_updated=false
        if _cleanup_legacy_config; then
            config_updated=true
        fi
        
        # 3.3 [热修复] 检测并补充 DNS 模块
        if _check_and_fix_dns; then
            config_updated=true
        fi

        # 新旧配置均按能力探测选择核心 NTP，不按 Podman/LXC 名称禁用。
        local ntp_before ntp_after
        ntp_before=$(jq -cS '.ntp // null' "$CONFIG_FILE")
        _time_prepare_ntp_config || { _error "时间补偿配置准备失败"; return 1; }
        ntp_after=$(jq -cS '.ntp // null' "$CONFIG_FILE")
        [ "$ntp_before" = "$ntp_after" ] || config_updated=true
        
        if [ "$config_updated" = true ]; then
            _manage_service restart
        fi
        
        # [BUG FIX] 检查并修复旧版服务文件
        if [ -f "$SERVICE_FILE" ]; then
            local need_update=false
            if grep -q "\-C " "$SERVICE_FILE"; then
                _warn "检测到旧版服务配置(目录加载模式导致冲突)，正在修复..."
                need_update=true
            fi
            if grep -q "ENABLE_DEPRECATED_" "$SERVICE_FILE"; then
                _warn "检测到 sing-box 1.14 已移除功能的旧兼容环境变量，正在清理..."
                need_update=true
            fi
            if [ "$INIT_SYSTEM" == "openrc" ] && ! grep -q "supervisor=" "$SERVICE_FILE"; then
                _warn "检测到旧版 OpenRC 服务配置，正在修复以兼容 Alpine..."
                need_update=true
            fi
            if [ "$INIT_SYSTEM" == "openrc" ] && { ! grep -Fq "pidfile=\"${PID_FILE}\"" "$SERVICE_FILE" || ! grep -Fq "checkpath -d -m 0700 ${RUNTIME_DIR}" "$SERVICE_FILE"; }; then
                _warn "检测到旧版 OpenRC PID 路径，正在迁移到 ${PID_FILE}..."
                need_update=true
            fi
            if [ "$need_update" = true ]; then
                if [ "$INIT_SYSTEM" == "systemd" ]; then
                     _create_systemd_service
                     systemctl daemon-reload
                elif [ "$INIT_SYSTEM" == "openrc" ]; then
                     _create_openrc_service
                fi
                if { [ "$INIT_SYSTEM" == "systemd" ] && systemctl is-active sing-box >/dev/null 2>&1; } || { [ "$INIT_SYSTEM" == "openrc" ] && rc-service sing-box status >/dev/null 2>&1; }; then
                    _manage_service restart
                fi
                _success "服务配置修复完成。"
            fi
        fi

        # 4. 首次安装或服务文件缺失时才创建，避免每次进入菜单都重写服务文件
        if [ -n "$SERVICE_FILE" ] && [ ! -f "$SERVICE_FILE" ]; then
            _create_service_files
        elif [ "$INIT_SYSTEM" == "direct" ] && [ ! -f "$LOG_FILE" ]; then
            touch "$LOG_FILE"
        fi
        _setup_log_cleanup
        _secure_state_permissions
    else
        # --- sing-box 未安装：仅显示提示，不自动安装 ---
        _warn "sing-box 核心未安装。请通过主菜单【核心管理】进行安装。"
    fi
    
    # SX: 公网 IP 探测放在进菜单前 —— 消息能留住, 菜单第一帧就能显示真实公网地址
    _ensure_public_ip_cache
    _main_menu
}

# 解析命令行参数: 未知参数直接报错, 不再逐个 shift 掉后进交互菜单
# (拼写错误/自动化调用传错参数时, 进菜单挂等 stdin 是最坏结果)。
_cli_usage_error() {
    echo "[错误] 未知参数: $1" >&2
    echo "用法: singbox.sh [keepalive|cleanup-logs|cfa-apply <payload.json>|cfa-remove|install-singbox [版本]|ensure-singbox]" >&2
    echo "      不带参数进入交互菜单。" >&2
    exit 2
}

if [ $# -gt 0 ]; then
    case "$1" in
        keepalive)
            [ $# -eq 1 ] || _cli_usage_error "$2"
            _argo_keepalive
            exit 0
            ;;
        cleanup-logs)
            [ $# -eq 1 ] || _cli_usage_error "$2"
            _cleanup_runtime_logs
            exit $?
            ;;
        cfa-apply)
            [ $# -eq 2 ] || { echo "[错误] 用法: singbox.sh cfa-apply <payload.json>" >&2; exit 1; }
            [ -f "$2" ] || { echo "[错误] payload 文件不存在: $2" >&2; exit 1; }
            _cfa_headless_init
            _with_state_lock _cfa_apply_impl "$2"
            exit $?
            ;;
        cfa-remove)
            [ $# -eq 1 ] || _cli_usage_error "$2"
            _cfa_headless_init
            _with_state_lock _cfa_remove_impl
            exit $?
            ;;
        install-singbox)
            [ $# -le 2 ] || _cli_usage_error "$3"
            _check_root
            _detect_init_system
            _install_or_update_singbox "${2:-latest}"
            exit $?
            ;;
        ensure-singbox)
            [ $# -eq 1 ] || _cli_usage_error "$2"
            _check_root
            _detect_init_system
            _require_singbox
            exit $?
            ;;
        *)
            _cli_usage_error "$1"
            ;;
    esac
fi

# SX: 非交互自动安装内核入口（避免参数传递问题）
if [ "${SX_AUTO_INSTALL_CORE:-0}" = "1" ]; then
    _check_root
    _detect_init_system
    _require_singbox
    exit $?
fi

main
