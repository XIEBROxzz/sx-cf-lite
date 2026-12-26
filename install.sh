#!/bin/sh
# ─────────────────────────────────────────────────────
#  SX-CF-lite 一键安装器
#  五件套落位 + sx 快捷命令 (指向主脚本, 自更新沿符号链接写回原位)
#  用法: bash install.sh            (从 GitHub 下载)
#        bash install.sh --local <dir>  (从本地目录安装, 测试用)
#  地基: /usr/local/etc/sx-cf-lite/{singbox,advanced_relay,parser,cf_lite,singbox-lite_tunnel}.sh
#        + /usr/local/bin/{sx,s,x} 快捷命令; rules/landing.json 供 [18] 落地规则集在线引用
# ─────────────────────────────────────────────────────
set -u

BASE="https://raw.githubusercontent.com/XIEBROxzz/sx-cf-lite/main"
DEST="/usr/local/etc/sx-cf-lite"
BIN_LINK="/usr/local/bin/sx"
FILES="singbox.sh advanced_relay.sh parser.sh cf_lite.sh singbox-lite_tunnel.sh"

[ "$(id -u)" = "0" ] || { echo "请用 root 运行: bash install.sh"; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "缺少 curl, 请先安装 (apt/yum/apk install curl)"; exit 1; }
command -v bash >/dev/null 2>&1 || { echo "缺少 bash, 请先安装 (apt/yum/apk install bash)"; exit 1; }

# --local 目录不存在必须报错, 不能静默改走在线下载 (用户以为装本地版实际装远程版)
if [ "${1:-}" = "--local" ]; then
    [ -n "${2:-}" ] && [ -d "$2" ] || { echo "--local 目录不存在: ${2:-<未指定>}"; exit 1; }
fi

mkdir -p "$DEST" || exit 1

# 五件套先全部下载/复制到暂存目录并逐个 bash -n 校验, 全部成功才落位;
# 中途失败不留下新旧混杂的半套脚本, 已装旧版保持原样。
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/sx-install.XXXXXX") || { echo "创建暂存目录失败"; exit 1; }
trap 'rm -rf "$STAGE"' EXIT
if [ "${1:-}" = "--local" ]; then
    echo "本地安装模式: 从 $2 复制五件套"
    for f in $FILES; do
        [ -f "$2/$f" ] || { echo "缺少 $f"; exit 1; }
        cp -f "$2/$f" "$STAGE/$f" || exit 1
    done
else
    for f in $FILES; do
        echo "下载 $f ..."
        curl -fsSL "$BASE/$f" -o "$STAGE/$f" || { echo "下载失败: $f (检查网络或确认仓库已推送)"; exit 1; }
    done
fi
for f in $FILES; do
    [ -s "$STAGE/$f" ] && bash -n "$STAGE/$f" || { echo "校验失败 (为空或语法错误): $f, 未落位"; exit 1; }
done
for f in $FILES; do
    mv -f "$STAGE/$f" "$DEST/$f" || { echo "落位失败: $f"; exit 1; }
    chmod +x "$DEST/$f" || exit 1
done
rm -rf "$STAGE"
trap - EXIT
ln -sf "$DEST/singbox.sh" "$BIN_LINK"
# SX: s = CF-B Argo 隧道直达 (与 x 同款拉取壳: 每次执行拉仓库最新版; 网络不通回退本地副本)
# 先摘除旧软链, 防止追加时的 cat> 顺着软链写坏目标脚本
rm -f /usr/local/bin/s
cat > /usr/local/bin/s << 'SCEOF'
#!/bin/sh
# sx-shortcut-v3: 优先运行已安装的本地副本; 仅本地缺失时才下载
local_copy=/usr/local/etc/sx-cf-lite/singbox-lite_tunnel.sh
[ -f "$local_copy" ] && exec bash "$local_copy" "$@"
tmp=$(mktemp /tmp/sb-argo.XXXXXX) || exit 1
trap 'rm -f "$tmp"' EXIT
if curl -fsSL https://raw.githubusercontent.com/XIEBROxzz/sx-cf-lite/main/singbox-lite_tunnel.sh -o "$tmp" && [ -s "$tmp" ] && bash -n "$tmp"; then
    bash "$tmp" "$@"
else
    echo "下载失败且无本地副本, 请检查网络后重试" >&2
    exit 1
fi
SCEOF
chmod +x /usr/local/bin/s
rm -f /usr/local/bin/x
cat > /usr/local/bin/x << 'SCEOF'
#!/bin/sh
# sx-shortcut-v3: 优先运行已安装的本地副本; 仅本地缺失时才下载
local_copy=/usr/local/etc/sx-cf-lite/cf_lite.sh
[ -f "$local_copy" ] && exec bash "$local_copy" "$@"
tmp=$(mktemp /tmp/sing-box-cf-lite.XXXXXX) || exit 1
trap 'rm -f "$tmp"' EXIT
if curl -fsSL https://raw.githubusercontent.com/XIEBROxzz/sx-cf-lite/main/cf_lite.sh -o "$tmp" && [ -s "$tmp" ] && bash -n "$tmp"; then
    bash "$tmp" "$@"
else
    echo "下载失败且无本地副本, 请检查网络后重试" >&2
    exit 1
fi
SCEOF
chmod +x /usr/local/bin/x
echo ""
echo "  ✓ SX-CF-lite 安装完成"
echo "  组件目录: $DEST"
echo "  快捷命令: sx / s / x  (若提示找不到命令, 重新登录 shell 即可)"
# SX: 安装完成后自动安装/更新 sing-box 最新稳定版内核 (等同菜单 [15] 选项 1)
echo ""
echo "  ---------- install sing-box core ----------"
if SX_AUTO_INSTALL_CORE=1 bash "$DEST/singbox.sh"; then
    echo "  sing-box core install/update done"
else
    echo "  sing-box core install failed; install later via sx menu [15]"
fi

# SX: 安装完成直接拉起主菜单, 免去再手动敲一遍
if [ -t 0 ]; then
    echo ""
    echo "  ──────────── 进入主菜单 ────────────"
    bash "$DEST/singbox.sh"
    if [ -f "$DEST/singbox.sh" ]; then
        echo ""
        echo "  (已退出主菜单, 下次进入: bash sx)"
    fi
else
    echo "  (非交互环境, 跳过自动启动菜单)"
fi

