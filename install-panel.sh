#!/bin/bash
# ============================================================
# WG Panel - 仅面板部署脚本
# 假设 WireGuard 已配置并运行
# ============================================================
set -eo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'

log()  { echo -e "${GREEN}[✓]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
err()  { echo -e "${RED}[✗]${NC} $1"; exit 1; }
info() { echo -e "${BLUE}[i]${NC} $1"; }

PORT=8080
while [[ $# -gt 0 ]]; do
    case "$1" in
        --port) PORT="$2"; shift 2 ;;
        --help|-h)
            echo "用法: $0 [--port PORT]"
            echo "  --port   Web 面板监听端口 (默认: 8080)"
            exit 0 ;;
        *) err "未知参数: $1" ;;
    esac
done

if [ "$EUID" -ne 0 ]; then err "请使用 root 权限运行: sudo $0"; fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PANEL_DIR="/opt/wg-panel"

echo -e "${BOLD}${BLUE}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${BLUE}║     WG Panel - 面板部署                          ║${NC}"
echo -e "${BOLD}${BLUE}╚══════════════════════════════════════════════════╝${NC}"
echo ""

# ============================================================
# 前置检查
# ============================================================
info "检查 WireGuard 状态..."

if ! command -v wg &>/dev/null; then
    err "WireGuard 未安装。请先运行 install.sh 完整部署，或手动安装 wireguard-tools"
fi

if ! wg show wg0 &>/dev/null; then
    warn "wg0 接口不存在或未启动"
    read -rp "继续安装面板？[y/N] " confirm
    [[ "$confirm" != "y" && "$confirm" != "Y" ]] && err "已取消安装"
fi

# ============================================================
# 部署面板
# ============================================================
info "部署 Web 管理面板..."

mkdir -p "$PANEL_DIR/templates" "$PANEL_DIR/static/downloads"

if [ ! -f "$PANEL_DIR/venv/bin/python" ]; then
    python3 -m venv "$PANEL_DIR/venv"
    log "Python 虚拟环境已创建"
fi

"$PANEL_DIR/venv/bin/pip" install --quiet -r "$SCRIPT_DIR/requirements.txt"
log "Python 依赖已安装"

cp "$SCRIPT_DIR/app.py" "$PANEL_DIR/"
cp "$SCRIPT_DIR/templates/"*.html "$PANEL_DIR/templates/"
cp "$SCRIPT_DIR/static/style.css" "$PANEL_DIR/static/"
cp "$SCRIPT_DIR/static/downloads/.gitkeep" "$PANEL_DIR/static/downloads/"

log "面板文件已部署"

# ============================================================
# systemd 服务
# ============================================================
info "注册 systemd 服务..."

cp "$SCRIPT_DIR/wg-panel.service" /etc/systemd/system/wg-panel.service
sed -i "s/__PORT__/$PORT/" /etc/systemd/system/wg-panel.service

if [ -n "$WG_ADMIN_PASSWORD" ]; then
    echo "Environment=WG_ADMIN_PASSWORD=$WG_ADMIN_PASSWORD" >> /etc/systemd/system/wg-panel.service
fi

systemctl daemon-reload
systemctl enable --now wg-panel

if systemctl is-active --quiet wg-panel; then
    log "wg-panel 服务已启动"
else
    warn "wg-panel 启动失败，请检查: journalctl -u wg-panel -n 20"
fi

# ============================================================
# CLI 工具
# ============================================================
info "安装 CLI 管理工具..."

cp "$SCRIPT_DIR/wg-manage.sh" /usr/local/bin/wg-manage
chmod 755 /usr/local/bin/wg-manage
log "CLI 工具已安装"

# ============================================================
# 下载客户端安装包
# ============================================================
info "下载客户端安装包..."

DOWNLOADS_DIR="$PANEL_DIR/static/downloads"

download_file() {
    local url="$1" name="$2"
    if [ ! -f "$DOWNLOADS_DIR/$name" ]; then
        curl -sL --connect-timeout 30 -o "$DOWNLOADS_DIR/$name" "$url" 2>/dev/null && \
            log "已下载: $name" || warn "下载失败: $name"
    else
        log "已存在: $name"
    fi
}

download_file "https://f-droid.org/repo/com.wireguard.android_4858.apk" "com.wireguard.android.apk"
download_file "https://download.wireguard.com/windows-client/wireguard-amd64-1.0.20220627.msi" "wireguard-amd64.msi"
download_file "https://download.wireguard.com/windows-client/wireguard-arm64-1.0.20220627.msi" "wireguard-arm64.msi"
download_file "https://download.wireguard.com/windows-client/wireguard-x86-1.0.20220627.msi" "wireguard-x86.msi"

# ============================================================
# 完成
# ============================================================
SERVER_IP_ADDR=$(ip -4 addr show scope global | grep -oP 'inet \K[\d.]+' | head -1 || echo "服务器IP")

echo ""
echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${GREEN}║     ✓ 面板部署完成！                             ║${NC}"
echo -e "${BOLD}${GREEN}╚══════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  ${BOLD}Web 管理面板:${NC}  http://${SERVER_IP_ADDR}:${PORT}"
echo -e "  ${BOLD}默认账号:${NC}      admin / admin123"
echo ""
