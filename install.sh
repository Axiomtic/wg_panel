#!/bin/bash
# ============================================================
# WG Panel - 完整部署脚本
# 安装 WireGuard + Web 管理面板 + CLI 工具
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
WG_CONF="/etc/wireguard/wg0.conf"
WG_DIR="/etc/wireguard"

echo -e "${BOLD}${BLUE}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${BLUE}║     WG Panel 完整部署                            ║${NC}"
echo -e "${BOLD}${BLUE}╚══════════════════════════════════════════════════╝${NC}"
echo ""

# ============================================================
# 1. 检测系统包管理器
# ============================================================
info "检测系统环境..."

if command -v apt-get &>/dev/null; then
    PKG_MGR="apt-get"
elif command -v dnf &>/dev/null; then
    PKG_MGR="dnf"
elif command -v yum &>/dev/null; then
    PKG_MGR="yum"
else
    err "无法识别的包管理器（需要 apt-get / dnf / yum）"
fi

# ============================================================
# 2. 安装 WireGuard
# ============================================================
info "安装 WireGuard..."

if ! command -v wg &>/dev/null; then
    case "$PKG_MGR" in
        apt-get)
            apt-get update -qq
            apt-get install -y -qq wireguard-tools iptables curl
            ;;
        dnf)   dnf install -y wireguard-tools iptables curl ;;
        yum)
            yum install -y epel-release
            yum install -y wireguard-tools iptables curl
            ;;
    esac
    log "WireGuard 安装完成"
else
    log "WireGuard 已安装"
fi

# ============================================================
# 3. 配置 IP 转发
# ============================================================
info "配置 IP 转发..."

if [ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" != "1" ]; then
    sysctl -w net.ipv4.ip_forward=1
fi
if grep -q "^net.ipv4.ip_forward" /etc/sysctl.conf 2>/dev/null; then
    sed -i 's/^net.ipv4.ip_forward.*/net.ipv4.ip_forward = 1/' /etc/sysctl.conf
else
    echo "net.ipv4.ip_forward = 1" >> /etc/sysctl.conf
fi
log "IP 转发已启用"

# ============================================================
# 4. 初始化 WireGuard 接口
# ============================================================
info "配置 WireGuard 接口..."

mkdir -p "$WG_DIR"
chmod 700 "$WG_DIR"

# 生成服务器密钥（如果不存在）
if [ ! -f "$WG_DIR/server_private.key" ]; then
    wg genkey | tee "$WG_DIR/server_private.key" | wg pubkey > "$WG_DIR/server_public.key"
    chmod 600 "$WG_DIR/server_private.key" "$WG_DIR/server_public.key"
    log "服务器密钥已生成"
else
    log "服务器密钥已存在"
fi

SERVER_PRIVKEY=$(cat "$WG_DIR/server_private.key")
DEFAULT_IFACE=$(ip -4 route show default 2>/dev/null | awk '{print $5}' | head -1)

# 写入 wg0.conf（如果不存在）
if [ ! -f "$WG_CONF" ]; then
    cat > "$WG_CONF" << WGEOF
[Interface]
PrivateKey = $SERVER_PRIVKEY
Address = 10.0.0.1/24
ListenPort = 51820

PostUp = iptables -I FORWARD -i wg0 -j ACCEPT
PostUp = iptables -I FORWARD -o wg0 -j ACCEPT
PostUp = iptables -t nat -I POSTROUTING -o $DEFAULT_IFACE -j MASQUERADE
PostDown = iptables -D FORWARD -i wg0 -j ACCEPT
PostDown = iptables -D FORWARD -o wg0 -j ACCEPT
PostDown = iptables -t nat -D POSTROUTING -o $DEFAULT_IFACE -j MASQUERADE
WGEOF
    chmod 600 "$WG_CONF"
    log "WireGuard 配置已写入 $WG_CONF"
else
    log "WireGuard 配置已存在，跳过写入"
fi

# 初始化 peers.json
if [ ! -f "$WG_DIR/peers.json" ]; then
    echo '{}' > "$WG_DIR/peers.json"
    chmod 600 "$WG_DIR/peers.json"
fi

# 启动 WireGuard
if systemctl is-active --quiet wg-quick@wg0 2>/dev/null; then
    log "WireGuard 已在运行"
else
    systemctl enable --now wg-quick@wg0
    log "WireGuard 已启动"
fi

# ============================================================
# 5. 部署 Web 管理面板
# ============================================================
info "部署 Web 管理面板..."

mkdir -p "$PANEL_DIR/templates" "$PANEL_DIR/static/downloads"

# Python 虚拟环境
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
# 6. 注册 systemd 服务
# ============================================================
info "注册 systemd 服务..."

cp "$SCRIPT_DIR/wg-panel.service" /etc/systemd/system/wg-panel.service
sed -i "s/__PORT__/$PORT/" /etc/systemd/system/wg-panel.service

# 如果设置了管理员密码环境变量，写入 service 文件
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
# 7. 安装 CLI 管理工具
# ============================================================
info "安装 CLI 管理工具..."

cp "$SCRIPT_DIR/wg-manage.sh" /usr/local/bin/wg-manage
chmod 755 /usr/local/bin/wg-manage
log "CLI 工具已安装: /usr/local/bin/wg-manage"

# ============================================================
# 8. 下载 WireGuard 客户端安装包
# ============================================================
info "下载客户端安装包..."

DOWNLOADS_DIR="$PANEL_DIR/static/downloads"

download_file() {
    local url="$1" name="$2"
    if [ ! -f "$DOWNLOADS_DIR/$name" ]; then
        curl -sL --connect-timeout 30 -o "$DOWNLOADS_DIR/$name" "$url" 2>/dev/null && \
            log "已下载: $name" || warn "下载失败: $name (可稍后手动下载)"
    else
        log "已存在: $name"
    fi
}

download_file "https://f-droid.org/repo/com.wireguard.android_4858.apk" "com.wireguard.android.apk"
download_file "https://download.wireguard.com/windows-client/wireguard-amd64-1.0.20220627.msi" "wireguard-amd64.msi"
download_file "https://download.wireguard.com/windows-client/wireguard-arm64-1.0.20220627.msi" "wireguard-arm64.msi"
download_file "https://download.wireguard.com/windows-client/wireguard-x86-1.0.20220627.msi" "wireguard-x86.msi"

# ============================================================
# 9. 完成
# ============================================================
SERVER_IP_ADDR=$(ip -4 addr show scope global | grep -oP 'inet \K[\d.]+' | head -1 || echo "服务器IP")

echo ""
echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${GREEN}║     ✓ 安装完成！                                 ║${NC}"
echo -e "${BOLD}${GREEN}╚══════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  ${BOLD}Web 管理面板:${NC}  http://${SERVER_IP_ADDR}:${PORT}"
echo -e "  ${BOLD}默认账号:${NC}      admin"
echo -e "  ${BOLD}默认密码:${NC}      admin123"
echo ""
echo -e "  ${BOLD}CLI 管理:${NC}"
echo -e "    wg-manage list              查看所有用户"
echo -e "    wg-manage add <用户名>       添加用户"
echo -e "    wg-manage remove <用户名>    删除用户"
echo ""
echo -e "  ${BOLD}服务管理:${NC}"
echo -e "    systemctl status wg-panel      查看面板状态"
echo -e "    systemctl status wg-quick@wg0  查看 WG 状态"
echo -e "    journalctl -u wg-panel -f      查看面板日志"
echo ""
echo -e "  ${RED}${BOLD}登录后请立即修改管理员密码！${NC}"
echo -e "  ${YELLOW}邮件功能需设置环境变量: WG_SMTP_HOST, WG_SMTP_SENDER, WG_SMTP_PASSWORD${NC}"
echo ""
