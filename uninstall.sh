#!/bin/bash
# ============================================================
# WG Panel - 卸载脚本
# ============================================================
set -eo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'

log()  { echo -e "${GREEN}[✓]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
err()  { echo -e "${RED}[✗]${NC} $1"; exit 1; }
info() { echo -e "${BLUE}[i]${NC} $1"; }

if [ "$EUID" -ne 0 ]; then err "请使用 root 权限运行: sudo $0"; fi

echo -e "${BOLD}${RED}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${RED}║     WG Panel 卸载                                ║${NC}"
echo -e "${BOLD}${RED}╚══════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${RED}${BOLD}⚠ 此操作将卸载 WG Panel${NC}"
echo ""
echo "这将:"
echo "  - 停止并删除 wg-panel 服务"
echo "  - 删除 /opt/wg-panel/ 目录"
echo "  - 删除 /usr/local/bin/wg-manage"
echo ""

read -rp "确认卸载? [y/N] " confirm
if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
    echo "已取消"
    exit 0
fi

echo ""

# ============================================================
# 1. 停止并禁用面板服务
# ============================================================
info "处理 wg-panel 服务..."

if systemctl is-active --quiet wg-panel 2>/dev/null; then
    systemctl stop wg-panel
    log "已停止 wg-panel"
fi
if systemctl is-enabled --quiet wg-panel 2>/dev/null; then
    systemctl disable wg-panel
    log "已禁用 wg-panel 自启动"
fi

rm -f /etc/systemd/system/wg-panel.service
systemctl daemon-reload
log "已删除 systemd 服务文件"

# ============================================================
# 2. 询问是否卸载 WireGuard
# ============================================================
echo ""
read -rp "同时卸载 WireGuard (wg-quick@wg0)? [y/N] " remove_wg
if [[ "$remove_wg" == "y" || "$remove_wg" == "Y" ]]; then
    info "卸载 WireGuard..."

    if systemctl is-active --quiet wg-quick@wg0 2>/dev/null; then
        systemctl stop wg-quick@wg0
    fi
    if systemctl is-enabled --quiet wg-quick@wg0 2>/dev/null; then
        systemctl disable wg-quick@wg0
    fi

    # 清理 iptables 规则
    iptables -D FORWARD -i wg0 -j ACCEPT 2>/dev/null || true
    iptables -D FORWARD -o wg0 -j ACCEPT 2>/dev/null || true

    # 询问保留数据
    read -rp "保留 WireGuard 配置 (/etc/wireguard/)? [Y/n] " keep_wg
    if [[ "$keep_wg" == "n" || "$keep_wg" == "N" ]]; then
        rm -rf /etc/wireguard/
        log "已删除 /etc/wireguard/"
    else
        warn "已保留 /etc/wireguard/ (手动删除: rm -rf /etc/wireguard/)"
    fi
else
    warn "已跳过 WireGuard 卸载"
fi

# ============================================================
# 3. 删除面板文件
# ============================================================
echo ""
info "删除面板文件..."

# 询问保留用户数据
if [ -f /opt/wg-panel/users.json ]; then
    read -rp "保留用户数据 (users.json, ip_cache.json)? [Y/n] " keep_data
    if [[ "$keep_data" == "n" || "$keep_data" == "N" ]]; then
        rm -f /opt/wg-panel/users.json /opt/wg-panel/ip_cache.json
        log "已删除用户数据"
    else
        warn "已保留用户数据于 /opt/wg-panel/"
    fi
fi

# 删除面板文件
rm -rf /opt/wg-panel/venv /opt/wg-panel/templates /opt/wg-panel/static \
       /opt/wg-panel/app.py /opt/wg-panel/__pycache__

rmdir /opt/wg-panel 2>/dev/null && log "已删除 /opt/wg-panel/" || \
    warn "/opt/wg-panel/ 非空（可能保留了数据文件）"

# ============================================================
# 4. 删除 CLI 工具
# ============================================================
rm -f /usr/local/bin/wg-manage
log "已删除 /usr/local/bin/wg-manage"

echo ""
echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${GREEN}║     ✓ 卸载完成                                   ║${NC}"
echo -e "${BOLD}${GREEN}╚══════════════════════════════════════════════════╝${NC}"
echo ""
