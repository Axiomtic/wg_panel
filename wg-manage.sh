#!/bin/bash
# ============================================================
# wg-manage - WireGuard 虚拟局域网管理工具
# ============================================================
set -e

WG_CONF="/etc/wireguard/wg0.conf"
WG_DIR="/etc/wireguard"
PEERS_DB="/etc/wireguard/peers.json"
SERVER_IP="10.0.0.1"
SUBNET="10.0.0.0/24"
LISTEN_PORT="51820"
PANEL_URL="http://10.0.0.1:80"

# 颜色
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# ============================================================
# 工具函数
# ============================================================

init_db() {
    if [ ! -f "$PEERS_DB" ]; then
        echo '{}' > "$PEERS_DB"
        chmod 600 "$PEERS_DB"
    fi
}

del_peer_info() {
    local name=$1
    python3 -c "
import json
with open('$PEERS_DB') as f:
    db = json.load(f)
db.pop('$name', None)
with open('$PEERS_DB', 'w') as f:
    json.dump(db, f, indent=2, ensure_ascii=False)
"
}

get_next_ip() {
    python3 -c "
import json, subprocess

try:
    with open('$PEERS_DB') as f:
        db = json.load(f)
    used = {p['ip'] for p in db.values() if 'ip' in p}
except:
    used = set()

try:
    out = subprocess.check_output(['wg', 'show', 'wg0', 'allowed-ips'], text=True)
    for line in out.strip().split('\n'):
        if '/32' in line:
            used.add(line.strip().split('/')[0])
except:
    pass

used.add('$SERVER_IP')

for i in range(2, 255):
    ip = f'10.0.0.{i}'
    if ip not in used:
        print(ip)
        exit(0)
print('')
exit(1)
"
}

generate_token() {
    python3 -c "import secrets, string; print(''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(12)))"
}

get_public_ip() {
    curl -s --connect-timeout 5 ifconfig.me 2>/dev/null || \
    curl -s --connect-timeout 5 ipinfo.io/ip 2>/dev/null || \
    echo "未知"
}

# ============================================================
# 格式化输出 (Python)
# ============================================================

_py_format() {
    python3 -c "
import json, subprocess, time, re, sys

try:
    dump = subprocess.check_output(['wg', 'show', 'wg0', 'dump'], text=True).strip().split('\n')
except:
    print('无法获取 WireGuard 状态')
    sys.exit(1)

peers_raw = {}
for line in dump[1:]:
    parts = line.strip().split('\t')
    if len(parts) >= 8:
        pubkey = parts[0]
        peers_raw[pubkey] = {
            'endpoint': parts[2] or '-',
            'allowed_ips': parts[3],
            'handshake': int(parts[4]) if parts[4] else 0,
            'rx': int(parts[5]) if parts[5] else 0,
            'tx': int(parts[6]) if parts[6] else 0,
            'ip': parts[3].replace('/32', '') if '/32' in parts[3] else parts[3],
        }

try:
    with open('$PEERS_DB') as f:
        db = json.load(f)
except:
    db = {}

pubkey_to_name = {}
for name, info in db.items():
    if 'public_key' in info:
        pubkey_to_name[info['public_key']] = name

now = int(time.time())

def fmt_bytes(b):
    if b < 1024: return f'{b} B'
    elif b < 1048576: return f'{b/1024:.1f} KiB'
    elif b < 1073741824: return f'{b/1048576:.1f} MiB'
    else: return f'{b/1073741824:.2f} GiB'

mode = '$1'
target_ip = '$2'

if mode == 'dashboard':
    online_count = 0
    if not peers_raw:
        print('  (暂无已配置的用户)')
    else:
        for pubkey, p in peers_raw.items():
            name = pubkey_to_name.get(pubkey, '(未命名)')
            ip = p['ip']
            online = (now - p['handshake']) < 180 if p['handshake'] else False
            if online:
                online_count += 1

            if p['handshake']:
                ago = now - p['handshake']
                if ago < 60: hs_str = f'{ago} 秒前'
                elif ago < 3600: hs_str = f'{ago // 60} 分钟前'
                else: hs_str = f'{ago // 3600} 小时前'
            else:
                hs_str = '从未'

            # 延迟检测
            latency = 'N/A'
            try:
                out = subprocess.check_output(['ping', '-c', '2', '-W', '2', ip],
                    text=True, stderr=subprocess.STDOUT, timeout=5)
                m = re.search(r'min/avg/max/mdev = [\d.]+/([\d.]+)/', out)
                if m: latency = f'{float(m.group(1)):.1f} ms'
            except:
                pass

            status_icon = '\033[0;32m🟢 在线\033[0m' if online else '\033[0;90m⚫ 离线\033[0m'
            print(f\"\\033[1m{name}\\033[0m  {status_icon}\")
            print(f\"  IP: {ip}    端点: {p['endpoint']}\")
            print(f\"  最后握手: {hs_str}    延迟: {latency}\")
            print(f\"  流量: ↓{fmt_bytes(p['rx'])}  ↑{fmt_bytes(p['tx'])}\")
            print()

    total = len(peers_raw)
    print(f\"\\033[1m总计: {total} 个用户, {online_count} 个在线\\033[0m\")

elif mode == 'table':
    print(f'{\"名称\":<12} {\"IP\":<12} {\"状态\":<6} {\"最后握手\":<12} {\"延迟\":<10} {\"下载\":<12} {\"上传\":<12}')
    print('-' * 80)
    for pubkey, p in peers_raw.items():
        name = pubkey_to_name.get(pubkey, '(未命名)')
        online = '在线' if (p['handshake'] and (now - p['handshake']) < 180) else '离线'
        if p['handshake']:
            ago = now - p['handshake']
            hs_str = f'{ago}s' if ago < 60 else f'{ago//60}m' if ago < 3600 else f'{ago//3600}h'
        else:
            hs_str = '-'
        lat = '-'
        try:
            out = subprocess.check_output(['ping', '-c', '2', '-W', '2', p['ip']],
                text=True, stderr=subprocess.STDOUT, timeout=5)
            m = re.search(r'min/avg/max/mdev = [\d.]+/([\d.]+)/', out)
            if m: lat = f'{float(m.group(1)):.0f}ms'
        except:
            pass
        print(f'{name:<12} {p[\"ip\"]:<12} {online:<6} {hs_str:<12} {lat:<10} {fmt_bytes(p[\"rx\"]):<12} {fmt_bytes(p[\"tx\"]):<12}')

elif mode == 'json':
    peers = []
    for pubkey, p in peers_raw.items():
        name = pubkey_to_name.get(pubkey, '(未命名)')
        online = (now - p['handshake']) < 180 if p['handshake'] else False
        if p['handshake']:
            ago = now - p['handshake']
            if ago < 60: hs_str = f'{ago}s'
            elif ago < 3600: hs_str = f'{ago//60}m'
            else: hs_str = f'{ago//3600}h'
        else:
            hs_str = 'never'
        lat = None
        try:
            out = subprocess.check_output(['ping', '-c', '2', '-W', '2', p['ip']],
                text=True, stderr=subprocess.STDOUT, timeout=5)
            m = re.search(r'min/avg/max/mdev = [\d.]+/([\d.]+)/', out)
            if m: lat = round(float(m.group(1)), 1)
        except:
            pass
        info = db.get(pubkey_to_name.get(pubkey, ''), {})
        peers.append({
            'name': name,
            'ip': p['ip'],
            'endpoint': p['endpoint'],
            'online': online,
            'handshake_ago': hs_str,
            'latency_ms': lat,
            'rx_bytes': p['rx'],
            'tx_bytes': p['tx'],
            'token': info.get('token', ''),
            'created_at': info.get('created_at', 0),
        })
    print(json.dumps({'peers': peers, 'total': len(peers), 'online': sum(1 for p in peers if p['online'])}, ensure_ascii=False))
"
}

# ============================================================
# 子命令
# ============================================================

cmd_list() {
    echo -e "${BOLD}${BLUE}══════════════════════════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD}${BLUE}  WireGuard 用户列表${NC}"
    echo -e "${BOLD}${BLUE}══════════════════════════════════════════════════════════════════════════════${NC}"
    echo ""
    _py_format dashboard
}

cmd_add() {
    local name=$1
    if [ -z "$name" ]; then
        echo -e "${RED}用法: $0 add <用户名>${NC}"
        exit 1
    fi

    init_db

    # 检查是否已存在
    local existing
    existing=$(python3 -c "
import json
with open('$PEERS_DB') as f:
    db = json.load(f)
print('yes' if '$name' in db else 'no')
")
    if [ "$existing" = "yes" ]; then
        echo -e "${RED}错误: 用户 '${name}' 已存在${NC}"
        exit 1
    fi

    # 获取下一个 IP
    local next_ip
    next_ip=$(get_next_ip)
    if [ -z "$next_ip" ]; then
        echo -e "${RED}错误: 没有可用 IP (子网已满)${NC}"
        exit 1
    fi

    # 生成密钥
    cd "$WG_DIR"
    local private_key public_key
    private_key=$(wg genkey)
    public_key=$(echo "$private_key" | wg pubkey)

    echo "$private_key" > "${name}_private.key"
    echo "$public_key" > "${name}_public.key"
    chmod 600 "${name}_private.key"

    # 添加到 WireGuard
    wg set wg0 peer "$public_key" allowed-ips "${next_ip}/32"
    wg-quick save wg0

    # 生成 invite token
    local token
    token=$(generate_token)

    # 保存到 peers.json
    python3 -c "
import json, time
with open('$PEERS_DB') as f:
    db = json.load(f)
db['$name'] = {
    'ip': '$next_ip',
    'public_key': '$public_key',
    'private_key': '$private_key',
    'token': '$token',
    'created_at': int(time.time())
}
with open('$PEERS_DB', 'w') as f:
    json.dump(db, f, indent=2, ensure_ascii=False)
"

    # 获取公网 IP
    local public_ip
    public_ip=$(get_public_ip)

    # 生成客户端配置
    local server_pubkey
    server_pubkey=$(cat "$WG_DIR/server_public.key")

    cat > "${WG_DIR}/${name}.conf" << EOF
[Interface]
PrivateKey = ${private_key}
Address = ${next_ip}/24
DNS = 8.8.8.8, 1.1.1.1

[Peer]
PublicKey = ${server_pubkey}
Endpoint = ${public_ip}:${LISTEN_PORT}
AllowedIPs = 10.0.0.0/24
PersistentKeepalive = 25
EOF

    chmod 644 "${WG_DIR}/${name}.conf"

    echo ""
    echo -e "${GREEN}${BOLD}✓ 用户 '${name}' 添加成功${NC}"
    echo ""
    echo -e "  IP 地址:   ${BOLD}${next_ip}${NC}"
    echo -e "  配置文件:  ${WG_DIR}/${name}.conf"
    echo ""
    echo -e "  ${CYAN}邀请链接:  http://10.0.0.1:80/join/${token}${NC}"
    echo ""
}

cmd_remove() {
    local name=$1
    if [ -z "$name" ]; then
        echo -e "${RED}用法: $0 remove <用户名>${NC}"
        exit 1
    fi

    init_db

    local public_key
    public_key=$(python3 -c "
import json
with open('$PEERS_DB') as f:
    db = json.load(f)
print(db.get('$name', {}).get('public_key', ''))
")

    if [ -z "$public_key" ]; then
        echo -e "${RED}错误: 用户 '${name}' 不存在${NC}"
        exit 1
    fi

    wg set wg0 peer "$public_key" remove
    wg-quick save wg0

    rm -f "${WG_DIR}/${name}_private.key" "${WG_DIR}/${name}_public.key" "${WG_DIR}/${name}.conf"
    del_peer_info "$name"

    echo -e "${GREEN}✓ 用户 '${name}' 已删除${NC}"
}

cmd_invite() {
    local name=$1
    if [ -z "$name" ]; then
        echo -e "${RED}用法: $0 invite <用户名>${NC}"
        exit 1
    fi

    init_db

    local token
    token=$(python3 -c "
import json
with open('$PEERS_DB') as f:
    db = json.load(f)
print(db.get('$name', {}).get('token', ''))
")

    if [ -z "$token" ]; then
        echo -e "${RED}错误: 用户 '${name}' 不存在或没有邀请 token${NC}"
        exit 1
    fi

    echo ""
    echo -e "${GREEN}${BOLD}✓ 用户 '${name}' 的邀请信息${NC}"
    echo ""
    echo -e "  ${BOLD}邀请链接:${NC}"
    echo -e "  ${CYAN}http://10.0.0.1:80/join/${token}${NC}"
    echo ""
    echo -e "  分享方式:"
    echo -e "  1. 已连上 WG 的好友直接打开链接"
    echo -e "  2. 新人 → 把 ${CYAN}/etc/wireguard/${name}.conf${NC} 文件发给他"
    echo -e "  3. 或者运行 ${CYAN}wg-manage qr ${name}${NC} 扫码分享"
    echo ""

    if systemctl is-active --quiet wg-panel 2>/dev/null; then
        echo -e "  ${GREEN}管理面板正在运行 ✓${NC}"
    else
        echo -e "  ${YELLOW}提示: 管理面板未启动，邀请链接暂不可用${NC}"
        echo -e "  启动: ${CYAN}sudo systemctl start wg-panel${NC}"
    fi
    echo ""
}

cmd_qr() {
    local name=$1
    if [ -z "$name" ]; then
        echo -e "${RED}用法: $0 qr <用户名>${NC}"
        exit 1
    fi

    local conf_file="${WG_DIR}/${name}.conf"
    if [ ! -f "$conf_file" ]; then
        echo -e "${RED}错误: 配置文件不存在: ${conf_file}${NC}"
        exit 1
    fi

    if python3 -c "import qrcode" 2>/dev/null; then
        python3 -c "
import qrcode
with open('$conf_file') as f:
    content = f.read()
qr = qrcode.QRCode(border=2)
qr.add_data(content)
qr.make(fit=True)
qr.print_ascii()
"
    else
        echo -e "${YELLOW}qrcode 模块未安装，显示为文本:${NC}"
        echo ""
        echo "══════════ 配置文件 ══════════"
        cat "$conf_file"
        echo "══════════════════════════════"
    fi
    echo ""
    echo -e "${CYAN}提示: 手机 WireGuard App 可扫码导入配置${NC}"
}

cmd_status() {
    echo -e "${BOLD}${BLUE}══════════════════════════════════════════════════════════════════════════════${NC}"
    echo -e "${BOLD}${BLUE}  WireGuard 状态总览${NC}"
    echo -e "${BOLD}${BLUE}══════════════════════════════════════════════════════════════════════════════${NC}"
    echo ""

    echo -e "${BOLD}接口信息:${NC}"
    wg show wg0 2>/dev/null | head -4 | while read line; do echo "  $line"; done
    echo ""

    init_db
    python3 -c "
import json, subprocess, time, sys

try:
    dump = subprocess.check_output(['wg', 'show', 'wg0', 'dump'], text=True).strip().split('\n')
except:
    print('无法获取状态')
    sys.exit(1)

now = int(time.time())
total = len(dump) - 1
online = 0
total_rx = 0
total_tx = 0

for line in dump[1:]:
    parts = line.strip().split('\t')
    if len(parts) >= 8:
        hs = int(parts[4]) if parts[4] else 0
        total_rx += int(parts[5]) if parts[5] else 0
        total_tx += int(parts[6]) if parts[6] else 0
        if hs and (now - hs) < 180:
            online += 1

def fmt(b):
    if b < 1048576: return f'{b/1024:.1f} KiB'
    elif b < 1073741824: return f'{b/1048576:.1f} MiB'
    else: return f'{b/1073741824:.2f} GiB'

print(f'  用户总数: {total}')
print(f'  在线用户: {online}')
print(f'  总下载:   {fmt(total_rx)}')
print(f'  总上传:   {fmt(total_tx)}')
print(f'  运行端口: ${LISTEN_PORT}')
"
    echo ""
    echo -e "${BOLD}配置:${NC}"
    echo "  子网:       ${SUBNET}"
    echo "  服务器 IP:  ${SERVER_IP}"
    echo "  管理面板:   ${PANEL_URL}"
    echo ""
    echo -e "${BOLD}常用命令:${NC}"
    echo "  wg-manage list          查看用户列表"
    echo "  wg-manage add <name>    添加用户"
    echo "  wg-manage invite <name> 生成邀请链接"
    echo "  wg-manage qr <name>     终端显示二维码"
}

cmd_rename() {
    local old_name=$1 new_name=$2
    if [ -z "$old_name" ] || [ -z "$new_name" ]; then
        echo -e "${RED}用法: $0 rename <旧名称> <新名称>${NC}"
        exit 1
    fi
    init_db

    local result
    result=$(python3 -c "
import json
with open('$PEERS_DB') as f:
    db = json.load(f)
if '$old_name' not in db:
    print('NOTFOUND')
elif '$new_name' in db:
    print('EXISTS')
else:
    db['$new_name'] = db.pop('$old_name')
    with open('$PEERS_DB', 'w') as f:
        json.dump(db, f, indent=2, ensure_ascii=False)
    print('OK')
")

    case "$result" in
        NOTFOUND) echo -e "${RED}错误: 用户 '${old_name}' 不存在${NC}"; exit 1 ;;
        EXISTS)   echo -e "${RED}错误: 用户 '${new_name}' 已存在${NC}"; exit 1 ;;
    esac

    for ext in "_private.key" "_public.key" ".conf"; do
        [ -f "${WG_DIR}/${old_name}${ext}" ] && mv "${WG_DIR}/${old_name}${ext}" "${WG_DIR}/${new_name}${ext}"
    done

    echo -e "${GREEN}✓ 用户 '${old_name}' 已重命名为 '${new_name}'${NC}"
}

# ============================================================
# 主入口
# ============================================================

check_root() {
    if [ "$EUID" -ne 0 ]; then
        echo -e "${RED}错误: 此命令需要 root 权限${NC}"
        echo "请使用: sudo $0 $*"
        exit 1
    fi
}

case "$1" in
    list|ls)
        check_root "$@"
        init_db
        cmd_list
        ;;
    add)
        check_root "$@"
        cmd_add "$2"
        ;;
    remove|rm|del|delete)
        check_root "$@"
        cmd_remove "$2"
        ;;
    invite)
        check_root "$@"
        cmd_invite "$2"
        ;;
    qr|qrcode)
        check_root "$@"
        cmd_qr "$2"
        ;;
    rename|mv)
        check_root "$@"
        cmd_rename "$2" "$3"
        ;;
    status|stat|info)
        check_root "$@"
        cmd_status
        ;;
    show)
        check_root "$@"
        echo -e "${BOLD}=== WireGuard 原始状态 ===${NC}"
        wg show
        echo ""
        echo -e "${BOLD}=== 服务器配置 ===${NC}"
        cat "$WG_CONF"
        ;;
    *)
        echo -e "${BOLD}${BLUE}wg-manage - WireGuard 虚拟局域网管理工具${NC}"
        echo ""
        echo "用法: $0 <命令> [参数]"
        echo ""
        echo -e "${BOLD}用户管理:${NC}"
        echo "  list, ls              查看所有用户 (含状态/延迟/流量)"
        echo "  add <用户名>           添加新用户"
        echo "  remove <用户名>        删除用户"
        echo "  rename <旧名> <新名>   重命名用户"
        echo ""
        echo -e "${BOLD}邀请与分享:${NC}"
        echo "  invite <用户名>        生成邀请链接"
        echo "  qr <用户名>            显示终端二维码"
        echo ""
        echo -e "${BOLD}状态:${NC}"
        echo "  status                 总览仪表盘"
        echo "  show                   显示原始配置和状态"
        echo ""
        echo -e "${BOLD}管理面板:${NC}"
        echo "  启动: sudo systemctl start wg-panel"
        echo "  访问: http://localhost:80"
        exit 0
        ;;
esac
