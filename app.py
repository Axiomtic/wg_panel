#!/usr/bin/env python3
"""
WireGuard 管理面板 - Flask Web 应用
"""
import os
import json
import time
import hashlib
import secrets
import subprocess
import re
from functools import wraps
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from flask import Flask, render_template, request, redirect, url_for, session, jsonify, Response, send_from_directory

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

# ============================================================
# 简易速率限制器（无需额外依赖）
# ============================================================
rate_limit_lock = threading.Lock()
rate_limit_store = defaultdict(list)  # key -> [timestamps]


def rate_limit(key, max_requests=10, window_seconds=60):
    """简单的滑动窗口速率限制。返回 True 表示被限制。"""
    now = time.time()
    with rate_limit_lock:
        timestamps = rate_limit_store[key]
        # 清理过期记录
        timestamps[:] = [t for t in timestamps if now - t < window_seconds]
        if len(timestamps) >= max_requests:
            return True
        timestamps.append(now)
        return False


def rate_limit_cleanup():
    """定期清理过期的速率限制记录"""
    while True:
        time.sleep(300)  # 每 5 分钟清理
        now = time.time()
        with rate_limit_lock:
            for key in list(rate_limit_store.keys()):
                rate_limit_store[key][:] = [t for t in rate_limit_store[key] if now - t < 3600]
                if not rate_limit_store[key]:
                    del rate_limit_store[key]


# 启动清理线程
_cleanup_thread = threading.Thread(target=rate_limit_cleanup, daemon=True)
_cleanup_thread.start()

# ============================================================
# 后台延迟测试（每 10 秒）
# ============================================================
latency_cache = {}  # ip -> {"latency_ms": float|None, "online": bool, "tested_at": int}
latency_cache_lock = threading.Lock()


def background_latency_test():
    """后台线程：每 10 秒测试所有 peer 的延迟"""
    while True:
        time.sleep(10)
        try:
            _run_latency_test()
        except Exception:
            pass


def _icmp_ping(ip):
    """ICMP ping，返回 (latency_ms, method) 或 (None, None)"""
    try:
        out = subprocess.check_output(
            ["ping", "-c", "1", "-W", "1", "-i", "0.2", ip],
            text=True, stderr=subprocess.STDOUT, timeout=2,
        )
        m = re.search(r"time=([\d.]+)\s*ms", out)
        if m:
            return (round(float(m.group(1)), 1), "icmp")
    except Exception:
        pass
    return (None, None)


def _tcp_ping(ip, port=54321, timeout=1.5):
    """TCP SYC ping：连接到一个关闭的端口，测量 SYN-RST 的 RTT"""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        start = time.time()
        s.connect((ip, port))
        s.close()
        return (round((time.time() - start) * 1000, 1), "tcp-open")
    except ConnectionRefusedError:
        return (round((time.time() - start) * 1000, 1), "tcp")
    except Exception:
        return (None, None)
    finally:
        s.close()


def _wg_handshake_rtt(ip):
    """
    通过触发 WireGuard 握手来估算 RTT。
    向 peer 发送一个很小的 UDP 包触发重协商，然后监控 wg show 握手时间变化。
    """
    try:
        # 获取当前握手时间
        before = subprocess.check_output(
            ["wg", "show", "wg0", "dump"], text=True
        ).strip().split("\n")

        # 通过 wg0 向 peer 发送一个单字节 UDP 包来触发握手
        # 使用 /dev/udp (bash built-in) 或 python raw socket
        import socket as sock
        s = sock.socket(sock.AF_INET, sock.SOCK_DGRAM)
        s.settimeout(0.1)
        try:
            s.sendto(b"\x00", (ip, 1))  # 发送到端口 1（几乎肯定关闭）
        except Exception:
            pass
        s.close()

        # 轮询等待握手更新（最多 1.5 秒）
        trigger_time = time.time()
        for _ in range(15):
            time.sleep(0.1)
            try:
                after = subprocess.check_output(
                    ["wg", "show", "wg0", "dump"], text=True
                ).strip().split("\n")
            except Exception:
                continue

            # 比较握手时间变化
            for i, line_before in enumerate(before):
                if i == 0 or i >= len(after):
                    continue
                parts_b = line_before.split("\t")
                parts_a = after[i].split("\t") if i < len(after) else []
                if len(parts_b) >= 5 and len(parts_a) >= 5:
                    # 检查 IP 匹配
                    if parts_b[3] == f"{ip}/32":
                        hs_b = int(parts_b[4]) if parts_b[4] else 0
                        hs_a = int(parts_a[4]) if parts_a[4] else 0
                        if hs_a > hs_b:
                            rtt = round((time.time() - trigger_time) * 1000, 1)
                            return (rtt, "wg-hs")
    except Exception:
        pass
    return (None, None)


def _probe_one(ip):
    """
    三层回退探测单个 IP 的延迟：
    1. ICMP ping（最准确，1s）
    2. TCP ping（绕过部分防火墙，1s）
    3. WireGuard 握手计时（穿透所有防火墙，仅当 wg 握手 < 180s 时尝试）
    返回 (latency_ms, online, method)
    """
    # 方法 1: ICMP
    latency, method = _icmp_ping(ip)
    if latency is not None:
        return (latency, True, method)

    # 方法 2: TCP
    latency, method = _tcp_ping(ip, timeout=1.0)
    if latency is not None:
        return (latency, True, method)

    # 方法 3: WireGuard 握手（仅当 peer 最近有握手时尝试，避免浪费 1.5s 等待离线客户端）
    try:
        dump = subprocess.check_output(["wg", "show", "wg0", "dump"], text=True).strip().split("\n")
        now = int(time.time())
        for line in dump[1:]:
            parts = line.split("\t")
            if len(parts) >= 5 and parts[3] == f"{ip}/32":
                hs = int(parts[4]) if parts[4] else 0
                if hs and (now - hs) < 180:
                    latency, method = _wg_handshake_rtt(ip)
                    if latency is not None:
                        return (latency, True, method)
                break
    except Exception:
        pass

    return (None, False, None)


def _run_latency_test():
    """执行一次完整的延迟测试（并发探测所有 peer）"""
    db = load_peers_db()
    if not db:
        return []

    # 并发探测所有 peer
    futures = {}
    with ThreadPoolExecutor(max_workers=min(len(db), 10)) as executor:
        for name, info in db.items():
            ip = info.get("ip", "")
            if ip:
                futures[executor.submit(_probe_one, ip)] = (name, ip)

    results = []
    for future in as_completed(futures):
        name, ip = futures[future]
        try:
            latency, online, method = future.result()
        except Exception:
            latency, online, method = None, False, None

        results.append({
            "name": name,
            "ip": ip,
            "latency_ms": latency,
            "online": online,
            "method": method,
        })

        with latency_cache_lock:
            latency_cache[ip] = {
                "latency_ms": latency,
                "online": online,
                "method": method,
                "tested_at": int(time.time()),
            }

    return results


# 启动后台延迟测试线程
_latency_thread = threading.Thread(target=background_latency_test, daemon=True)
_latency_thread.start()

# 配置
WG_CONF = "/etc/wireguard/wg0.conf"
WG_DIR = "/etc/wireguard"
PEERS_DB = "/etc/wireguard/peers.json"
LISTEN_PORT = 51820
SUBNET = "10.0.0.0/24"
SERVER_IP = "10.0.0.1"
USERS_DB = "/opt/wg-panel/users.json"
IP_CACHE = "/opt/wg-panel/ip_cache.json"
DAILY_STATS_FILE = "/opt/wg-panel/daily_stats.json"

# 文件写入锁（防止多线程/多进程并发写导致数据损坏）
peers_db_lock = threading.Lock()
users_db_lock = threading.Lock()
daily_stats_lock = threading.Lock()

# 硬编码管理员账号（密码通过环境变量 WG_ADMIN_PASSWORD 配置，默认 admin123）
HARDCODED_ADMIN = {
    "username": "admin",
    "password_hash": hashlib.sha256(
        os.environ.get("WG_ADMIN_PASSWORD", "admin123").encode()
    ).hexdigest(),
    "role": "admin",
    "bound_peer": None,
}

# 邮件配置（通过环境变量配置，未配置则邮件功能自动跳过）
EMAIL_CONFIG = {
    "smtp_host": os.environ.get("WG_SMTP_HOST", ""),
    "smtp_port": int(os.environ.get("WG_SMTP_PORT", "465")),
    "sender": os.environ.get("WG_SMTP_SENDER", ""),
    "password": os.environ.get("WG_SMTP_PASSWORD", ""),
    "recipient": os.environ.get("WG_SMTP_RECIPIENT", os.environ.get("WG_SMTP_SENDER", "")),
}

# 验证码存储 {email: {"code": "123456", "expires": ts, "tries": 0, "sent_at": ts}}
email_code_store = {}
email_code_lock = threading.Lock()


def generate_code():
    """生成 6 位数字验证码"""
    return ''.join([str(secrets.randbelow(10)) for _ in range(6)])


def send_email(to_email, subject, body):
    """发送邮件，未配置 SMTP 则静默跳过"""
    if not EMAIL_CONFIG["smtp_host"] or not EMAIL_CONFIG["sender"] or not EMAIL_CONFIG["password"]:
        return False
    try:
        msg = MIMEText(body, "plain", "utf-8")
        msg["From"] = EMAIL_CONFIG["sender"]
        msg["To"] = to_email
        msg["Subject"] = subject
        server = smtplib.SMTP_SSL(EMAIL_CONFIG["smtp_host"], EMAIL_CONFIG["smtp_port"], timeout=10)
        server.login(EMAIL_CONFIG["sender"], EMAIL_CONFIG["password"])
        server.sendmail(EMAIL_CONFIG["sender"], [to_email], msg.as_string())
        server.quit()
        return True
    except Exception as e:
        return False


def send_verification_email(email, code):
    """发送验证码邮件"""
    body = f"您好！\n\n您的 WG Panel 验证码是: {code}\n\n验证码 5 分钟内有效，请勿泄露给他人。\n\n---\nWG Panel 管理面板"
    return send_email(email, f"[WG Panel] 验证码: {code}", body)


def load_daily_snapshot():
    """加载上一次的流量快照"""
    if os.path.exists(DAILY_STATS_FILE):
        try:
            with open(DAILY_STATS_FILE) as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def save_daily_snapshot(snapshot):
    """保存流量快照（原子写入）"""
    os.makedirs(os.path.dirname(DAILY_STATS_FILE), exist_ok=True)
    with daily_stats_lock:
        safe_json_save(DAILY_STATS_FILE, snapshot, daily_stats_lock, 0o644)


def send_daily_log():
    """生成并发送每日网络状态日志，包含每个用户的今日流量（增量）"""
    date_str = time.strftime("%Y-%m-%d", time.localtime())
    now = int(time.time())

    # 获取当前 WireGuard 数据
    wg_data = get_wg_data()
    if wg_data is None:
        return False

    db = load_peers_db()
    pubkey_to_name = {}
    for name, info in db.items():
        if "public_key" in info:
            pubkey_to_name[info["public_key"]] = name

    # 构建当前流量快照
    current_snapshot = {"date": date_str, "timestamp": now, "peers": {}}
    for p in wg_data:
        name = pubkey_to_name.get(p["public_key"], "(未命名)")
        current_snapshot["peers"][name] = {
            "rx": p["rx_bytes"],
            "tx": p["tx_bytes"],
        }

    # 加载上一次快照
    prev_snapshot = load_daily_snapshot()
    prev_date = prev_snapshot.get("date", "")
    prev_peers = prev_snapshot.get("peers", {})

    # 如果是同一天已经发过日志，跳过（防止重复）
    if prev_date == date_str:
        return False

    # 计算每日增量
    total_daily_rx = 0
    total_daily_tx = 0
    peer_daily_traffic = {}  # name -> {"rx": delta, "tx": delta}

    for name, curr in current_snapshot["peers"].items():
        prev = prev_peers.get(name, {})
        prev_rx = prev.get("rx", 0)
        prev_tx = prev.get("tx", 0)

        # 如果当前值小于上次快照（WG 接口重启导致计数器归零），直接用当前值
        daily_rx = curr["rx"] - prev_rx if curr["rx"] >= prev_rx else curr["rx"]
        daily_tx = curr["tx"] - prev_tx if curr["tx"] >= prev_tx else curr["tx"]

        peer_daily_traffic[name] = {"rx": daily_rx, "tx": daily_tx}
        total_daily_rx += daily_rx
        total_daily_tx += daily_tx

    # 构建 peer 列表用于状态信息
    peers = build_peer_list()
    total = len(peers)
    online = sum(1 for p in peers if p["online"])

    # 按 IP 排序的 peer 名称列表
    peer_names_sorted = sorted(
        peer_daily_traffic.keys(),
        key=lambda n: tuple(
            int(o) for o in next(
                (p["ip"] for p in peers if p["name"] == n), "0.0.0.0"
            ).split(".")
        ),
    )

    lines = [
        f"WG Panel 每日网络日志 — {date_str}",
        "=" * 50,
        f"总用户数: {total}  在线用户: {online}",
        f"今日总下载: {fmt_bytes(total_daily_rx)}  今日总上传: {fmt_bytes(total_daily_tx)}",
        "",
        f"{'名称':<12} {'IP':<12} {'状态':<6} {'延迟':<10} {'今日下载':<12} {'今日上传':<12}",
        "─" * 70,
    ]

    for name in peer_names_sorted:
        p = next((x for x in peers if x["name"] == name), None)
        ip = p["ip"] if p else "-"
        status = "在线" if (p and p["online"]) else "离线"
        lat = f"{p['latency_ms']} ms" if (p and p["latency_ms"]) else "N/A"
        daily = peer_daily_traffic.get(name, {"rx": 0, "tx": 0})
        lines.append(
            f"{name:<12} {ip:<12} {status:<6} {lat:<10} "
            f"{fmt_bytes(daily['rx']):<12} {fmt_bytes(daily['tx']):<12}"
        )

    # 超过 24 小时离线的用户提醒
    offline_long = [
        p["name"] for p in peers
        if not p["online"] and p["handshake_raw"] and (now - p["handshake_raw"]) > 86400
    ]
    if offline_long:
        lines.append("\n⚠️ 超过 24 小时离线: " + ", ".join(offline_long))

    # 先保存今日快照（即使邮件发送失败也保存，避免重复发送）
    save_daily_snapshot(current_snapshot)

    return send_email(
        EMAIL_CONFIG["recipient"],
        f"[WG Panel] 网络日志 {date_str}",
        "\n".join(lines),
    )


def daily_log_scheduler():
    """后台线程：每天凌晨发送日志"""
    while True:
        now = time.localtime()
        seconds_until_midnight = (24 - now.tm_hour) * 3600 - now.tm_min * 60 - now.tm_sec
        if seconds_until_midnight <= 0:
            seconds_until_midnight = 86400
        time.sleep(seconds_until_midnight)
        try:
            send_daily_log()
        except Exception:
            pass


def email_code_cleanup():
    """定期清理过期验证码"""
    while True:
        time.sleep(60)
        now = time.time()
        with email_code_lock:
            expired = [e for e, d in email_code_store.items() if d["expires"] < now]
            for e in expired:
                del email_code_store[e]


_log_scheduler_thread = threading.Thread(target=daily_log_scheduler, daemon=True)
_log_scheduler_thread.start()
_code_cleanup_thread = threading.Thread(target=email_code_cleanup, daemon=True)
_code_cleanup_thread.start()

# ============================================================
# 工具函数
# ============================================================

def load_users_db():
    """加载用户数据库，首次运行时自动初始化管理员账号"""
    if os.path.exists(USERS_DB):
        with open(USERS_DB) as f:
            users = json.load(f)
    else:
        users = {}

    # 确保硬编码管理员始终存在
    admin_username = HARDCODED_ADMIN["username"]
    if admin_username not in users:
        users[admin_username] = {
            "username": admin_username,
            "password_hash": HARDCODED_ADMIN["password_hash"],
            "role": "admin",
            "bound_peer": None,
            "created_at": int(time.time()),
        }
        save_users_db(users)

    return users


def save_users_db(users):
    """保存用户数据库（线程安全 + 原子写入）"""
    os.makedirs(os.path.dirname(USERS_DB), exist_ok=True)
    with users_db_lock:
        safe_json_save(USERS_DB, users, users_db_lock, 0o600)


def get_user_by_username(username):
    """根据用户名获取用户信息，不存在返回 None"""
    users = load_users_db()
    return users.get(username)


def authenticate_user(username, password):
    """验证用户名密码，成功返回用户信息，失败返回 None"""
    user = get_user_by_username(username)
    if not user:
        return None
    pw_hash = hashlib.sha256(password.encode()).hexdigest()
    if pw_hash == user["password_hash"]:
        return user
    return None


def load_peers_db():
    """加载 peers.json"""
    if os.path.exists(PEERS_DB):
        with open(PEERS_DB) as f:
            return json.load(f)
    return {}


def save_peers_db(db):
    """保存 peers.json（线程安全 + 原子写入）"""
    os.makedirs(os.path.dirname(PEERS_DB), exist_ok=True)
    with peers_db_lock:
        safe_json_save(PEERS_DB, db, peers_db_lock, 0o600)


def get_wg_data():
    """获取 WireGuard dump 数据"""
    try:
        dump = subprocess.check_output(["wg", "show", "wg0", "dump"], text=True).strip().split("\n")
    except subprocess.CalledProcessError:
        return None

    result = []
    for line in dump[1:]:  # 跳过接口行
        parts = line.strip().split("\t")
        if len(parts) >= 8:
            result.append({
                "public_key": parts[0],
                "endpoint": parts[2] or "-",
                "allowed_ips": parts[3],
                "handshake": int(parts[4]) if parts[4] else 0,
                "rx_bytes": int(parts[5]) if parts[5] else 0,
                "tx_bytes": int(parts[6]) if parts[6] else 0,
                "ip": parts[3].replace("/32", "") if "/32" in parts[3] else parts[3],
            })
    return result


def build_peer_list():
    """构建完整的 peer 列表，合并 WireGuard 数据和 peers.json"""
    wg_data = get_wg_data()
    if wg_data is None:
        return []

    db = load_peers_db()
    now = int(time.time())

    # 建立 pubkey -> name 映射
    pubkey_to_name = {}
    for name, info in db.items():
        if "public_key" in info:
            pubkey_to_name[info["public_key"]] = name

    peers = []
    for p in wg_data:
        pubkey = p["public_key"]
        name = pubkey_to_name.get(pubkey, "(未命名)")
        online = (now - p["handshake"]) < 180 if p["handshake"] else False

        # 握手时间
        if p["handshake"]:
            ago = now - p["handshake"]
            if ago < 60:
                hs_str = f"{ago} 秒前"
            elif ago < 3600:
                hs_str = f"{ago // 60} 分钟前"
            elif ago < 86400:
                hs_str = f"{ago // 3600} 小时前"
            else:
                hs_str = f"{ago // 86400} 天前"
        else:
            hs_str = "从未"

        # 延迟检测：优先使用缓存（15秒内有结果）
        latency = None
        method = None
        with latency_cache_lock:
            cached = latency_cache.get(p["ip"])
        if cached and (now - cached["tested_at"]) < 15:
            latency = cached["latency_ms"]
            method = cached.get("method")
        else:
            # 缓存失效时用 _probe_one 实时探测
            try:
                latency, _, method = _probe_one(p["ip"])
            except Exception:
                pass

        info = db.get(name, {})
        peers.append({
            "name": name,
            "ip": p["ip"],
            "endpoint": p["endpoint"],
            "online": online,
            "handshake_ago": hs_str,
            "handshake_raw": p["handshake"],
            "latency_ms": latency,
            "method": method,
            "rx_bytes": p["rx_bytes"],
            "tx_bytes": p["tx_bytes"],
            "token": info.get("token", ""),
            "created_at": info.get("created_at", 0),
            "public_key": pubkey,
        })

    # 按 IP 排序
    peers.sort(key=lambda x: tuple(int(o) for o in x["ip"].split(".")))
    return peers


def fmt_bytes(b):
    if b < 1024:
        return f"{b} B"
    elif b < 1048576:
        return f"{b / 1024:.1f} KiB"
    elif b < 1073741824:
        return f"{b / 1048576:.1f} MiB"
    else:
        return f"{b / 1073741824:.2f} GiB"


def safe_json_save(filepath, data, lock, mode=0o600):
    """
    原子写入 JSON 文件：先写临时文件，再 os.replace 原子替换。
    避免进程崩溃时文件损坏，也避免其他读者读到不完整的文件。
    """
    import tempfile
    dir_path = os.path.dirname(filepath)
    fd, tmp_path = tempfile.mkstemp(dir=dir_path, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, filepath)  # 原子替换 (Linux)
    except Exception:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass
        raise


def get_next_ip():
    """获取下一个可用 IP"""
    try:
        with open(PEERS_DB) as f:
            db = json.load(f)
        used = {p["ip"] for p in db.values() if "ip" in p}
    except Exception:
        used = set()

    # 也检查 wg dump
    try:
        out = subprocess.check_output(["wg", "show", "wg0", "allowed-ips"], text=True)
        for line in out.strip().split("\n"):
            if "/32" in line:
                used.add(line.strip().split("/")[0])
    except Exception:
        pass

    used.add(SERVER_IP)

    for i in range(2, 255):
        ip = f"10.0.0.{i}"
        if ip not in used:
            return ip
    return None


def get_public_ip():
    """获取公网 IP，优先使用缓存（5 分钟内有效），多源回退"""
    import urllib.request

    # 先尝试读取缓存
    if os.path.exists(IP_CACHE):
        try:
            with open(IP_CACHE) as f:
                cache = json.load(f)
            cached_at = cache.get("cached_at", 0)
            cached_ip = cache.get("ip", "")
            if cached_ip and cached_ip != "未知" and (time.time() - cached_at) < 300:
                return cached_ip
        except Exception:
            pass

    # 多源获取公网 IP（按优先级排列）
    sources = [
        ("https://ifconfig.me", 5),
        ("https://ipinfo.io/ip", 5),
        ("https://api.ipify.org", 5),
        ("https://icanhazip.com", 5),
        ("https://checkip.amazonaws.com", 5),
        ("https://myexternalip.com/raw", 5),
    ]

    ip = "未知"
    for url, timeout in sources:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "curl/7.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                ip = resp.read().decode().strip()
                if ip and re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', ip):
                    break
        except Exception:
            continue

    # 缓存结果
    try:
        with open(IP_CACHE, "w") as f:
            json.dump({"ip": ip, "cached_at": int(time.time())}, f)
        os.chmod(IP_CACHE, 0o644)
    except Exception:
        pass

    return ip


# ============================================================
# 认证装饰器
# ============================================================

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    """要求管理员权限"""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login", next=request.path))
        if session.get("role") != "admin":
            return "无权访问", 403
        return f(*args, **kwargs)
    return decorated


def api_rate_limit(f):
    """API 通用速率限制装饰器"""
    @wraps(f)
    def decorated(*args, **kwargs):
        client_ip = request.remote_addr
        # 管理员更宽松
        max_req = 60 if session.get("role") == "admin" else 20
        if rate_limit(f"api:{client_ip}", max_req, 60):
            return jsonify({"error": "请求过于频繁，请稍后再试"}), 429
        return f(*args, **kwargs)
    return decorated


# ============================================================
# CSRF 保护
# ============================================================

def generate_csrf_token():
    """生成 CSRF token"""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def check_csrf():
    """检查 CSRF token"""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return True
    token = request.form.get("csrf_token", request.headers.get("X-CSRF-Token", ""))
    expected = session.get("csrf_token", "")
    return token and expected and token == expected


@app.before_request
def csrf_protect():
    """对所有写请求检查 CSRF（公开端点除外）"""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    public = ["/login", "/register", "/api/send-code", "/api/verify-code"]
    if request.path in public or request.path.startswith("/api/download/"):
        return None
    if not check_csrf():
        log_security_event("csrf_fail", request.remote_addr, request.path)
        return jsonify({"error": "CSRF 验证失败，请刷新页面重试"}), 403


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": generate_csrf_token()}


# ============================================================
# 安全事件日志
# ============================================================

security_log = []
security_log_lock = threading.Lock()


def log_security_event(event_type, ip, detail=""):
    """记录安全事件"""
    event = {
        "time": int(time.time()),
        "time_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        "type": event_type,
        "ip": ip,
        "detail": detail,
    }
    with security_log_lock:
        security_log.append(event)
        if len(security_log) > 200:
            security_log.pop(0)


@app.route("/api/admin/security-log")
@login_required
def api_security_log():
    """查看安全事件日志"""
    if session.get("role") != "admin":
        return jsonify({"error": "仅管理员可操作"}), 403
    with security_log_lock:
        recent = list(security_log[-50:])
        recent.reverse()
    return jsonify({"ok": True, "events": recent})


# ============================================================
# 路由 - 认证
# ============================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        client_ip = request.remote_addr
        if rate_limit(f"login:{client_ip}", max_requests=5, window_seconds=60):
            error = "登录尝试过于频繁，请稍后再试"
            return render_template("login.html", error=error)

        login_input = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # 支持用户名或邮箱登录
        user = None
        if "@" in login_input:
            # 邮箱登录：查找包含该邮箱的用户
            users = load_users_db()
            for uname, uinfo in users.items():
                if uinfo.get("email") == login_input.lower():
                    user = uinfo
                    break
            if user and hashlib.sha256(password.encode()).hexdigest() != user.get("password_hash", ""):
                user = None
        else:
            user = authenticate_user(login_input, password)

        if user:
            session["logged_in"] = True
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["bound_peer"] = user.get("bound_peer")
            session.permanent = True
            next_url = request.args.get("next", "/")
            return redirect(next_url)
        error = "用户名或密码错误"
        log_security_event("login_fail", request.remote_addr, f"input={login_input}")
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/api/send-code", methods=["POST"])
@api_rate_limit
def api_send_code():
    """发送邮箱验证码"""
    email = request.form.get("email", "").strip().lower()
    if not email or "@" not in email:
        return jsonify({"error": "请输入有效的邮箱地址"}), 400
    client_ip = request.remote_addr
    if rate_limit(f"send-code:{client_ip}", max_requests=10, window_seconds=3600):
        return jsonify({"error": "发送验证码过于频繁，请稍后再试"}), 429
    with email_code_lock:
        existing = email_code_store.get(email)
        if existing and (time.time() - existing.get("sent_at", 0)) < 60:
            return jsonify({"error": "验证码已发送，请 60 秒后重试"}), 429
    code = generate_code()
    ok = send_verification_email(email, code)
    if ok:
        with email_code_lock:
            email_code_store[email] = {"code": code, "expires": time.time() + 300, "tries": 0, "sent_at": time.time()}
        return jsonify({"ok": True, "msg": "验证码已发送，请查收邮件"})
    else:
        return jsonify({"error": "邮件发送失败，请稍后重试"}), 500


@app.route("/api/verify-code", methods=["POST"])
@api_rate_limit
def api_verify_code():
    """验证邮箱验证码（注册流程用）"""
    email = request.form.get("email", "").strip().lower()
    code = request.form.get("code", "").strip()
    if not email or not code:
        return jsonify({"error": "请输入邮箱和验证码"}), 400
    with email_code_lock:
        stored = email_code_store.get(email)
        if not stored:
            return jsonify({"error": "请先获取验证码"}), 400
        if stored["expires"] < time.time():
            del email_code_store[email]
            return jsonify({"error": "验证码已过期，请重新获取"}), 400
        if stored["tries"] >= 5:
            del email_code_store[email]
            return jsonify({"error": "验证码尝试次数过多，请重新获取"}), 400
        if stored["code"] != code:
            stored["tries"] += 1
            return jsonify({"error": f"验证码错误，还剩 {5 - stored['tries']} 次尝试"}), 400
        del email_code_store[email]

    # 检查邮箱是否已注册
    users = load_users_db()
    for uname, uinfo in users.items():
        if uinfo.get("email") == email:
            # 已注册，直接登录
            session["logged_in"] = True
            session["username"] = uinfo["username"]
            session["role"] = uinfo["role"]
            session["bound_peer"] = uinfo.get("bound_peer")
            session.permanent = True
            return jsonify({"ok": True, "action": "login", "username": uinfo["username"]})

    # 新用户，返回注册信号
    return jsonify({"ok": True, "action": "register", "email": email})


@app.route("/api/register", methods=["POST"])
@api_rate_limit
def api_register():
    """邮箱验证后完成注册：创建账号 + WireGuard 节点"""
    email = request.form.get("email", "").strip().lower()
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    if not email or not username or not password:
        return jsonify({"error": "邮箱、用户名和密码不能为空"}), 400
    if not re.match(r'^[a-zA-Z0-9_一-鿿\-]+$', username):
        return jsonify({"error": "用户名只能包含字母、数字、中文、下划线和连字符"}), 400
    if len(username) < 2 or len(username) > 20:
        return jsonify({"error": "用户名长度需在 2-20 个字符之间"}), 400
    if len(password) < 4:
        return jsonify({"error": "密码至少 4 位"}), 400

    users = load_users_db()
    if username in users:
        return jsonify({"error": "用户名已被占用"}), 409
    if username == HARDCODED_ADMIN["username"]:
        return jsonify({"error": "此用户名不可用"}), 400
    for uname, uinfo in users.items():
        if uinfo.get("email") == email and uname != username:
            return jsonify({"error": "此邮箱已绑定到其他账号"}), 409

    next_ip = get_next_ip()
    if not next_ip:
        return jsonify({"error": "服务器节点已满"}), 400

    try:
        private_key = subprocess.check_output(["wg", "genkey"], text=True).strip()
        public_key = subprocess.check_output(["wg", "pubkey"], input=private_key, text=True).strip()
        subprocess.run(["wg", "set", "wg0", "peer", public_key, "allowed-ips", f"{next_ip}/32"], check=True)
        subprocess.run(["wg-quick", "save", "wg0"], check=True)
        with open(f"{WG_DIR}/{username}_private.key", "w") as f:
            f.write(private_key)
        os.chmod(f"{WG_DIR}/{username}_private.key", 0o600)
        with open(f"{WG_DIR}/{username}_public.key", "w") as f:
            f.write(public_key)
        token = secrets.token_urlsafe(9)
        db = load_peers_db()
        db[username] = {"ip": next_ip, "public_key": public_key, "private_key": private_key, "token": token, "created_at": int(time.time())}
        save_peers_db(db)
        users[username] = {
            "username": username, "email": email,
            "password_hash": hashlib.sha256(password.encode()).hexdigest(),
            "role": "user", "bound_peer": username, "created_at": int(time.time()),
        }
        save_users_db(users)
        session["logged_in"] = True
        session["username"] = username
        session["role"] = "user"
        session["bound_peer"] = username
        session.permanent = True
        return jsonify({"ok": True, "username": username, "join_url": f"/join/{token}"})
    except subprocess.CalledProcessError as e:
        return jsonify({"error": f"创建 WireGuard 节点失败: {e}"}), 500


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        # 速率限制：每个 IP 每小时最多 3 次注册
        client_ip = request.remote_addr
        if rate_limit(f"register:{client_ip}", max_requests=3, window_seconds=3600):
            error = "注册过于频繁，请稍后再试"
            return render_template("register.html", error=error, success=None)

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        password2 = request.form.get("password2", "")

        # 验证输入
        if not username or not password:
            error = "用户名和密码不能为空"
        elif not re.match(r'^[a-zA-Z0-9_一-鿿\-]+$', username):
            error = "用户名只能包含字母、数字、中文、下划线和连字符"
        elif len(username) < 2 or len(username) > 20:
            error = "用户名长度需在 2-20 个字符之间"
        elif len(password) < 4:
            error = "密码至少 4 位"
        elif password != password2:
            error = "两次输入的密码不一致"
        else:
            users = load_users_db()
            if username in users:
                error = "用户名已被占用"
            elif username == HARDCODED_ADMIN["username"]:
                error = "此用户名不可用"
            else:
                # 为新用户创建 WireGuard peer
                next_ip = get_next_ip()
                if not next_ip:
                    error = "服务器节点已满，请联系管理员"
                else:
                    try:
                        # 生成密钥
                        private_key = subprocess.check_output(["wg", "genkey"], text=True).strip()
                        public_key = subprocess.check_output(
                            ["wg", "pubkey"], input=private_key, text=True
                        ).strip()

                        # 添加到 WireGuard
                        subprocess.run(
                            ["wg", "set", "wg0", "peer", public_key, "allowed-ips", f"{next_ip}/32"],
                            check=True,
                        )
                        subprocess.run(["wg-quick", "save", "wg0"], check=True)

                        # 保存密钥文件
                        with open(f"{WG_DIR}/{username}_private.key", "w") as f:
                            f.write(private_key)
                        os.chmod(f"{WG_DIR}/{username}_private.key", 0o600)
                        with open(f"{WG_DIR}/{username}_public.key", "w") as f:
                            f.write(public_key)

                        # 生成 token
                        token = secrets.token_urlsafe(9)

                        # 保存到 peers.json
                        db = load_peers_db()
                        db[username] = {
                            "ip": next_ip,
                            "public_key": public_key,
                            "private_key": private_key,
                            "token": token,
                            "created_at": int(time.time()),
                        }
                        save_peers_db(db)

                        # 创建用户账户
                        users[username] = {
                            "username": username,
                            "password_hash": hashlib.sha256(password.encode()).hexdigest(),
                            "role": "user",
                            "bound_peer": username,
                            "created_at": int(time.time()),
                        }
                        save_users_db(users)

                        # 自动登录
                        session["logged_in"] = True
                        session["username"] = username
                        session["role"] = "user"
                        session["bound_peer"] = username
                        session.permanent = True

                        # 重定向到引导页面
                        return redirect(url_for("join_page", token=token))

                    except subprocess.CalledProcessError as e:
                        error = f"创建 WireGuard 节点失败: {e}"

    return render_template("register.html", error=error, success=None)


# ============================================================
# 路由 - 仪表盘
# ============================================================

@app.route("/")
@login_required
def dashboard():
    peers = build_peer_list()
    total = len(peers)
    online = sum(1 for p in peers if p["online"])
    total_rx = sum(p["rx_bytes"] for p in peers)
    total_tx = sum(p["tx_bytes"] for p in peers)

    is_admin = session.get("role") == "admin"
    bound_peer = session.get("bound_peer")

    if is_admin:
        return render_template(
            "dashboard.html",
            peers=peers,
            total=total,
            online=online,
            total_rx=fmt_bytes(total_rx),
            total_tx=fmt_bytes(total_tx),
            server_ip=SERVER_IP,
            subnet=SUBNET,
            is_admin=True,
            current_user_peer=None,
        )
    else:
        online_ips = [p["ip"] for p in peers if p["online"]]
        offline_count = total - online

        my_peer = None
        for p in peers:
            if p["name"] == bound_peer:
                my_peer = p
                break

        return render_template(
            "dashboard.html",
            peers=peers,
            total=total,
            online=online,
            offline_count=offline_count,
            online_ips=online_ips,
            total_rx=fmt_bytes(total_rx),
            total_tx=fmt_bytes(total_tx),
            server_ip=SERVER_IP,
            subnet=SUBNET,
            is_admin=False,
            current_user_peer=my_peer,
            bound_peer=bound_peer,
        )


# ============================================================
# 路由 - API
# ============================================================

@app.route("/api/peers")
@login_required
def api_peers():
    peers = build_peer_list()
    total = len(peers)
    online = sum(1 for p in peers if p["online"])

    if session.get("role") == "admin":
        return jsonify({
            "peers": peers,
            "total": total,
            "online": online,
        })
    else:
        # 普通用户只返回自己的 peer 和统计信息
        bound_peer = session.get("bound_peer")
        my_peer = None
        for p in peers:
            if p["name"] == bound_peer:
                my_peer = p
                break
        return jsonify({
            "my_peer": my_peer,
            "total": total,
            "online": online,
            "online_ips": [p["ip"] for p in peers if p["online"]],
        })


@app.route("/api/peers/add", methods=["POST"])
@login_required
@api_rate_limit
def api_add_peer():
    if session.get("role") != "admin":
        return jsonify({"error": "仅管理员可操作"}), 403

    name = request.form.get("name", "").strip()
    if not name:
        return jsonify({"error": "用户名不能为空"}), 400

    # 验证名称
    if not re.match(r'^[a-zA-Z0-9_一-鿿\-]+$', name):
        return jsonify({"error": "用户名只能包含字母、数字、中文、下划线和连字符"}), 400

    db = load_peers_db()
    if name in db:
        return jsonify({"error": f"用户 '{name}' 已存在"}), 409

    next_ip = get_next_ip()
    if not next_ip:
        return jsonify({"error": "没有可用 IP，子网已满"}), 400

    # 生成密钥
    try:
        private_key = subprocess.check_output(["wg", "genkey"], text=True).strip()
        public_key = subprocess.check_output(
            ["wg", "pubkey"], input=private_key, text=True
        ).strip()
    except subprocess.CalledProcessError as e:
        return jsonify({"error": f"生成密钥失败: {e}"}), 500

    # 保存密钥文件
    with open(f"{WG_DIR}/{name}_private.key", "w") as f:
        f.write(private_key)
    os.chmod(f"{WG_DIR}/{name}_private.key", 0o600)
    with open(f"{WG_DIR}/{name}_public.key", "w") as f:
        f.write(public_key)

    # 添加到 WireGuard
    try:
        subprocess.run(["wg", "set", "wg0", "peer", public_key, "allowed-ips", f"{next_ip}/32"], check=True)
        subprocess.run(["wg-quick", "save", "wg0"], check=True)
    except subprocess.CalledProcessError as e:
        return jsonify({"error": f"WireGuard 配置失败: {e}"}), 500

    # 生成 token
    token = secrets.token_urlsafe(9)  # 12 字符 base64

    # 保存到 peers.json
    db[name] = {
        "ip": next_ip,
        "public_key": public_key,
        "private_key": private_key,
        "token": token,
        "created_at": int(time.time()),
    }
    save_peers_db(db)

    return jsonify({
        "ok": True,
        "name": name,
        "ip": next_ip,
        "token": token,
        "join_url": f"/join/{token}",
    })


@app.route("/api/peers/<name>/delete", methods=["POST"])
@login_required
@api_rate_limit
def api_delete_peer(name):
    if session.get("role") != "admin":
        return jsonify({"error": "仅管理员可操作"}), 403

    db = load_peers_db()
    if name not in db:
        return jsonify({"error": f"用户 '{name}' 不存在"}), 404

    public_key = db[name].get("public_key", "")

    # 从 WireGuard 移除
    if public_key:
        try:
            subprocess.run(["wg", "set", "wg0", "peer", public_key, "remove"], check=True)
            subprocess.run(["wg-quick", "save", "wg0"], check=True)
        except subprocess.CalledProcessError as e:
            return jsonify({"error": f"WireGuard 操作失败: {e}"}), 500

    # 删除文件
    for ext in ["_private.key", "_public.key"]:
        fpath = f"{WG_DIR}/{name}{ext}"
        if os.path.exists(fpath):
            os.remove(fpath)

    # 从数据库移除
    del db[name]
    save_peers_db(db)

    return jsonify({"ok": True})


@app.route("/api/peers/<name>/new-token", methods=["POST"])
@login_required
@api_rate_limit
def api_new_token(name):
    """重新生成邀请 token"""
    if session.get("role") != "admin":
        return jsonify({"error": "仅管理员可操作"}), 403

    db = load_peers_db()
    if name not in db:
        return jsonify({"error": f"用户 '{name}' 不存在"}), 404

    token = secrets.token_urlsafe(9)
    db[name]["token"] = token
    save_peers_db(db)

    return jsonify({"ok": True, "token": token, "join_url": f"/join/{token}"})


def generate_peer_config(peer_name):
    """根据 peer 名称动态生成 WireGuard 客户端配置"""
    db = load_peers_db()
    info = db.get(peer_name)
    if not info:
        return None

    public_ip = get_public_ip()

    # 获取服务器公钥
    server_pubkey_path = f"{WG_DIR}/server_public.key"
    if os.path.exists(server_pubkey_path):
        with open(server_pubkey_path) as f:
            server_pubkey = f.read().strip()
    else:
        # 从 wg show 获取
        try:
            out = subprocess.check_output(["wg", "show", "wg0", "public-key"], text=True)
            server_pubkey = out.strip()
        except Exception:
            server_pubkey = "(未知)"

    private_key = info.get("private_key", "")
    ip = info.get("ip", "")

    # 如果 peers.json 中的 private_key 丢失，尝试从密钥文件恢复
    if not private_key:
        key_file = f"{WG_DIR}/{peer_name}_private.key"
        if os.path.exists(key_file):
            try:
                with open(key_file) as f:
                    recovered_key = f.read().strip()
                if recovered_key:
                    private_key = recovered_key
                    # 恢复到 peers.json，防止后续再次丢失
                    db[peer_name]["private_key"] = recovered_key
                    save_peers_db(db)
            except Exception:
                pass

    return f"""[Interface]
PrivateKey = {private_key}
Address = {ip}/24
DNS = 8.8.8.8, 1.1.1.1

[Peer]
PublicKey = {server_pubkey}
Endpoint = {public_ip}:{LISTEN_PORT}
AllowedIPs = 10.0.0.0/24
PersistentKeepalive = 25
"""


# ============================================================
# 路由 - 公开邀请页面 (无需登录)
# ============================================================

@app.route("/join/<token>")
def join_page(token):
    """好友注册页面 - 公开访问，动态生成配置"""
    db = load_peers_db()

    # 根据 token 查找用户
    peer_name = None
    peer_info = None
    for name, info in db.items():
        if info.get("token") == token:
            peer_name = name
            peer_info = info
            break

    if not peer_name:
        return render_template("join.html", error="邀请链接无效或已过期", config=None), 404

    # 动态生成配置
    config_text = generate_peer_config(peer_name)

    return render_template(
        "join.html",
        error=None,
        config=config_text,
        peer_name=peer_name,
        peer_ip=peer_info.get("ip", ""),
    )


@app.route("/join/<token>/download")
def download_config(token):
    """下载配置文件 - 动态生成"""
    db = load_peers_db()
    for name, info in db.items():
        if info.get("token") == token:
            config_text = generate_peer_config(name)
            if config_text:
                return Response(
                    config_text,
                    mimetype="text/plain",
                    headers={"Content-Disposition": f"attachment; filename={name}.conf"},
                )
    return "Not Found", 404


@app.route("/download")
def download_page():
    """WireGuard 客户端下载页"""
    return render_template("download.html")


@app.route("/api/download/<filename>")
def api_download_file(filename):
    """下载客户端文件（带 IP 速率限制）"""
    client_ip = request.remote_addr
    if rate_limit(f"download:{client_ip}", max_requests=3, window_seconds=60):
        return "下载过于频繁，请 1 分钟后再试", 429

    ALLOWED = [
        "com.wireguard.android.apk",
        "wireguard-amd64.msi",
        "wireguard-x86.msi",
        "wireguard-arm64.msi",
    ]
    if filename not in ALLOWED:
        return "文件不存在", 404

    downloads_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "downloads")
    filepath = os.path.join(downloads_dir, filename)
    if not os.path.exists(filepath):
        return "文件不存在", 404

    return send_from_directory(downloads_dir, filename, as_attachment=True)


# ============================================================
# 路由 - 管理员工具
# ============================================================

@app.route("/api/admin/test-latency")
@login_required
def api_test_latency():
    """管理员手动触发延迟测试"""
    if session.get("role") != "admin":
        return jsonify({"error": "仅管理员可操作"}), 403
    try:
        results = _run_latency_test()
        return jsonify({"ok": True, "results": results})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/admin/send-log", methods=["POST"])
@login_required
def api_send_log():
    """管理员手动触发发送日志邮件"""
    if session.get("role") != "admin":
        return jsonify({"error": "仅管理员可操作"}), 403
    ok = send_daily_log()
    if ok:
        return jsonify({"ok": True, "msg": "邮件已发送"})
    else:
        return jsonify({"error": "邮件发送失败"}), 500


@app.route("/api/admin/network-status")
@login_required
def api_network_status():
    """获取网络系统状态"""
    if session.get("role") != "admin":
        return jsonify({"error": "仅管理员可操作"}), 403

    import glob

    # IP 转发状态
    try:
        fwd = subprocess.check_output(["sysctl", "-n", "net.ipv4.ip_forward"], text=True).strip()
        ip_forward = fwd == "1"
    except Exception:
        ip_forward = False

    # iptables FORWARD 规则
    try:
        fwd_rules = subprocess.check_output(
            ["iptables", "-L", "FORWARD", "-n", "-v"],
            text=True, stderr=subprocess.STDOUT,
        )
    except Exception as e:
        fwd_rules = f"无法获取: {e}"

    # NAT POSTROUTING 规则
    try:
        nat_rules = subprocess.check_output(
            ["iptables", "-t", "nat", "-L", "POSTROUTING", "-n", "-v"],
            text=True, stderr=subprocess.STDOUT,
        )
    except Exception as e:
        nat_rules = f"无法获取: {e}"

    # wg 接口统计
    try:
        wg_dump = subprocess.check_output(["wg", "show", "wg0"], text=True)
    except Exception as e:
        wg_dump = f"无法获取: {e}"

    # 网络接口 IP
    try:
        ip_addr = subprocess.check_output(["ip", "-br", "addr"], text=True)
    except Exception:
        ip_addr = "无法获取"

    return jsonify({
        "ok": True,
        "ip_forward": ip_forward,
        "iptables_forward": fwd_rules,
        "iptables_nat": nat_rules,
        "wg_show": wg_dump,
        "ip_addr": ip_addr,
    })


@app.route("/api/admin/network/ip-forward", methods=["POST"])
@login_required
def api_toggle_ip_forward():
    """开关 IP 转发"""
    if session.get("role") != "admin":
        return jsonify({"error": "仅管理员可操作"}), 403

    enable = request.form.get("enable", "1") == "1"
    val = "1" if enable else "0"
    try:
        subprocess.run(["sysctl", "-w", f"net.ipv4.ip_forward={val}"], check=True, capture_output=True)

        # 同时更新 /etc/sysctl.conf
        conf_path = "/etc/sysctl.conf"
        if os.path.exists(conf_path):
            with open(conf_path) as f:
                lines = f.readlines()
            found = False
            with open(conf_path, "w") as f:
                for line in lines:
                    if "net.ipv4.ip_forward" in line and not line.strip().startswith("#"):
                        f.write(f"net.ipv4.ip_forward = {val}\n")
                        found = True
                    else:
                        f.write(line)
                if not found:
                    f.write(f"net.ipv4.ip_forward = {val}\n")

        return jsonify({"ok": True, "ip_forward": enable})
    except subprocess.CalledProcessError as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/admin/network/fix-forward", methods=["POST"])
@login_required
def api_fix_forward():
    """一键修复: 添加 peer 间通信所需的 iptables 规则"""
    if session.get("role") != "admin":
        return jsonify({"error": "仅管理员可操作"}), 403

    results = []
    try:
        # 1. 确保 IP 转发开启
        subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], check=True, capture_output=True)
        results.append({"step": "IP 转发", "status": "ok", "msg": "已启用 net.ipv4.ip_forward=1"})
    except Exception as e:
        results.append({"step": "IP 转发", "status": "error", "msg": str(e)})

    # 2. 检查并添加 FORWARD 规则 (wg0 → wg0 peer间通信)
    try:
        existing = subprocess.check_output(["iptables", "-L", "FORWARD", "-n"], text=True)
        has_wg0_in = "-i wg0" in existing and "ACCEPT" in existing
        has_wg0_out = "-o wg0" in existing and "ACCEPT" in existing

        if not has_wg0_in:
            subprocess.run(
                ["iptables", "-I", "FORWARD", "1", "-i", "wg0", "-j", "ACCEPT"],
                check=True, capture_output=True,
            )
            results.append({"step": "FORWARD wg0 入站", "status": "ok", "msg": "已添加 ACCEPT -i wg0"})
        else:
            results.append({"step": "FORWARD wg0 入站", "status": "ok", "msg": "已存在"})

        if not has_wg0_out:
            subprocess.run(
                ["iptables", "-I", "FORWARD", "1", "-o", "wg0", "-j", "ACCEPT"],
                check=True, capture_output=True,
            )
            results.append({"step": "FORWARD wg0 出站", "status": "ok", "msg": "已添加 ACCEPT -o wg0"})
        else:
            results.append({"step": "FORWARD wg0 出站", "status": "ok", "msg": "已存在"})
    except Exception as e:
        results.append({"step": "FORWARD规则", "status": "error", "msg": str(e)})

    return jsonify({"ok": True, "results": results})


@app.route("/api/admin/db/export")
@login_required
def api_db_export():
    """导出数据库"""
    if session.get("role") != "admin":
        return jsonify({"error": "仅管理员可操作"}), 403
    users = load_users_db()
    peers = load_peers_db()
    export = {
        "exported_at": int(time.time()),
        "users": users,
        "peers": peers,
    }
    return Response(
        json.dumps(export, indent=2, ensure_ascii=False),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=wg-panel-backup.json"},
    )


@app.route("/api/admin/db/import", methods=["POST"])
@login_required
@api_rate_limit
def api_db_import():
    """导入数据库"""
    if session.get("role") != "admin":
        return jsonify({"error": "仅管理员可操作"}), 403
    file = request.files.get("file")
    if not file:
        return jsonify({"error": "请选择要上传的文件"}), 400
    try:
        data = json.loads(file.read().decode("utf-8"))
    except json.JSONDecodeError as e:
        return jsonify({"error": f"JSON 格式错误: {e}"}), 400
    if "users" not in data or "peers" not in data:
        return jsonify({"error": "文件结构不完整，需包含 users 和 peers"}), 400
    if not isinstance(data["users"], dict) or not isinstance(data["peers"], dict):
        return jsonify({"error": "users 和 peers 必须是对象"}), 400
    ips = set()
    missing_private_keys = []
    for name, p in data["peers"].items():
        if not isinstance(p, dict) or "ip" not in p:
            return jsonify({"error": f"peer '{name}' 数据格式错误"}), 400
        ip = p["ip"]
        if not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', ip):
            return jsonify({"error": f"peer '{name}' IP '{ip}' 格式不合法"}), 400
        if ip in ips:
            return jsonify({"error": f"IP '{ip}' 重复"}), 400
        ips.add(ip)
        # 检查 private_key 是否缺失
        if not p.get("private_key"):
            missing_private_keys.append(name)
    # 如果有缺失 private_key 的 peer，尝试从密钥文件恢复
    warnings = []
    for name in missing_private_keys:
        key_file = f"{WG_DIR}/{name}_private.key"
        if os.path.exists(key_file):
            try:
                with open(key_file) as f:
                    recovered_key = f.read().strip()
                if recovered_key:
                    data["peers"][name]["private_key"] = recovered_key
                    warnings.append(f"'{name}' 的 private_key 已从密钥文件恢复")
                else:
                    warnings.append(f"'{name}' 的 private_key 密钥文件为空，请手动修复")
            except Exception:
                warnings.append(f"'{name}' 缺少 private_key 且无法从密钥文件恢复")
        else:
            warnings.append(f"'{name}' 缺少 private_key，密钥文件也不存在，请手动重新生成")
    with users_db_lock:
        safe_json_save(USERS_DB, data["users"], users_db_lock, 0o600)
    with peers_db_lock:
        safe_json_save(PEERS_DB, data["peers"], peers_db_lock, 0o600)
    result = {"ok": True, "users_count": len(data["users"]), "peers_count": len(data["peers"])}
    if warnings:
        result["warnings"] = warnings
    return jsonify(result)


@app.route("/api/admin/db/edit", methods=["POST"])
@login_required
@api_rate_limit
def api_db_edit():
    """在线编辑单条数据"""
    if session.get("role") != "admin":
        return jsonify({"error": "仅管理员可操作"}), 403
    db_type = request.form.get("type")
    name = request.form.get("name", "").strip()
    field = request.form.get("field", "").strip()
    value = request.form.get("value", "").strip()
    if db_type not in ("users", "peers"):
        return jsonify({"error": "type 必须为 users 或 peers"}), 400
    if not name or not field:
        return jsonify({"error": "name 和 field 不能为空"}), 400
    if db_type == "users":
        db = load_users_db()
        if name not in db:
            return jsonify({"error": f"用户 '{name}' 不存在"}), 404
        if field not in ("role", "bound_peer"):
            return jsonify({"error": f"不允许编辑 users 的 '{field}'"}), 400
        if field == "role" and value not in ("admin", "user"):
            return jsonify({"error": "role 必须为 admin 或 user"}), 400
        db[name][field] = value
        save_users_db(db)
    elif db_type == "peers":
        db = load_peers_db()
        if name not in db:
            return jsonify({"error": f"peer '{name}' 不存在"}), 404
        if field not in ("ip",):
            return jsonify({"error": f"不允许编辑 peers 的 '{field}'"}), 400
        if field == "ip":
            if not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', value):
                return jsonify({"error": f"IP '{value}' 格式不合法"}), 400
            for n, p in db.items():
                if n != name and p.get("ip") == value:
                    return jsonify({"error": f"IP '{value}' 已被 '{n}' 使用"}), 409
            pubkey = db[name].get("public_key", "")
            if pubkey:
                try:
                    subprocess.run(["wg", "set", "wg0", "peer", pubkey, "allowed-ips", f"{value}/32"], check=True)
                    subprocess.run(["wg-quick", "save", "wg0"], check=True)
                except subprocess.CalledProcessError as e:
                    return jsonify({"error": f"WireGuard 同步失败: {e}"}), 500
            db[name]["ip"] = value
        save_peers_db(db)
    return jsonify({"ok": True, "type": db_type, "name": name, "field": field, "value": value})


@app.template_filter("fmt_bytes")
def template_fmt_bytes(b):
    return fmt_bytes(b)


@app.template_filter("time_ago")
def template_time_ago(ts):
    if not ts:
        return "-"
    ago = int(time.time()) - ts
    if ago < 60:
        return f"{ago} 秒前"
    elif ago < 3600:
        return f"{ago // 60} 分钟前"
    elif ago < 86400:
        return f"{ago // 3600} 小时前"
    else:
        return f"{ago // 86400} 天前"


# ============================================================
# 启动
# ============================================================

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    # 初始化用户数据库
    load_users_db()

    app.run(host=args.host, port=args.port, debug=args.debug)
