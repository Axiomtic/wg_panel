# WG Panel — WireGuard 虚拟局域网管理面板

一套面向游戏联机的 WireGuard 虚拟局域网管理方案，包含 **Web 管理面板** 和 **CLI 管理脚本**，支持多用户账户、自主注册、角色权限分离、多层延迟探测和安全防护。

---

## 功能特性

### 用户系统
- **多用户账户** — 管理员和普通用户角色分离
- **用户自主注册** — 注册即自动创建 WireGuard 节点并跳转配置引导页
- **邮箱验证码** — 支持邮箱验证码登录/注册（需配置 SMTP）
- **密码登录** — 用户名+密码或邮箱+密码登录
- **邀请链接** — 一键分享，好友打开即获取配置文件

### 管理面板
- **网络总览** — 在线/离线用户数、流量统计
- **用户管理** — 添加/删除用户、查看详情（IP、端点、延迟、流量）
- **延迟探测** — ICMP → TCP → WG握手三层回退，每 10 秒自动测试
- **网络设置** — IP 转发开关、iptables 规则一键修复
- **数据库管理** — 在线导出/导入用户和 peer 数据
- **每日邮件** — 定时发送网络状态摘要（需配置 SMTP）

### 安全防护
- **速率限制** — 登录 5次/分、注册 3次/时、API 20-60次/分
- **CSRF 保护** — 所有写操作校验 Token
- **密码加密** — SHA256 哈希存储
- **安全日志** — 记录登录失败、CSRF 攻击等事件
- **角色隔离** — 普通用户只能看自己的节点和在线统计

### CLI 管理工具
```bash
wg-manage list       # 查看所有用户（状态/延迟/流量）
wg-manage add        # 添加新用户
wg-manage remove     # 删除用户
wg-manage qr         # 终端显示二维码
wg-manage status     # 系统状态总览
```

---

## 快速开始

### 环境要求

- **操作系统**: Debian/Ubuntu 或 RHEL/CentOS
- **Python**: 3.8+
- **端口**: 51820/udp (WireGuard) + 8080/tcp (Web 面板)
- **权限**: root

### 一键部署

```bash
git clone https://github.com/Axiomtic/wg_panel.git
cd wg_panel

# 完整部署（WireGuard + 面板）
sudo bash install.sh

# 仅部署面板（WireGuard 已配置）
sudo bash install-panel.sh

# 自定义 Web 端口
sudo bash install.sh --port 9090
```

### 登录

部署完成后访问 `http://<服务器IP>:8080`

| 项目 | 信息 |
|------|------|
| 默认用户名 | `admin` |
| 默认密码 | `admin123` |
| ⚠️ | 登录后请立即修改密码 |

### 配置邮件（可选）

在 `/etc/systemd/system/wg-panel.service` 的 `[Service]` 段添加环境变量：

```ini
Environment=WG_SMTP_HOST=smtp.qq.com
Environment=WG_SMTP_PORT=465
Environment=WG_SMTP_SENDER=your@qq.com
Environment=WG_SMTP_PASSWORD=your_smtp_auth_code
Environment=WG_SMTP_RECIPIENT=your@qq.com
```

然后 `systemctl daemon-reload && systemctl restart wg-panel`

也可以通过环境变量修改管理员初始密码：

```bash
sudo WG_ADMIN_PASSWORD=my_secure_password bash install.sh
```

---

## 架构

### 虚拟局域网拓扑

```
        互联网
          │
    ┌─────┴─────┐
    │  WireGuard  │  服务器 10.0.0.1:51820
    └─────┬─────┘
          │ wg0 (10.0.0.0/24)
    ┌─────┼─────┬─────┐
   .2    .3    .4   .5 ...
  玩家A  玩家B 玩家C 玩家D
```

### 服务组件

| 组件 | 说明 |
|------|------|
| `wg-quick@wg0.service` | WireGuard VPN 隧道 |
| `wg-panel.service` | Flask Web 管理面板 |
| `/usr/local/bin/wg-manage` | Bash CLI 管理脚本 |

### 数据文件

| 文件 | 用途 |
|------|------|
| `/etc/wireguard/wg0.conf` | WireGuard 主配置 |
| `/etc/wireguard/peers.json` | Peer 密钥和 Token |
| `/opt/wg-panel/users.json` | Web 面板用户账户 |
| `/opt/wg-panel/ip_cache.json` | 公网 IP 缓存（5分钟有效） |

### 延迟探测机制

后台每 10 秒三层回退探测：

```
ICMP ping (1s) → TCP ping (1s) → WG 握手计时 (1.5s)
```

探测方式在仪表盘标注：`icmp` / `tcp` / `wg-hs`

---

## 命令参考

### 服务管理

```bash
systemctl start wg-panel        # 启动面板
systemctl stop wg-panel          # 停止面板
systemctl restart wg-panel       # 重启面板
systemctl status wg-panel        # 查看状态
journalctl -u wg-panel -f        # 实时日志

systemctl start wg-quick@wg0     # 启动 VPN
wg show wg0                      # 查看 peer 状态
```

### CLI 命令

```bash
wg-manage list                   # 用户列表（含延迟/流量）
wg-manage add <用户名>            # 添加用户
wg-manage remove <用户名>         # 删除用户
wg-manage rename <旧名> <新名>    # 重命名
wg-manage invite <用户名>         # 生成邀请链接
wg-manage qr <用户名>             # 终端二维码
wg-manage status                 # 系统总览
wg-manage show                   # 显示原始 WG 配置
```

---

## 卸载

```bash
sudo bash uninstall.sh
```

卸载脚本会交互式询问：
- 是否同时卸载 WireGuard
- 是否保留用户数据
- 是否保留 WG 配置

---

## 用户注册流程

1. 管理员通过面板或 CLI 创建用户 → 复制邀请链接
2. 分享邀请链接给好友
3. 好友打开链接 → 下载客户端 → 获取配置文件
4. 导入 WireGuard 客户端 → 连接

或者直接注册：

1. 访问 `http://<服务器IP>:8080/register`
2. 输入用户名和密码
3. 自动创建节点并跳转到配置引导页

---

## 项目结构

```
wg_panel/
├── README.md
├── install.sh              # 完整部署脚本
├── install-panel.sh        # 仅面板部署脚本
├── uninstall.sh            # 卸载脚本
├── requirements.txt        # Python 依赖
├── app.py                  # Flask 主应用
├── wg-manage.sh            # CLI 管理脚本
├── wg-panel.service        # systemd 服务模板
├── templates/
│   ├── base.html           # 基础布局
│   ├── login.html          # 登录页
│   ├── register.html       # 注册页
│   ├── dashboard.html      # 仪表盘（管理员/用户双视图）
│   ├── join.html           # 配置引导页
│   └── download.html       # 客户端下载页
└── static/
    ├── style.css
    └── downloads/          # 客户端安装包（安装时自动下载）
```

## 技术栈

| 技术 | 用途 |
|------|------|
| Python 3.8+ | 后端语言 |
| Flask 3.1+ | Web 框架 |
| Jinja2 | 模板引擎 |
| systemd | 服务管理 |
| Bash | CLI 脚本 |
| WireGuard | VPN 隧道 |
| smtplib | 邮件发送（内置） |
