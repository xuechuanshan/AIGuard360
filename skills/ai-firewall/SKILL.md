---
name: ai-firewall
description: 用 AIGuard360 看本机谁在联网、谁在对外监听，并在拿到用户同意后用 Windows 防火墙封掉可疑程序或远端 IP。用户说「谁在联网」「这个端口要不要关」「把某某程序断网」「体检一下这台机器」时使用。
---

# AI 防火墙（AIGuard360）

## 什么时候用

- 用户问「现在谁在联网 / 谁在监听端口」→ `scan`
- 用户说「这台机器安不安全」「体检一下」→ `doctor`
- 用户要把某个程序或 IP 断网 → 先 `scan` 找到 pid/exe，再 `block`
- 用户想持续盯着 → `watch`；想看彩色界面 → `serve`

## 怎么做

项目根：`C:\Users\iron_XJ\Doubao\chats\2026-12-18\new-chat\aiguard360`

1. 先看，别先封。
   ```powershell
   python guard.py doctor --json
   python guard.py scan --ai --top 15
   ```
2. 找到目标：`scan --json` 里每条都有 `id / pid / exe / local / remote / score / verdict / reason`。
   同一条连接既能按 `--pid` 也能按 `--exe` 封；IP 用 `--ip`。
3. 先 dry-run，把命令给用户看一遍：
   ```powershell
   python guard.py block --pid <PID> --dry-run
   ```
4. 用户确认后再真封（需要管理员，加 `--elevate` 会弹 UAC）：
   ```powershell
   python guard.py block --pid <PID> --note "用户确认"
   ```
5. 需要回滚就 `python guard.py rules` 拿规则名，再 `python guard.py unblock --name <规则名>`。

## 坑

- **`0.0.0.0` 不是 loopback**：它表示绑所有网卡、局域网能连；只有 `127.0.0.1` / `::1` 才是本机。
  小模型经常在这个点上胡说，所以 `aireview.HARD_FLOORS` 给对外监听压了 45 分下限，不要绕过它。
- 判定只认分数：`≥70 block / ≥45 ask / ≥20 allow`；`--ai` 只改分数和理由，不改这条公式。
- 没有管理员权限时 `block` 会直接报 `需要管理员权限`，这是预期行为；别去改 `netsh` 命令绕。
- `netstat -ano` 一次要 1–3 秒，`watch` 的 interval 不要小于 3；`python guard.py scan | Select-Object -First N`
  在 PowerShell 里会因为管道提前关闭而挂住，改成 `--top N` 或重定向到文件。
- 不碰代理、不做流量转发。用户如果要「用 VPS 访问外网」，说明这不在本项目范围内，别硬凑。
