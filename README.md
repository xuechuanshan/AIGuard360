# AIGuard360

一个像 360 安全卫士那样「一个按钮体检 + 谁在联网看得见」的本机安全小工具，但把判断权交给一个本地大模型：**AI 防火墙**。
纯 Python 标准库，零第三方依赖，Windows 为主，Linux 可跑（防火墙走 ufw）。

```bash
python guard.py doctor        # 一键体检：防火墙状态 / 对外监听 / 可疑程序 / hosts / 代理
python guard.py scan --ai     # 让本地模型逐条复核连接，给分数和理由
python guard.py watch --ai --auto-block   # 常驻：新连接出现就复检，高危可自动封
python guard.py serve         # 本地网页面板 http://127.0.0.1:8787
```

## 视频（英文）

38 秒英文宣传片，已公开发布在 YouTube：https://youtu.be/KEgPUskyNaU

## 它做什么

| 能力 | 实现 |
| --- | --- |
| 谁在联网 | 解析 `netstat -ano`，用 `QueryFullProcessImageNameW` 拿到每条连接对应的 exe |
| 谁在对外监听 | 区分 `127.0.0.1`（只有本机能连）和 `0.0.0.0` / `::`（局域网都能连） |
| 风险打分 | 规则层：对外监听、非常规远端端口、从 Temp/Downloads 运行、伪装系统进程名 |
| AI 复核 | 把连接表交给本地 Ollama 或任意 OpenAI 兼容接口，返回 `allow/ask/block` + 分数 + 一句理由 |
| 防火墙动作 | `netsh advfirewall` 按程序或远端 IP 加出站/入站阻止规则，规则名统一前缀 `AIGuard360-` |
| 一键体检 | 防火墙三档状态、暴露端口、高危连接、临时目录程序、hosts 自定义映射、代理变量 |
| 常驻守护 | 增量对比快照，只对新连接复检，事件写 `events.jsonl` |

## 为什么还要 AI

规则只能告诉你「445 端口对外开着」，说不清「这台机器上 445 是系统文件共享，你不需要，建议封」。
模型能做的是**结合进程名、路径、端口、连接方向给一句人话理由**，让「封/不封」这个决定有人解释。
但模型也会胡说（小模型尤其爱把 `0.0.0.0` 说成 loopback），所以有三层结构：

1. **规则层**先算出基础分和命中项，保证没有模型也能用；
2. **模型层**给出判定和理由，覆盖分数；
3. **硬下限**兜底：绑在所有网卡上的监听至少 `ask`（45 分），从临时目录运行的程序至少 70 分——模型说什么都改不了这条。
   最终判定只由分数决定：`≥70 block / ≥45 ask / 其余 allow`。

## 用法

```bash
# 看现状
python guard.py scan --top 20
python guard.py scan --ai --model devagent-teacher:latest
python guard.py scan --json > snapshot.json

# 针对一条连接问模型
python guard.py ai --id 7 "这条连接能放吗？它在 445 上监听"
python guard.py ai --pid 4321

# 封禁（要管理员；加 --elevate 会自动弹 UAC 重启自己）
python guard.py block --pid 4321
python guard.py block --exe "C:\Users\me\Downloads\x.exe" --note "样本"
python guard.py block --ip 203.0.113.7 --dry-run     # 先看要执行的命令
python guard.py rules
python guard.py unblock --name AIGuard360-out-program-...

# 常驻与面板
python guard.py watch --interval 5 --ai --auto-block --yes
python guard.py serve --port 8787
```

模型配置走环境变量，不写配置文件：

```bash
set AIGUARD_AI=ollama                 # ollama | openai | heuristic | auto
set AIGUARD_BASE=http://127.0.0.1:11434
set AIGUARD_MODEL=devagent-teacher:latest
set AIGUARD_API_KEY=sk-...            # 只有 openai 兼容接口需要
```

模型不可用时自动退回规则打分，并在输出里写明 `已退回规则打分`，不会静默假装 AI 在跑。

## 网页面板

`guard.py serve` 起一个只监听 `127.0.0.1` 的单页控制台：连接表、判定色块、分数、理由、一键封禁。
页面是内联 HTML，没有前端构建，也不引外部 CDN。

## 给 DevAgent 用

`skills/ai-firewall/SKILL.md` 是一份给 [DevAgent](https://github.com/xuechuanshan/DevAgent) 的技能说明：把这份文件放进
DevAgent 的 `skills/` 目录，它就知道什么时候该调 `scan`、什么时候该先 `--dry-run` 再 `block`。

## 部署到自己的服务器

```bash
# Linux / VPS
git clone https://github.com/xuechuanshan/AIGuard360 && cd AIGuard360
sudo python3 guard.py doctor
python3 guard.py serve --host 127.0.0.1 --port 8787    # 远端请套反代 + 认证，别直接 0.0.0.0
```

`deploy/aiguard360.service` 是现成的 systemd 单元，`deploy/Dockerfile` 是可选的容器镜像。

## 边界（重要）

- 它**只做本机防火墙**：读连接、算风险、加/删 `netsh`/`ufw` 规则。
- 它**不做代理、不做流量转发、不提供任何绕过网络管制的能力**。想在外面访问家里/机房的机器，请用合规的 VPN / 跳板 / 云厂商专线；本项目只负责「这台机器该不该让它对外说话」。
- 改防火墙要管理员权限，没有提权就只读不写；`--dry-run` 可以先看命令再决定。
- 不动内核、不装驱动、不常驻服务（除非你自己装 systemd），所有状态都在 `%LOCALAPPDATA%\AIGuard360\`。

## 测试

```bash
python -m unittest discover -s tests -v
```

10 个用例覆盖地址解析（IPv4/IPv6/通配）、暴露判定、以及「对外监听只能是 ask、临时目录必须是高分、入站会话要被抓到」这几条规则。

## 许可

MIT。
