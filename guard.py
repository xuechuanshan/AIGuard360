#!/usr/bin/env python
"""AIGuard360 CLI - a 360-style "one button checkup" + AI firewall for one host.

  python guard.py scan            # 看一眼：谁在联网、谁在监听、风险分
  python guard.py scan --ai       # 让本地模型复核每一条连接
  python guard.py watch           # 常驻：新连接出现就复检（可 --auto-block）
  python guard.py doctor          # 一键体检（防火墙状态 / 暴露端口 / 可疑程序）
  python guard.py block --pid 1234     # 按进程封出站
  python guard.py block --ip 1.2.3.4   # 按远端 IP 封
  python guard.py rules / unblock --name <规则名>
  python guard.py ai --id 7 "这条连接能放吗"   # 针对某条连接问模型
  python guard.py serve           # 本地网页面板 http://127.0.0.1:8787

需要改防火墙的命令都要管理员权限；不想手动开管理员终端就加 --elevate。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from aiguard import aireview, fw, net, utils, web  # noqa: E402

ICON = {"allow": "·", "ask": "?", "block": "!"}


def _print_table(items, top: int = 25, show_reason: bool = True) -> None:
    print(f"{'':2} {'分':>3}  {'进程':<24} {'本地':<24} {'远端':<26} 状态")
    print("-" * 104)
    for it in items[:top]:
        proc = (it.get("name") or "?")[:24]
        print(f"{ICON.get(it['verdict'], '?')} {it['score']:>3}  {proc:<24} "
              f"{it['local'][:24]:<24} {it['remote'][:26]:<26} {it['state']}")
        if show_reason and it.get("reason"):
            print(f"      └ {it['reason']}  [{it.get('engine', 'heuristic')}]")


def _summary(items) -> dict:
    return {
        "total": len(items),
        "exposed": sum(1 for i in items if i["state"] == "LISTENING" and net.is_exposed(i.get("lhost", ""))),
        "high": sum(1 for i in items if i["verdict"] == "block"),
        "ask": sum(1 for i in items if i["verdict"] == "ask"),
    }


def cmd_scan(args) -> int:
    items = net.inventory()
    engine, error = "heuristic", ""
    if args.ai:
        res = aireview.review(items, aireview.config(args.engine, args.model, args.base), timeout=args.timeout)
        items = aireview.apply_reviews(items, res)
        engine, error = res["engine"], res.get("error", "")
    else:
        items = aireview.apply_reviews(items, {"reviews": {}})
    s = _summary(items)
    if args.json:
        print(json.dumps({"summary": s, "engine": engine, "error": error, "items": items},
                         ensure_ascii=False, indent=2))
        return 0
    print(f"AIGuard360 扫描：{s['total']} 条连接 · {s['exposed']} 个对外监听 · "
          f"{s['high']} 条高危 · {s['ask']} 条待确认  (引擎 {engine})")
    if error:
        print(f"  ! {error}")
    if args.state:
        items = [i for i in items if i["state"] == args.state.upper()]
    _print_table(items, top=args.top)
    if args.top < len(items):
        print(f"… 还有 {len(items) - args.top} 条，用 --top 或 --json 看全")
    return 0


def cmd_doctor(args) -> int:
    items = net.inventory()
    state = fw.firewall_state()
    checks = []
    checks.append(("Windows 防火墙", state.get("state") == "on",
                   f"当前 {state.get('state')} · {state.get('profiles') or ''}"))
    exposed = [i for i in items if i["state"] == "LISTENING" and net.is_exposed(i.get("lhost", ""))]
    checks.append(("对外监听端口", len(exposed) <= 6, f"{len(exposed)} 个绑定 0.0.0.0/::"))
    high = [i for i in items if i["verdict"] == "block"]
    checks.append(("高危连接", not high, f"{len(high)} 条"))
    ours = fw.rules()
    checks.append(("自建防火墙规则", True, f"{len(ours)} 条（guard.py rules 可查）"))
    tempy = [i for i in items if i.get("exe") and any(h in i["exe"].lower() for h in ("\\temp\\", "\\downloads\\"))]
    checks.append(("从临时目录运行的程序联网", not tempy, f"{len(tempy)} 个"))
    hosts = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
    custom = []
    try:
        with open(hosts, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and not line.startswith(("127.0.0.1 localhost", "::1 localhost")):
                    custom.append(line)
    except OSError:
        pass
    checks.append(("hosts 文件", len(custom) <= 5, f"{len(custom)} 条自定义映射"))
    proxy = {k: v for k, v in os.environ.items() if k.lower().endswith("_proxy")}
    checks.append(("代理环境变量", not proxy, ", ".join(proxy) if proxy else "无"))

    passed = sum(1 for _, ok, _ in checks if ok)
    if args.json:
        print(json.dumps({"passed": passed, "total": len(checks),
                          "checks": [{"name": n, "ok": o, "detail": d} for n, o, d in checks],
                          "score": _summary(items)}, ensure_ascii=False, indent=2))
        return 0 if passed == len(checks) else 2
    print(f"体检完成：{passed}/{len(checks)} 项通过")
    for name, ok, detail in checks:
        print(f"  [{'OK' if ok else '!!'}] {name:<24} {detail}")
    if exposed:
        print("\n对外监听（建议逐个确认，用不到就关掉）：")
        for it in exposed[:10]:
            print(f"  {it['local']:<26} {it.get('name') or '?':<22} pid {it['pid']}")
    if high:
        print("\n高危连接（可用 block 封掉）：")
        _print_table(high, top=8)
    if passed != len(checks):
        print("\n有项目未通过：先看上面的 !! 行。")
    return 0 if passed == len(checks) else 2


def cmd_watch(args) -> int:
    conf = aireview.config(args.engine, args.model, args.base)
    seen = set()
    print(f"AIGuard360 实时守护：每 {args.interval}s 复查一次，Ctrl+C 退出"
          + ("（AI 复检）" if args.ai else "（规则打分）"))
    rounds = 0
    try:
        while True:
            try:
                items = net.inventory()
            except RuntimeError as exc:
                print(f"  扫描失败: {exc}")
                time.sleep(args.interval)
                continue
            fresh = [i for i in items if net.key(i) not in seen]
            if args.ai and fresh:
                res = aireview.review(fresh, conf, timeout=args.timeout)
                fresh = aireview.apply_reviews(fresh, res)
            else:
                fresh = aireview.apply_reviews(fresh, {"reviews": {}})
            for it in fresh:
                seen.add(net.key(it))
                if it["verdict"] == "allow" and not args.verbose:
                    continue
                stamp = time.strftime("%H:%M:%S")
                print(f"[{stamp}] {ICON.get(it['verdict'], '?')} {it['score']:>3} "
                      f"{(it.get('name') or '?')[:20]:<20} {it['local']:<22} -> {it['remote']}")
                utils.append_event({"event": "conn", **{k: it[k] for k in
                                   ("pid", "name", "local", "remote", "state", "score", "verdict")},
                                   "reason": it.get("reason", "")})
                if it["verdict"] == "block" and args.auto_block and (args.yes or _confirm(it)):
                    try:
                        res = fw.block(it["exe"] or it["rhost"],
                                       "program" if it["exe"] else "ip", "out",
                                       f"auto-block pid {it['pid']}")
                        print(f"         已封禁: {res['name']}")
                    except (fw.PermissionError_, RuntimeError, FileNotFoundError) as exc:
                        print(f"         封禁失败: {exc}")
            rounds += 1
            if args.rounds and rounds >= args.rounds:
                return 0
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n退出守护")
        return 0


def _confirm(it) -> bool:
    ans = input(f"  封禁 {it.get('name') or it['rhost']} 的出站? [y/N] ").strip().lower()
    return ans in ("y", "yes")


def cmd_ai(args) -> int:
    items = net.inventory()
    target = None
    if args.id:
        target = next((i for i in items if i["id"] == args.id), None)
    elif args.pid:
        target = next((i for i in items if i["pid"] == args.pid), None)
    elif args.ip:
        target = next((i for i in items if args.ip in i["remote"] or args.ip in i["local"]), None)
    if target is None:
        print("没找到对应的连接，先跑 scan 看 id")
        return 1
    conf = aireview.config(args.engine, args.model, args.base)
    print(f"问模型：{conf['model']} @ {conf['base']}")
    print(aireview.explain(target, " ".join(args.query), conf, timeout=args.timeout))
    return 0


def _resolve_target(args):
    items = net.inventory()
    if args.pid:
        hit = next((i for i in items if i["pid"] == args.pid), None)
        if not hit:
            raise KeyError(f"pid {args.pid} 没有网络连接")
        return (hit["exe"], "program") if hit["exe"] else (hit["rhost"], "ip")
    if args.exe:
        return args.exe, "program"
    if args.ip:
        return args.ip, "ip"
    raise KeyError("至少要给 --pid / --exe / --ip 之一")


def cmd_block(args) -> int:
    target, kind = _resolve_target(args)
    if args.elevate and not fw.is_admin():
        print("请求管理员权限…")
        fw.elevate([os.path.abspath(__file__)] + sys.argv[1:])
        return 0
    res = fw.block(target, kind, args.dir, args.note, dry_run=args.dry_run)
    print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else
          (f"将执行: {res['cmd']}" if res.get("dry_run") else f"已封禁 {target} -> 规则 {res['name']}"))
    return 0


def cmd_unblock(args) -> int:
    if args.elevate and not fw.is_admin():
        print("请求管理员权限…")
        fw.elevate([os.path.abspath(__file__)] + sys.argv[1:])
        return 0
    res = fw.unblock(args.name, dry_run=args.dry_run)
    print(json.dumps(res, ensure_ascii=False) if args.json else f"已解除 {args.name}")
    return 0


def cmd_rules(args) -> int:
    rows = fw.rules()
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    if not rows:
        print("还没有自建规则")
        return 0
    for r in rows:
        print(f"{r['name']:<58} {r['direction']:<4} {r['kind']:<7} {r['target']}  ({r['created']})")
    return 0


def cmd_events(args) -> int:
    for ev in utils.read_events(args.limit):
        print(json.dumps(ev, ensure_ascii=False))
    return 0


def cmd_serve(args) -> int:
    web.serve(args.host, args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="guard.py", description="AIGuard360 - AI firewall + one-button checkup")
    sub = p.add_subparsers(dest="cmd", required=True)

    def ai_flags(sp):
        sp.add_argument("--ai", action="store_true", help="用本地/云端模型复核")
        sp.add_argument("--engine", choices=["auto", "ollama", "openai", "heuristic"])
        sp.add_argument("--model")
        sp.add_argument("--base")
        sp.add_argument("--timeout", type=int, default=120)

    s = sub.add_parser("scan", help="扫描当前连接")
    ai_flags(s)
    s.add_argument("--json", action="store_true")
    s.add_argument("--top", type=int, default=25)
    s.add_argument("--state", help="只看某个状态，如 LISTENING / ESTABLISHED")
    s.set_defaults(func=cmd_scan, ai=False)

    w = sub.add_parser("watch", help="常驻监控新连接")
    ai_flags(w)
    w.add_argument("--interval", type=int, default=5)
    w.add_argument("--auto-block", action="store_true")
    w.add_argument("--yes", action="store_true")
    w.add_argument("--verbose", action="store_true")
    w.add_argument("--rounds", type=int, default=0, help="跑多少轮后退出（0=一直跑）")
    w.set_defaults(func=cmd_watch)

    d = sub.add_parser("doctor", help="一键体检")
    d.add_argument("--json", action="store_true")
    d.set_defaults(func=cmd_doctor)

    a = sub.add_parser("ai", help="针对一条连接问模型")
    ai_flags(a)
    a.add_argument("--id", type=int)
    a.add_argument("--pid", type=int)
    a.add_argument("--ip")
    a.add_argument("query", nargs="*")
    a.set_defaults(func=cmd_ai)

    b = sub.add_parser("block", help="封禁程序或 IP")
    b.add_argument("--pid", type=int)
    b.add_argument("--exe")
    b.add_argument("--ip")
    b.add_argument("--dir", default="out", choices=["out", "in"])
    b.add_argument("--note", default="")
    b.add_argument("--elevate", action="store_true")
    b.add_argument("--dry-run", action="store_true")
    b.add_argument("--json", action="store_true")
    b.set_defaults(func=cmd_block)

    u = sub.add_parser("unblock", help="删掉一条自建规则")
    u.add_argument("--name", required=True)
    u.add_argument("--elevate", action="store_true")
    u.add_argument("--dry-run", action="store_true")
    u.add_argument("--json", action="store_true")
    u.set_defaults(func=cmd_unblock)

    r = sub.add_parser("rules", help="列出自建规则")
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=cmd_rules)

    e = sub.add_parser("events", help="最近事件")
    e.add_argument("--limit", type=int, default=50)
    e.set_defaults(func=cmd_events)

    sv = sub.add_parser("serve", help="本地网页面板")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8787)
    sv.set_defaults(func=cmd_serve)
    return p


def main(argv=None) -> int:
    utils.setup_console()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except fw.PermissionError_ as exc:
        print(str(exc))
        return 3
    except (RuntimeError, KeyError, FileNotFoundError) as exc:
        print(f"错误: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
