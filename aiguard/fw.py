"""Windows Firewall (netsh advfirewall) driver + rule registry.

Rules we create are tracked in rules.json so `unblock` never has to guess, and every
write is idempotent (delete-then-add). Nothing here runs elevated on its own: callers
either already are admin, or we raise PermissionError and the CLI offers `--elevate`.
"""
from __future__ import annotations

import ctypes
import os
import re
import sys
import time

from . import utils

PREFIX = "AIGuard360"


class PermissionError_(RuntimeError):
    pass


def is_admin() -> bool:
    if utils.IS_WIN:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False


def require_admin() -> None:
    if not is_admin():
        raise PermissionError_(
            "需要管理员权限才能改防火墙规则。重新用管理员身份运行：\n"
            "  python guard.py <同样的命令> --elevate\n"
            "或右键终端「以管理员身份运行」后再执行。"
        )


def elevate(args: list) -> None:
    """Re-launch this CLI elevated (Windows UAC) with the same args."""
    if not utils.IS_WIN:
        raise RuntimeError("请用 sudo 重新运行")
    params = " ".join(f'"{a}"' if " " in a else a for a in args)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
    if rc <= 32:
        raise RuntimeError(f"提权被拒绝或失败 (ShellExecuteW={rc})")


def firewall_state() -> dict:
    """{'windows': 'on'|'off'|'unknown', 'profiles': {...}}"""
    if not utils.IS_WIN:
        code, out, _ = utils.run(["ufw", "status"])
        if code == 0:
            return {"backend": "ufw", "state": "active" if "active" in out.lower() else "inactive", "raw": out.strip()}
        return {"backend": "none", "state": "unknown", "raw": ""}
    code, out, err = utils.run(["netsh", "advfirewall", "show", "allprofiles", "state"])
    if code != 0:
        return {"backend": "netsh", "state": "unknown", "raw": (err or out).strip()[:300]}
    profiles = {}
    current = None
    for line in out.splitlines():
        m = re.match(r"\s*(域|专用|公用|Domain|Private|Public)\s*(配置文件|Profile)?\s*", line)
        if m and ("设置" in line or "Settings" in line or not line.strip().startswith("状态")):
            current = m.group(1)
        if re.search(r"(状态|State)\s+(启用|开启|ON|开启)", line, re.I):
            if current:
                profiles[current] = "on"
        elif re.search(r"(状态|State)\s+(禁用|关闭|OFF)", line, re.I):
            if current:
                profiles[current] = "off"
    overall = "on" if profiles and all(v == "on" for v in profiles.values()) else ("off" if profiles else "unknown")
    return {"backend": "netsh", "state": overall, "profiles": profiles, "raw": out.strip()[:400]}


def _rule_name(target: str, kind: str, direction: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", target).strip("-")[-40:] or "rule"
    return f"{PREFIX}-{direction}-{kind}-{slug}"


def rules() -> list:
    return utils.read_json(utils.state_path("rules.json"), [])


def _save_rules(rows: list) -> None:
    utils.write_json(utils.state_path("rules.json"), rows)


def block(target: str, kind: str = "program", direction: str = "out", note: str = "", dry_run: bool = False) -> dict:
    """Add an outbound/inbound block rule for a program path or a remote ip."""
    if kind == "program":
        target = os.path.abspath(target)
        if not os.path.exists(target):
            raise FileNotFoundError(f"程序不存在: {target}")
    name = _rule_name(target, kind, direction)
    if utils.IS_WIN:
        if not dry_run:
            require_admin()
        scope = f'program="{target}"' if kind == "program" else f"remoteip={target}"
        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={name}", f"dir={direction}", "action=block",
            scope, "enable=yes", "profile=any",
            f"description={PREFIX} AI firewall: {note or 'blocked by AI review'}",
        ]
        if dry_run:
            return {"name": name, "cmd": " ".join(cmd), "dry_run": True}
        utils.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"], timeout=20)
        code, out, err = utils.run(cmd, timeout=25)
        if code != 0:
            raise RuntimeError(f"netsh 失败: {(err or out).strip()[:300]}")
    else:
        if kind != "ip":
            raise RuntimeError("Linux 下只支持按 IP 封禁（ufw deny out to <ip>）")
        cmd = ["ufw", "deny", "out", "to", target]
        if dry_run:
            return {"name": name, "cmd": " ".join(cmd), "dry_run": True}
        require_admin()
        code, out, err = utils.run(cmd, timeout=25)
        if code != 0:
            raise RuntimeError(f"ufw 失败: {(err or out).strip()[:300]}")

    row = {"name": name, "kind": kind, "target": target, "direction": direction,
           "note": note, "created": time.strftime("%Y-%m-%d %H:%M:%S")}
    rows = [r for r in rules() if r["name"] != name] + [row]
    _save_rules(rows)
    utils.append_event({"event": "block", **row})
    return {"name": name, "ok": True, **row}


def unblock(name: str, dry_run: bool = False) -> dict:
    rows = rules()
    hit = [r for r in rows if r["name"] == name]
    if not hit:
        raise KeyError(f"没有这条规则: {name}（用 `guard.py rules` 看列表）")
    if utils.IS_WIN:
        cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"]
        if dry_run:
            return {"cmd": " ".join(cmd), "dry_run": True}
        require_admin()
        utils.run(cmd, timeout=20)
    else:
        target = hit[0]["target"]
        cmd = ["ufw", "delete", "deny", "out", "to", target]
        if dry_run:
            return {"cmd": " ".join(cmd), "dry_run": True}
        require_admin()
        utils.run(cmd, timeout=20)
    _save_rules([r for r in rows if r["name"] != name])
    utils.append_event({"event": "unblock", "name": name})
    return {"name": name, "ok": True}


def present(name: str) -> bool:
    """Is the rule still present in the OS firewall?"""
    if not utils.IS_WIN:
        return any(r["name"] == name for r in rules())
    code, out, _ = utils.run(["netsh", "advfirewall", "firewall", "show", "rule", f"name={name}"])
    return code == 0 and "已启用" in out or "Yes" in out or "启用" in out
