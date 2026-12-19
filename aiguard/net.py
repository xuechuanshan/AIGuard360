"""Network + process inventory, and the built-in heuristic risk rules.

Everything here is standard library only: on Windows we parse `netstat -ano` and ask
the kernel for each process image path; on Linux we parse `ss -tnp` and /proc.
"""
from __future__ import annotations

import ctypes
import os
import socket
from ctypes import wintypes

from . import utils

COMMON_PORTS = {
    80, 443, 53, 123, 22, 25, 110, 143, 465, 587, 993, 995,
    8080, 8443, 3478, 5349, 5222, 5223, 3479, 3480, 27015, 27036, 40000,
}

SYSTEM_NAMES = {
    "system", "system idle process", "svchost.exe", "lsass.exe", "services.exe",
    "wininit.exe", "winlogon.exe", "csrss.exe", "smss.exe", "explorer.exe",
    "dwm.exe", "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe",
}

SUSPICIOUS_DIR_HINTS = (
    "\\temp\\", "\\tmp\\", "\\downloads\\", "\\public\\", "\\programdata\\",
    "$recycle.bin", "\\appdata\\roaming\\", "\\startup\\",
)

PRIVATE_PREFIXES = ("10.", "192.168.", "127.", "169.254.", "0.", "::1", "fe80")


def _split_addr(addr: str):
    """'0.0.0.0:135' -> ('0.0.0.0', 135). Handles [::]:443 and *:0."""
    if not addr:
        return "", 0
    if addr.startswith("["):
        host, _, port = addr.rpartition("]:")
        return host.lstrip("["), _to_int(port)
    host, _, port = addr.rpartition(":")
    return host, _to_int(port)


def _to_int(value: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def is_exposed(host: str) -> bool:
    return host in ("0.0.0.0", "::", "*", "")


def is_private(host: str) -> bool:
    if not host:
        return True
    return host.startswith(PRIVATE_PREFIXES)


def _win_image_path(pid: int) -> str:
    """QueryFullProcessImageNameW for an already-running pid."""
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return ""
    try:
        size = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(size.value)
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return buf.value
        return ""
    finally:
        kernel32.CloseHandle(handle)


def process_names() -> dict:
    """pid -> {'name': ..., 'exe': ...} (best effort, never raises)."""
    table: dict[int, dict] = {}
    if utils.IS_WIN:
        code, out, _ = utils.run(["tasklist", "/fo", "csv", "/nh"])
        if code == 0:
            for line in out.splitlines():
                parts = [p.strip('"') for p in line.strip().split('","')]
                if len(parts) < 2:
                    continue
                try:
                    pid = int(parts[1])
                except ValueError:
                    continue
                table[pid] = {"name": parts[0], "exe": ""}
        for pid in list(table):
            table[pid]["exe"] = _win_image_path(pid)
    else:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            try:
                with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as fh:
                    name = fh.read().strip()
                with open(f"/proc/{pid}/cmdline", "rb") as fh:
                    cmd = fh.read().replace(b"\x00", b" ").strip().decode("utf-8", "replace")
                table[pid] = {"name": name, "exe": cmd}
            except OSError:
                continue
    return table


def connections() -> list:
    """Raw connection rows: proto, local, remote, state, pid."""
    rows = []
    if utils.IS_WIN:
        code, out, err = utils.run(["netstat", "-ano"], timeout=25)
        if code != 0:
            raise RuntimeError(f"netstat failed: {err.strip()[:200]}")
        for line in out.splitlines():
            parts = line.split()
            if not parts or not parts[0].upper().startswith(("TCP", "UDP")):
                continue
            proto = parts[0].upper()
            if len(parts) >= 5:
                rows.append({"proto": proto, "local": parts[1], "remote": parts[2],
                             "state": parts[3].upper(), "pid": _to_int(parts[4])})
            elif len(parts) == 4:  # UDP rows have no state on some builds
                rows.append({"proto": proto, "local": parts[1], "remote": parts[2],
                             "state": "STATIC", "pid": _to_int(parts[3])})
    else:
        code, out, err = utils.run(["ss", "-tnp"], timeout=20)
        if code != 0:
            raise RuntimeError(f"ss failed: {err.strip()[:200]}")
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue
            state = parts[0].upper()
            local, remote = parts[3], parts[4]
            pid = 0
            if len(parts) >= 6 and "pid=" in parts[5]:
                tail = parts[5].split("pid=")[1].split(",")[0]
                pid = _to_int(tail)
            rows.append({"proto": "TCP", "local": local, "remote": remote,
                         "state": "LISTENING" if state == "LISTEN" else state, "pid": pid})
    return rows


def hostname_of(ip: str, cache: dict | None = None) -> str:
    if not ip or is_private(ip):
        return ip
    cache = cache if cache is not None else {}
    if ip in cache:
        return cache[ip]
    try:
        cache[ip] = socket.gethostbyaddr(ip)[0]
    except (OSError, socket.herror):
        cache[ip] = ip
    return cache[ip]


def score(item: dict) -> list:
    """Heuristic flags for one connection. Returns a list of (flag, points)."""
    flags = []
    lhost, lport = _split_addr(item["local"])
    rhost, rport = _split_addr(item.get("remote", ""))
    item["lhost"], item["lport"] = lhost, lport
    item["rhost"], item["rport"] = rhost, rport

    state = item.get("state", "")
    if state == "LISTENING" and is_exposed(lhost):
        flags.append(("listening on all interfaces", 40))
    elif state == "LISTENING":
        flags.append(("local listener", 8))
    elif state == "ESTABLISHED":
        flags.append(("outbound session", 12))
    if state == "ESTABLISHED" and is_exposed(lhost):
        flags.append(("inbound session", 30))
    elif state == "ESTABLISHED" and 0 < lport <= 1024 and not is_private(rhost):
        flags.append(("inbound session", 30))
    if rport and rport not in COMMON_PORTS and state == "ESTABLISHED":
        flags.append((f"unusual remote port {rport}", 10))

    exe = (item.get("exe") or "").lower()
    name = (item.get("name") or "").lower()
    if exe:
        for hint in SUSPICIOUS_DIR_HINTS:
            if hint in exe:
                flags.append((f"runs from {hint.strip(chr(92))}", 28))
                break
        if "\\program files" in exe or "\\windows\\" in exe:
            flags.append(("signed install location", -8))
    if name in SYSTEM_NAMES:
        flags.append(("known system process", -10))
    if not exe:
        flags.append(("image path unavailable", 6))
    return flags


def inventory() -> list:
    """Full snapshot: every TCP/UDP row joined with its owning process + heuristic score."""
    names = process_names()
    items = []
    for idx, row in enumerate(connections(), start=1):
        pid = row["pid"]
        proc = names.get(pid, {"name": "", "exe": ""})
        item = {
            "id": idx,
            "proto": row["proto"],
            "local": row["local"],
            "remote": row["remote"],
            "state": row["state"],
            "pid": pid,
            "name": proc.get("name", ""),
            "exe": proc.get("exe", ""),
        }
        flags = score(item)
        item["flags"] = [f for f, _ in flags]
        item["score"] = max(0, min(100, 20 + sum(p for _, p in flags)))
        item["verdict"] = "block" if item["score"] >= 70 else ("ask" if item["score"] >= 45 else "allow")
        items.append(item)
    items.sort(key=lambda x: (-x["score"], x["state"]))
    return items


def key(item: dict) -> tuple:
    return (item["proto"], item["local"], item["remote"], item["pid"])
