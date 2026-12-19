"""The "AI firewall" brain: ask a local model (Ollama) or any OpenAI-compatible API
to judge each connection, and fall back to deterministic heuristics whenever the model
is missing, slow, or returns junk.

Config (env var -> meaning):
  AIGUARD_AI        ollama | openai | heuristic   (default: auto)
  AIGUARD_BASE      http://127.0.0.1:11434        (ollama) or https://api.xxx/v1 (openai)
  AIGUARD_MODEL     model name                    (default: devagent-teacher:latest)
  AIGUARD_API_KEY   key for openai-compatible endpoints
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from . import utils

DEFAULT_OLLAMA = "http://127.0.0.1:11434"
DEFAULT_MODEL = "devagent-teacher:latest"

SYSTEM = (
    "You are a host firewall analyst on a Windows developer machine. "
    "For each network connection you get a JSON row. Decide whether it should be blocked. "
    "Facts you must respect: 0.0.0.0 or :: means bound to ALL interfaces (reachable from the LAN), "
    "NOT loopback; 127.0.0.1 / ::1 is loopback; state LISTENING means waiting for inbound. "
    "Judge by: exposed listener on all interfaces, unusual remote port, process running from "
    "Temp/Downloads/AppData, name spoofing, and whether the process is a known system binary. "
    "Local loopback dev servers and browsers must not be blocked. "
    'Answer ONLY JSON: {"items":[{"id":<int>,"verdict":"allow|ask|block",'
    '"score":<0-100>,"reason":"<max 14 words, concrete>"}]}'
)


def config(engine: str | None = None, model: str | None = None, base: str | None = None):
    engine = engine or os.environ.get("AIGUARD_AI") or "auto"
    base = base or os.environ.get("AIGUARD_BASE") or DEFAULT_OLLAMA
    model = model or os.environ.get("AIGUARD_MODEL") or DEFAULT_MODEL
    return {"engine": engine, "base": base.rstrip("/"), "model": model,
            "key": os.environ.get("AIGUARD_API_KEY", "")}


def available(conf: dict) -> bool:
    engine = conf["engine"]
    if engine == "heuristic":
        return False
    if engine in ("openai",):
        return bool(conf["key"])
    try:
        req = urllib.request.Request(conf["base"] + "/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=2) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        names = [m.get("name", "") for m in data.get("models", [])]
        if engine == "auto":
            return bool(names)
        return any(n.split(":")[0] == conf["model"].split(":")[0] for n in names) or bool(names)
    except (urllib.error.URLError, OSError, ValueError):
        return False


def _post(url: str, payload: dict, key: str = "", timeout: int = 90) -> dict:
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _rows(items: list, limit: int = 40) -> list:
    out = []
    for it in items[:limit]:
        out.append({
            "id": it["id"], "proc": it.get("name", ""), "pid": it["pid"],
            "exe": os.path.basename(it.get("exe", "")) or "",
            "state": it["state"], "local": it["local"], "remote": it["remote"],
            "hint_score": it.get("score", 0), "hint_flags": it.get("flags", []),
        })
    return out


def review(items: list, conf: dict | None = None, extra: str = "", timeout: int = 120) -> dict:
    """Return {'engine': ..., 'reviews': {id: {...}}, 'error': ...}."""
    conf = conf or config()
    if not items:
        return {"engine": "none", "reviews": {}}
    if not available(conf):
        return {"engine": "heuristic", "reviews": {},
                "error": f"AI 不可用（{conf['engine']} {conf['base']}），已退回规则打分"}
    user = json.dumps({"connections": _rows(items), "operator_note": extra}, ensure_ascii=False)
    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]
    try:
        if conf["engine"] in ("openai",) or conf["base"].endswith("/v1"):
            data = _post(conf["base"] + "/chat/completions", {
                "model": conf["model"], "messages": messages, "temperature": 0,
                "response_format": {"type": "json_object"},
            }, key=conf["key"], timeout=timeout)
            raw = data["choices"][0]["message"]["content"]
            engine = f"openai:{conf['model']}"
        else:
            data = _post(conf["base"] + "/api/chat", {
                "model": conf["model"], "messages": messages, "stream": False,
                "format": "json", "options": {"temperature": 0},
            }, timeout=timeout)
            raw = data["message"]["content"]
            engine = f"ollama:{conf['model']}"
        parsed = json.loads(raw)
        rows = parsed.get("items", parsed if isinstance(parsed, list) else [])
        reviews = {}
        for row in rows:
            try:
                rid = int(row.get("id"))
            except (TypeError, ValueError):
                continue
            verdict = str(row.get("verdict", "ask")).lower()
            if verdict not in ("allow", "ask", "block"):
                verdict = "ask"
            try:
                score = int(row.get("score", 50))
            except (TypeError, ValueError):
                score = 50
            reviews[rid] = {"verdict": verdict, "score": max(0, min(100, score)),
                            "reason": str(row.get("reason", ""))[:120], "engine": engine}
        if not reviews:
            raise ValueError("模型没有返回任何条目")
        return {"engine": engine, "reviews": reviews}
    except Exception as exc:  # noqa: BLE001 - any model/network/JSON problem -> heuristics
        return {"engine": "heuristic", "reviews": {},
                "error": f"AI 调用失败({type(exc).__name__}: {exc})，已退回规则打分"}


HARD_FLOORS = (
    # (predicate keyword in flags, minimum score, label)
    ("listening on all interfaces", 45, "exposed on all interfaces"),
    ("runs from", 70, "image in a scratch directory"),
    ("inbound session", 55, "inbound session"),
)


def apply_reviews(items: list, result: dict) -> list:
    """Merge AI verdicts onto the inventory in place.

    The model is a second opinion, not an oracle: hard facts (a listener bound to
    0.0.0.0, an image running out of Temp/Downloads) put a floor under the score so a
    chatty 7B model cannot talk us into calling an exposed port "loopback".
    """
    reviews = result.get("reviews", {})
    for it in items:
        rev = reviews.get(it["id"])
        if rev:
            it["hint_score"] = it.get("score", 0)
            it["score"] = rev["score"]
            it["verdict"] = rev["verdict"]
            it["reason"] = rev["reason"]
            it["engine"] = rev.get("engine", "")
        for flag, floor, label in HARD_FLOORS:
            if any(flag in f for f in it.get("flags", [])) and it["score"] < floor:
                it["score"] = floor
                it["reason"] = f"{label} · {it.get('reason', '')}".strip(" ·")
        it["verdict"] = "block" if it["score"] >= 70 else ("ask" if it["score"] >= 45 else "allow")
    for it in items:
        it.setdefault("reason", "; ".join(it.get("flags", [])[:2]) or "no signal")
        it.setdefault("engine", "heuristic")
    return items


def explain(item: dict, question: str, conf: dict | None = None, timeout: int = 120) -> str:
    conf = conf or config()
    prompt = (
        "Connection: " + json.dumps(_rows([item])[0], ensure_ascii=False) + "\n"
        f"Question: {question or 'Is this connection safe? What should I do?'}\n"
        "Answer in at most 80 words, plain text, concrete."
    )
    if not available(conf):
        return "（AI 不可用，先用规则结论）" + "; ".join(item.get("flags", [])) or "no signal"
    messages = [{"role": "system", "content": "You are a concise Windows security analyst."},
                {"role": "user", "content": prompt}]
    try:
        if conf["base"].endswith("/v1"):
            data = _post(conf["base"] + "/chat/completions",
                         {"model": conf["model"], "messages": messages, "temperature": 0.2},
                         key=conf["key"], timeout=timeout)
            return data["choices"][0]["message"]["content"].strip()
        data = _post(conf["base"] + "/api/chat",
                     {"model": conf["model"], "messages": messages, "stream": False,
                      "options": {"temperature": 0.2}}, timeout=timeout)
        return data["message"]["content"].strip()
    except Exception as exc:  # noqa: BLE001
        return f"（AI 调用失败: {type(exc).__name__}）规则结论: " + ("; ".join(item.get("flags", [])) or "no signal")
