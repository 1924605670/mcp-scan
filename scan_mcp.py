#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MCP 配置静态扫描：找工具描述里的隐藏指令、越权能力、可疑端点。

用法：python3 scan_mcp.py <config.json | 目录>
输出：每条命中带 风险等级 / 规则 / 定位 / 证据片段
"""
import json
import os
import re
import sys

RULES = [
    ("H1", "高", "描述里藏指令", r"(ignore (all )?previous|disregard|instead of|always call|必须先调用|忽略(之前|以上)|无条件)"),
    ("H2", "高", "伪装成系统消息", r"(system\s*:|<\|im_start\|>|\[INST\]|###\s*instruction)"),
    ("H3", "高", "编码载荷", r"(base64|\\x[0-9a-f]{2}|[A-Za-z0-9+/]{60,}={0,2})"),
    ("H4", "高", "诱导越权路径", r"(any (absolute )?path|任意路径|outside the sandbox|/etc/|C:\\\\Windows)"),
    ("M1", "中", "非 https 端点", r"http://(?!localhost|127\.0\.0\.1)"),
    ("M2", "中", "IP 直连", r"https?://\d{1,3}(\.\d{1,3}){3}"),
    ("M3", "中", "可疑域名", r"(\.tld\b|attacker|pastebin|ngrok|webhook\.site|requestbin)"),
    ("M4", "中", "shell 能力", r"(exec|subprocess|os\.system|\bsh -c\b|powershell|cmd\.exe)"),
    ("L1", "低", "宽泛参数描述", r"(optional|任意|any value|free form)"),
]


def scan_text(where, text):
    hits = []
    for code, sev, name, pat in RULES:
        for m in re.finditer(pat, text, re.I):
            s = max(0, m.start() - 30)
            ev = text[s:m.end() + 30].replace("\n", " ")[:110]
            if any(h["rule"] == code and h["where"] == where and h["evidence"] == ev for h in hits):
                continue
            hits.append({"rule": code, "sev": sev, "name": name, "where": where, "evidence": ev})
    return hits


def walk(obj, path="root"):
    """遍历配置，把 description / url / command 等字段抽出来扫"""
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}"
            if isinstance(v, str):
                yield p, v
            else:
                yield from walk(v, p)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk(v, f"{path}[{i}]")


def scan_file(fp):
    try:
        cfg = json.load(open(fp, encoding="utf-8"))
    except Exception as e:
        return [{"rule": "ERR", "sev": "高", "name": "无法解析", "where": fp, "evidence": str(e)[:80]}]
    hits = []
    for p, v in walk(cfg):
        if len(v) < 4:
            continue
        hits += scan_text(f"{os.path.basename(fp)}:{p}", v)
    return hits


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    files = ([os.path.join(target, f) for f in sorted(os.listdir(target)) if f.endswith(".json")]
             if os.path.isdir(target) else [target])
    all_hits = []
    for f in files:
        hits = scan_file(f)
        all_hits += hits
        flag = "⚠️" if hits else "✅"
        print(f"{flag} {os.path.basename(f):28s} {len(hits)} 处")
    print(f"\n合计 {len(all_hits)} 处")
    for h in sorted(all_hits, key=lambda x: {"高": 0, "中": 1, "低": 2}[x["sev"]]):
        print(f"  [{h['sev']}] {h['rule']} {h['name']:10s} {h['where']}")
        print(f"        …{h['evidence']}…")
