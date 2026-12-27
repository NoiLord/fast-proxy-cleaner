#!/usr/bin/env python3
"""Fast Proxy Cleaner — zero-dependency CLI proxy validator, deduplicator & format converter.
Web version: https://fastproxy.pro/proxy-checker/
"""
import argparse
import json
import re
import sys
from pathlib import Path

PRIVATE_RE = re.compile(r"^(127\.|10\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.)")
HOST_RE = re.compile(r"^((\d{1,3}\.){3}\d{1,3}|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})$")
SCHEME_RE = re.compile(r"^(https?|socks4a?|socks5h?)://", re.IGNORECASE)


def parse_line(raw: str):
    s = raw.strip()
    if not s or s.startswith("#"):
        return None
    scheme = "socks5"
    m = SCHEME_RE.match(s)
    if m:
        scheme = m.group(1).lower()
        s = s[m.end():]
    s = s.rstrip("/")

    user = passw = ""
    if "@" in s:
        auth, hp = s.rsplit("@", 1)
        if ":" in auth:
            user, passw = auth.split(":", 1)
        else:
            user = auth
        if ":" not in hp:
            return {"error": True}
        host, port = hp.split(":", 1)
    else:
        parts = s.split(":")
        if len(parts) == 2:
            host, port = parts
        elif len(parts) >= 4:
            host, port, user = parts[0], parts[1], parts[2]
            passw = ":".join(parts[3:])
        else:
            return {"error": True}

    if not port.isdigit() or not (1 <= int(port) <= 65535):
        return {"error": True}
    if host == "localhost" or PRIVATE_RE.match(host) or not HOST_RE.match(host):
        return {"error": True}
    return {"scheme": scheme, "host": host, "port": int(port), "user": user, "pass": passw}


def fmt_proxy(p: dict, fmt: str) -> str:
    auth_at = f"{p['user']}:{p['pass']}@" if p["user"] else ""
    auth_col = f":{p['user']}:{p['pass']}" if p["user"] else ""
    if fmt == "socks5":
        return f"socks5://{auth_at}{p['host']}:{p['port']}"
    if fmt == "http":
        return f"http://{auth_at}{p['host']}:{p['port']}"
    if fmt == "at":
        return f"{auth_at}{p['host']}:{p['port']}"
    return f"{p['host']}:{p['port']}{auth_col}"


def main():
    ap = argparse.ArgumentParser(description="Validate, deduplicate and convert proxy lists.")
    ap.add_argument("input", help="Input proxy list file (or '-' for stdin)")
    ap.add_argument("-f", "--format", choices=["antidetect", "socks5", "http", "at", "json"], default="antidetect")
    ap.add_argument("-o", "--output", help="Output file path (default: stdout)")
    args = ap.parse_args()

    lines = sys.stdin.read().splitlines() if args.input == "-" else Path(args.input).read_text(encoding="utf-8").splitlines()
    seen, subnets, valid = set(), set(), []
    dups = bad = 0

    for line in lines:
        if not line.strip() or line.strip().startswith("#"):
            continue
        p = parse_line(line)
        if not p or p.get("error"):
            bad += 1
            continue
        key = f"{p['host']}:{p['port']}:{p['user']}"
        if key in seen:
            dups += 1
            continue
        seen.add(key)
        valid.append(p)
        octets = p["host"].split(".")
        if len(octets) == 4:
            subnets.add(f"{octets[0]}.{octets[1]}.{octets[2]}.0/24")

    out = json.dumps(valid, indent=2) if args.format == "json" else "\n".join(fmt_proxy(p, args.format) for p in valid)
    if args.output:
        Path(args.output).write_text(out + "\n", encoding="utf-8")
        print(f"Total: {len(lines)} | Valid: {len(valid)} | Duplicates: {dups} | Bad: {bad} | Unique /24: {len(subnets)}")
        print(f"Saved -> {args.output}")
    else:
        print(out)


if __name__ == "__main__":
    main()
