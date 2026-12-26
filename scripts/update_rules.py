#!/usr/bin/env python3
"""Merge SNI-fronting rules for Cealing-Host.

Sources are configured in sources.json (see that file for the schema).
Only Python stdlib is used so the script runs on a bare GitHub runner.

Cealing-Host format: list of [domains, sni, ip]
  - domains: list of patterns; "*x.com" is a suffix wildcard, "x.com" exact,
    "a.com^b.a.com" excludes, "#..." browser-only, "$..." global-only
  - sni: string, "" = let the browser generate a random name, null = strip SNI
  - ip: IPv4 / [IPv6] / hostname; "" means 127.0.0.1
"""

from __future__ import annotations

import argparse
import json
import random
import re
import socket
import ssl
import string
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

DOMAIN_RE = re.compile(r"^[A-Za-z0-9*][A-Za-z0-9.*_-]*$")
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$")
IPV6_RE = re.compile(r"^\[[0-9a-fA-F:]+\](:\d+)?$")


def log(msg: str) -> None:
    print(msg, flush=True)


def http_get(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(
        url, headers={"User-Agent": "cealing-host-rules-updater/1.0"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def fetch_first(urls: list[str]) -> tuple[bytes, str]:
    last_err: Exception | None = None
    for url in urls:
        try:
            data = http_get(url)
            log(f"  fetched {url} ({len(data)} bytes)")
            return data, url
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            log(f"  failed {url}: {exc}")
    raise RuntimeError(f"all mirrors failed: {last_err}")


def norm_domain(pattern: str) -> str:
    d = pattern.strip().lower().lstrip("*#^$.").rstrip(".")
    d = d.split("^", 1)[0]
    return d.replace("*", "")


def simple_domain(pattern: str) -> str | None:
    """Return a Cealing-compatible pattern or None if the pattern is exotic."""
    p = pattern.strip()
    prefix = ""
    if p[:1] in ("#", "$"):
        prefix, p = p[0], p[1:]
    if not p or any(c in p for c in "^#$~()[] \\"):
        return None
    if p.startswith("*."):
        p = "*" + p[1:]
    if p.startswith("."):
        p = "*" + p
    if not DOMAIN_RE.match(p):
        return None
    if p.count("*") > 1:
        return None
    return prefix + p


def valid_target(ip: str) -> bool:
    return bool(IPV4_RE.match(ip) or IPV6_RE.match(ip))


def strip_port(addr: str) -> str:
    a = addr.strip()
    if a.startswith("["):
        return a.split("]", 1)[0] + "]"
    if a.count(":") == 1:
        host, port = a.rsplit(":", 1)
        if port.isdigit():
            return host
    return a


def load_excludes(path: Path) -> set[str]:
    out: set[str] = set()
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.add(norm_domain(line))
    return out


def load_overrides(path: Path) -> tuple[set[str], list[list]]:
    """Read overrides.json: {"remove": ["pattern", ...], "add": [[domains, sni, ip], ...]}."""
    if not path.exists():
        return set(), []
    cfg = json.loads(path.read_text(encoding="utf-8"))
    remove = set()
    for p in cfg.get("remove", []):
        s = str(p).strip().lower()
        if not s:
            continue
        remove.add(s)
        remove.add(norm_domain(s))
        if s.startswith("*."):
            remove.add(s[1:])
    add = []
    for r in cfg.get("add", []):
        if isinstance(r, list) and len(r) == 3 and isinstance(r[0], list):
            add.append(r)
    return remove, add


def load_sources(path: Path) -> list[dict]:
    cfg = json.loads(path.read_text(encoding="utf-8"))
    sources = cfg.get("sources") if isinstance(cfg, dict) else cfg
    if not isinstance(sources, list):
        raise ValueError(f"{path}: expected a list of sources")
    return [s for s in sources if s.get("enabled", True)]


def parse_cealing(data: bytes, source: str) -> list[list]:
    rules = json.loads(data)
    if not isinstance(rules, list):
        raise ValueError(f"{source}: expected a list of rules")
    out = []
    for r in rules:
        if not (isinstance(r, list) and len(r) == 3):
            continue
        domains, sni, ip = r
        if not isinstance(domains, list) or not isinstance(ip, str):
            continue
        out.append([domains, sni, ip])
    return out


def parse_snishaper(data: bytes, source: str) -> list[list]:
    """Convert SniShaper site_groups into Cealing-Host rules.

    Only groups that map 1:1 onto host-rules + host-resolver-rules are taken:
    mode=mitm, no ECH, no CF pool, concrete IP upstream, sni_policy fake/none.
    """
    cfg = json.loads(data)
    groups = cfg.get("site_groups") if isinstance(cfg, dict) else None
    if not isinstance(groups, list):
        return []
    out: list[list] = []
    for g in groups:
        if g.get("mode") != "mitm" or g.get("ech_enabled") or g.get("use_cf_pool"):
            continue
        if g.get("sni_policy") not in ("fake", "none"):
            continue
        upstream = str(g.get("upstream") or "").strip()
        if not upstream:
            continue
        targets = [strip_port(x) for x in upstream.split(",") if x.strip()]
        if not targets or not all(valid_target(t) for t in targets):
            continue
        ip = targets[0]
        sni = g.get("sni_fake") or ""
        domains = []
        for d in g.get("domains") or []:
            sd = simple_domain(str(d))
            if sd:
                domains.append(sd)
        if not domains:
            continue
        out.append([domains, sni, ip])
    return out


def probe_rule(rule: list, timeout: float = 6.0) -> tuple[bool, str]:
    domains, sni, ip = rule
    if not ip or ip in ("127.0.0.1", "::1"):
        return False, "loopback"
    raw = ip.strip()
    port = 443
    if raw.startswith("["):
        m = re.match(r"^\[.*\](?::(\d+))?$", raw)
        target = raw.split("]", 1)[0] + "]"
        port = int(m.group(1)) if m and m.group(1) else 443
    elif raw.count(":") == 1 and raw.rsplit(":", 1)[1].isdigit():
        target, p = raw.rsplit(":", 1)
        port = int(p)
    else:
        target = raw
    target = target.strip("[]")

    if sni is None:
        server_name = None
    elif isinstance(sni, str) and sni.strip():
        server_name = sni.strip()
    else:
        server_name = "".join(
            random.choices(string.ascii_lowercase + string.digits, k=8)
        ) + ".example.com"

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((target, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=server_name) as tls:
                tls.do_handshake()
                return True, "ok"
    except Exception as exc:  # noqa: BLE001
        return False, type(exc).__name__ + ": " + str(exc)[:120]


def merge(base_rules, extra_groups, excludes, overrides_remove, overrides_add,
          probe, drop_failed, workers, probe_limit=0):
    """extra_groups: list of (source_name, rules). Returns merged list + report."""
    merged: list[list] = []
    seen_exact: set[str] = set()
    seen_wild: set[str] = set()
    skipped = {"excluded": [], "duplicate": [], "unsupported": [], "covered": [],
               "overridden": []}
    added_by_source: dict[str, int] = {}

    def is_covered(nd: str) -> bool:
        if nd in seen_exact:
            return True
        return any(nd == w or nd.endswith("." + w) for w in seen_wild)

    def is_removed(ds: str) -> bool:
        low = ds.lower()
        nd = norm_domain(ds)
        if low in overrides_remove or nd in overrides_remove:
            return True
        for r in overrides_remove:
            rn = norm_domain(r)
            if rn and nd == rn:
                return True
        return False

    def add_base(rule):
        domains = []
        for d in rule[0]:
            ds = str(d).strip()
            if not ds:
                continue
            if is_removed(ds):
                skipped["overridden"].append(["overrides", rule])
                continue
            key = ds.lower()
            if key in seen_exact or key in seen_wild:
                skipped["duplicate"].append(["cealing-host", rule])
                continue
            domains.append(ds)
        if not domains:
            return
        for ds in domains:
            key = ds.lower()
            if key.startswith("*"):
                seen_wild.add(norm_domain(key))
            else:
                seen_exact.add(norm_domain(key))
        merged.append([domains, rule[1], rule[2]])
        added_by_source["cealing-host"] = added_by_source.get("cealing-host", 0) + 1

    def add_extra(rule, source, honor_remove=True):
        domains = []
        for d in rule[0]:
            sd = simple_domain(str(d))
            if sd is None:
                # 整条规则跳过：只取部分域名会把一条规则拆成语义不同的两条
                skipped["unsupported"].append([source, rule])
                return
            nd = norm_domain(sd)
            if honor_remove and is_removed(sd):
                skipped["overridden"].append([source, rule])
                return
            if nd in excludes:
                skipped["excluded"].append([source, rule])
                return
            if is_covered(nd):
                skipped["covered"].append([source, rule])
                return
            if nd in seen_exact or nd in seen_wild:
                skipped["duplicate"].append([source, rule])
                return
            domains.append(sd)
        if not domains:
            return
        for sd in domains:
            nd = norm_domain(sd)
            if sd.startswith("*"):
                seen_wild.add(nd)
            else:
                seen_exact.add(nd)
        merged.append([domains, rule[1], rule[2]])
        added_by_source[source] = added_by_source.get(source, 0) + 1

    for r in overrides_add:
        add_extra(r, "overrides", honor_remove=False)
    for r in base_rules:
        add_base(r)
    for source, rules in extra_groups:
        for r in rules:
            add_extra(r, source)

    probe_results = {}
    if probe:
        probe_targets = merged[:probe_limit] if probe_limit else merged
        log(f"probing {len(probe_targets)} rules with {workers} workers...")
        with ThreadPoolExecutor(max_workers=workers) as ex:
            results = list(ex.map(probe_rule, probe_targets))
        failed = []
        for rule, (ok, msg) in zip(probe_targets, results):
            key = f"{rule[0][0]}|{rule[2]}"
            probe_results[key] = {"ok": ok, "msg": msg}
            if not ok:
                failed.append((rule, msg))
        log(f"probe: {len(probe_targets) - len(failed)} ok, {len(failed)} failed")
        if drop_failed:
            failed_ids = {id(r) for r, _ in failed}
            merged = [r for r in merged if id(r) not in failed_ids]
            log(f"dropped {len(failed)} failed rules")

    report = {
        "total": len(merged),
        "added_by_source": added_by_source,
        "skipped": {
            "excluded": len(skipped["excluded"]),
            "duplicate": len(skipped["duplicate"]),
            "unsupported_pattern": len(skipped["unsupported"]),
            "covered_by_existing": len(skipped["covered"]),
            "overridden": len(skipped["overridden"]),
        },
        "probe": {
            "enabled": probe,
            "probed": len(probe_results),
            "failed": sum(1 for v in probe_results.values() if not v["ok"]),
            "results": probe_results if probe else {},
        },
        "samples": {k: v[:20] for k, v in skipped.items()},
    }
    return merged, report


def validate_cealer_rules(rules: list[list]) -> list[int]:
    """Replicate Sheas-Cealer-Droid's CealHostRuleValidator.IsValid."""
    bad = []
    for i, r in enumerate(rules):
        ok = (
            isinstance(r, list)
            and len(r) == 3
            and isinstance(r[0], list)
            and len(r[0]) > 0
            and (isinstance(r[1], str) or r[1] is None)
            and isinstance(r[2], str)
        )
        if ok:
            for x in r[0]:
                if not isinstance(x, str) or not x.strip().strip("#$^"):
                    ok = False
                    break
        if not ok:
            bad.append(i)
    return bad


def format_rules(rules: list[list]) -> str:
    """Same one-rule-per-line layout as upstream Cealing-Host.json (~9.5 KB)."""
    lines = ["["]
    for i, r in enumerate(rules):
        s = json.dumps(r, ensure_ascii=False, separators=(",", ":"))
        lines.append("    " + s + ("," if i < len(rules) - 1 else ""))
    lines.append("]")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default=str(REPO_ROOT / "sources.json"))
    ap.add_argument("--out", default=str(REPO_ROOT / "Cealing-Host.json"))
    ap.add_argument("--report", default=str(REPO_ROOT / "update-report.json"))
    ap.add_argument("--exclude", default=str(REPO_ROOT / "excluded_domains.txt"))
    ap.add_argument("--overrides", default=str(REPO_ROOT / "overrides.json"))
    ap.add_argument("--probe", action="store_true", help="probe every rule's target")
    ap.add_argument("--drop-failed", action="store_true",
                    help="drop rules whose probe failed (implies --probe)")
    ap.add_argument("--probe-limit", type=int, default=0,
                    help="probe only the first N rules (testing)")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--check", action="store_true",
                    help="do not write files, exit 1 if the result differs from --out")
    args = ap.parse_args()

    if args.drop_failed:
        args.probe = True

    excludes = load_excludes(Path(args.exclude))
    overrides_remove, overrides_add = load_overrides(Path(args.overrides))
    sources = load_sources(Path(args.sources))
    log(f"sources: {len(sources)}, excluded domains: {len(excludes)}, "
        f"overrides: -{len(overrides_remove)} +{len(overrides_add)}")

    base_rules: list[list] = []
    extras: list[tuple[str, list[list]]] = []
    source_meta = []
    primary_name = None

    for src in sources:
        name = src.get("name") or src["kind"]
        log(f"source {name}:")
        try:
            data, url = fetch_first(src["urls"])
        except Exception as exc:  # noqa: BLE001
            if src.get("optional"):
                log(f"  skipped optional source: {exc}")
                source_meta.append({"name": name, "ok": False, "error": str(exc)})
                continue
            raise
        kind = src.get("kind", "cealing")
        rules = parse_cealing(data, name) if kind == "cealing" else parse_snishaper(data, name)
        source_meta.append({"name": name, "ok": True, "url": url, "rules": len(rules)})
        if primary_name is None:
            primary_name = name
            base_rules = rules
        else:
            extras.append((name, rules))

    merged, report = merge(
        base_rules, extras, excludes, overrides_remove, overrides_add,
        args.probe, args.drop_failed, args.workers, args.probe_limit,
    )
    report["sources"] = source_meta
    report["primary"] = primary_name

    out_text = format_rules(merged)
    out_path = Path(args.out)
    report_path = Path(args.report)
    changed = True
    existing_count = 0
    if out_path.exists():
        old_text = out_path.read_text(encoding="utf-8")
        changed = old_text != out_text
        try:
            existing_count = len(json.loads(old_text))
        except Exception:  # noqa: BLE001
            existing_count = 0

    bad = validate_cealer_rules(merged)
    if bad:
        log(f"ERROR: {len(bad)} rule(s) would fail Cealer's validator, first: {bad[:5]}")
        return 2
    if existing_count and len(merged) < existing_count // 2:
        log(f"ERROR: refusing to shrink rules from {existing_count} to {len(merged)}")
        return 3

    if args.check:
        log(f"check: {'CHANGED' if changed else 'unchanged'}")
        return 1 if changed else 0

    if changed:
        out_path.write_text(out_text, encoding="utf-8")
        log(f"wrote {out_path} ({len(merged)} rules)")
    else:
        log(f"{out_path} unchanged ({len(merged)} rules)")
    report_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    log(f"wrote {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
