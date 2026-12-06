#!/usr/bin/env python3
"""Build cluster proxies, refresh cross-cluster relays, and update Clash Verge YAML non-destructively."""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from ruamel.yaml import YAML as _RuamelYAML
    from ruamel.yaml.comments import CommentedSeq as _CommentedSeq
except ImportError:  # pragma: no cover - fallback for py3-yaml-only CI containers
    _RuamelYAML = None
    _CommentedSeq = None
    import yaml as _pyyaml

from clash_probe import find_mihomo, probe_proxies_live, verify_egress_live
from sops_io import load_cluster_and_endpoints

ROOT = Path(__file__).resolve().parent.parent
SURGE_ROOT = ROOT.parent / "surge"


def inline_seq(items: list[Any]) -> Any:
    if _CommentedSeq is None:
        return list(items)
    seq = _CommentedSeq(items)
    seq.fa.set_flow_style()
    return seq


def build_proxy_entries(payload: dict[str, Any]) -> tuple[dict[str, str], list[dict[str, Any]], list[str]]:
    cluster = payload["cluster"]
    nodes = payload["nodes"]
    endpoints = payload["node_endpoints"]
    psec = payload["proxy_secrets"]
    domain = cluster["domain"]
    pdef = cluster["proxy_defaults"]

    hosts_map: dict[str, str] = {}
    proxies: list[dict[str, Any]] = []
    direct_domains: list[str] = []

    for nname, node in nodes.items():
        pname = node["proxy_name"]
        fqdn = f"{pname}.{domain}"
        sec = psec[nname]
        hosts_map[fqdn] = endpoints[nname]["public_ip"]
        direct_domains.append(fqdn)

        if node["proxies"].get("vless"):
            proxies.append(
                {
                    "name": pname,
                    "type": "vless",
                    "server": fqdn,
                    "port": int(pdef["vless_port"]),
                    "uuid": sec["vless_uuid"],
                    "network": "tcp",
                    "udp": True,
                    "packet-encoding": "xudp",
                    "tls": True,
                    "servername": pdef["reality_servername"],
                    "flow": "xtls-rprx-vision",
                    "client-fingerprint": "chrome",
                    "reality-opts": {"public-key": sec["reality_public_key"], "short-id": sec["reality_short_id"]},
                    "ip-version": "ipv4",
                    "tfo": False,
                }
            )

        if node["proxies"].get("hy2"):
            hop_range = node.get("hy2_hop_range", pdef["hy2_hop_range"])
            hy2_port = int(pdef["hy2_port"])
            proxies.append(
                {
                    "name": f"{pname}-hy2",
                    "type": "hysteria2",
                    "server": fqdn,
                    "port": hy2_port,
                    "ports": f"{hy2_port},{hop_range}",
                    "hop-interval": int(pdef.get("hy2_hop_interval", 45)),
                    "password": sec["hy2_password"],
                    "obfs": "salamander",
                    "obfs-password": sec["hy2_obfs_password"],
                    "alpn": inline_seq(["h3"]),
                    "skip-cert-verify": False,
                    "udp": True,
                    "ip-version": "ipv4",
                    "sni": fqdn,
                }
            )

    return hosts_map, proxies, direct_domains


def build_priority_names(
    payload: dict[str, Any], proxies: list[dict[str, Any]], locally_reachable: set[str] | None = None
) -> list[str]:
    nodes = payload["nodes"]
    prio_by_pname = {
        node["proxy_name"]: (int(node.get("clash_priority", 10)), idx)
        for idx, node in enumerate(nodes.values())
    }

    def sort_key(proxy: dict[str, Any]) -> tuple[int, int, int, int]:
        name = str(proxy["name"])
        is_hy2 = name.endswith("-hy2")
        base = name[:-4] if is_hy2 else name
        prio, node_idx = prio_by_pname.get(base, (10, 999))
        reach_rank = 0 if (not locally_reachable or name in locally_reachable) else 1
        return (reach_rank, prio, 0 if is_hy2 else 1, node_idx)

    return [str(p["name"]) for p in sorted(proxies, key=sort_key)]


def discover_surge_relay_targets(prefix: str, surge_root: Path = SURGE_ROOT) -> dict[str, str]:
    """Read sibling surge/nodes/*.env RELAYS to map RelayName -> bayvergeX target name."""
    mapping: dict[str, str] = {}
    if not (surge_root / "nodes").is_dir():
        return mapping
    for p in sorted((surge_root / "nodes").glob("*.env")):
        env_kv: dict[str, str] = {}
        for tok in shlex.split(p.read_text(), comments=True, posix=True):
            if "=" in tok:
                k, v = tok.split("=", 1)
                env_kv[k] = v
        for line in env_kv.get("RELAYS", "").splitlines():
            line = re.sub(r"#.*", "", line).strip()
            for item in line.split():
                parts = item.split("|")
                if len(parts) != 5:
                    continue
                rname, _, _, _, tspec = parts
                if tspec.startswith("@"):
                    alias = tspec[1:].split(":", 1)[0]
                    if alias.startswith(prefix):
                        mapping[rname] = alias
                else:
                    sub = tspec.split(".", 1)[0]
                    if sub.startswith(prefix):
                        mapping[rname] = sub
    return mapping


def refresh_cross_cluster_relays(
    existing_proxies: list[dict[str, Any]],
    new_proxies: list[dict[str, Any]],
    prefix: str,
    surge_map: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Keep *-Relay* proxies targeting bayverge* in sync when secrets, SNI, or domain change."""
    new_by_name = {str(p["name"]): p for p in new_proxies}
    old_uuid_to_pname: dict[str, str] = {}
    for p in existing_proxies:
        if isinstance(p, dict) and str(p.get("name", "")).startswith(prefix) and p.get("type") == "vless" and p.get("uuid"):
            old_uuid_to_pname[str(p["uuid"])] = str(p["name"])

    relay_map = surge_map if surge_map is not None else discover_surge_relay_targets(prefix)
    for p in existing_proxies:
        if not isinstance(p, dict):
            continue
        rname = str(p.get("name", ""))
        if "Relay" not in rname:
            continue
        ptype = str(p.get("type", ""))
        target_base = relay_map.get(rname, "")
        if not target_base:
            if ptype == "hysteria2":
                sni_sub = str(p.get("sni", "")).split(".", 1)[0]
                if sni_sub.startswith(prefix):
                    target_base = sni_sub
            elif ptype == "vless":
                target_base = old_uuid_to_pname.get(str(p.get("uuid", "")), "")
        if not target_base:
            continue

        if ptype == "vless" and target_base in new_by_name:
            src = new_by_name[target_base]
            p["uuid"] = src["uuid"]
            p["servername"] = src["servername"]
            p["udp"] = True
            p["packet-encoding"] = "xudp"
            p["reality-opts"] = dict(src["reality-opts"])
        elif ptype == "hy2" or (ptype == "hysteria2" and f"{target_base}-hy2" in new_by_name):
            src = new_by_name[f"{target_base}-hy2"]
            p["password"] = src["password"]
            p["obfs"] = "salamander"
            p["obfs-password"] = src["obfs-password"]
            p["sni"] = src["sni"]
            if "ports" in p:
                p["hop-interval"] = src["hop-interval"]
    return existing_proxies


def update_clash_yaml(
    cfg_path: Path,
    mihomo_bin: str,
    cluster: dict[str, Any],
    hosts_map: dict[str, str],
    proxies: list[dict[str, Any]],
    direct_domains: list[str],
    priority_names: list[str] | None = None,
    surge_map: dict[str, str] | None = None,
) -> str:
    prefix = cluster["clash"]["proxy_prefix"]
    group_name = cluster["clash"]["group_name"]
    domain = cluster["domain"]
    hs_sub = (cluster.get("tailscale") or {}).get("headscale_subdomain", "")
    prefix_re = re.compile(rf"^{re.escape(prefix)}\d+\.")
    rule_re = re.compile(rf"^DOMAIN,{re.escape(prefix)}\d+\.[^,]+,DIRECT$")

    if _RuamelYAML is not None:
        yaml = _RuamelYAML()
        yaml.preserve_quotes = True
        yaml.width = 4096
        data = yaml.load(cfg_path.read_text())
    else:
        yaml = None
        data = _pyyaml.safe_load(cfg_path.read_text())
    data["ipv6"] = False
    dns_cfg = data.setdefault("dns", {})
    dns_cfg["ipv6"] = False
    ts_cfg = cluster.get("tailscale") or {}
    ts_domain = str(ts_cfg.get("base_domain") or "").strip()
    ts_cidr_v4 = str(ts_cfg.get("cidr_v4") or "").strip()
    ts_cidr_v6 = str(ts_cfg.get("cidr_v6") or "").strip()
    fip_filters = list(dns_cfg.get("fake-ip-filter") or [])
    for pat in ([f"+.{ts_domain}"] if ts_domain else []) + ["+.ts.net", "+.tailscale.com"] + ([f"{hs_sub}.{domain}"] if hs_sub else []):
        if pat not in fip_filters:
            fip_filters.append(pat)
    dns_cfg["fake-ip-filter"] = fip_filters

    hosts = data.setdefault("hosts", {})
    for key in [k for k in list(hosts.keys()) if prefix_re.match(str(k)) and k not in hosts_map]:
        del hosts[key]
    for fqdn, ip in hosts_map.items():
        hosts[fqdn] = ip

    existing_proxies = refresh_cross_cluster_relays(list(data.setdefault("proxies", [])), proxies, prefix, surge_map=surge_map)
    new_names = [str(p["name"]) for p in proxies]
    new_name_set = set(new_names)
    filtered_proxies = [
        item for item in existing_proxies
        if not (isinstance(item, dict) and str(item.get("name", "")) in new_name_set)
    ]
    eu_proxy_idx = next(
        (i for i, item in enumerate(filtered_proxies)
         if isinstance(item, dict) and str(item.get("name", "")).startswith("euverge")),
        None,
    )
    data["proxies"] = (filtered_proxies[:eu_proxy_idx] + proxies + filtered_proxies[eu_proxy_idx:]) if eu_proxy_idx is not None else (filtered_proxies + proxies)

    if priority_names is None:
        priority_names = [n for n in new_names if n.endswith("-hy2")] + [n for n in new_names if not n.endswith("-hy2")]

    groups = [
        g for g in data.setdefault("proxy-groups", [])
        if not (isinstance(g, dict) and g.get("name") == group_name)
    ]
    bay_group = {
        "name": group_name,
        "type": "fallback",
        "proxies": inline_seq(priority_names + ["DIRECT"]),
        "url": "http://cp.cloudflare.com/generate_204",
        "interval": 180,
    }
    group_idx = {g["name"]: i for i, g in enumerate(groups) if isinstance(g, dict) and "name" in g}
    if "EU-Fallback" in group_idx:
        groups.insert(group_idx["EU-Fallback"], bay_group)
    elif "FastBack" in group_idx:
        groups.insert(group_idx["FastBack"] + 1, bay_group)
    else:
        groups.append(bay_group)
    data["proxy-groups"] = groups

    select_fallback_groups = {"Verge", "AI服务", "流媒体", "社交媒体", "谷歌服务", "苹果服务", "电报消息", "游戏平台"}
    target_groups = select_fallback_groups | {"故障转移", "FastBack", "自动选择", "广告拦截"}
    for g in groups:
        gname = g.get("name")
        if gname not in target_groups:
            continue
        plist = [x for x in g.get("proxies", []) if x != group_name and not str(x).startswith(prefix)]
        if gname in select_fallback_groups:
            if "BAY-Relay" in plist:
                idx = plist.index("BAY-Relay") + 1
            elif "EU-Fallback" in plist:
                idx = plist.index("EU-Fallback")
            else:
                idx = 1 if len(plist) > 0 else 0
            plist.insert(idx, group_name)
        insert_list = priority_names if g.get("type") in ("fallback", "url-test") else new_names
        eu_member_idx = next((i for i, x in enumerate(plist) if str(x).startswith("euverge")), None)
        if eu_member_idx is not None:
            plist[eu_member_idx:eu_member_idx] = insert_list
        elif "DIRECT" in plist:
            d_idx = plist.index("DIRECT")
            plist[d_idx:d_idx] = insert_list
        else:
            plist.extend(insert_list)
        g["proxies"] = inline_seq(plist)

    top_rules = [f"DOMAIN,{fqdn},DIRECT" for fqdn in direct_domains]
    if hs_sub:
        top_rules.append(f"DOMAIN,{hs_sub}.{domain},DIRECT")
    if ts_domain:
        top_rules.append(f"DOMAIN-SUFFIX,{ts_domain},DIRECT")
    top_rules.append("DOMAIN-SUFFIX,ts.net,DIRECT")
    ip_rules = [f"IP-CIDR,{ip}/32,DIRECT,no-resolve" for ip in hosts_map.values()]
    if ts_cidr_v4:
        ip_rules.append(f"IP-CIDR,{ts_cidr_v4},DIRECT,no-resolve")
    if ts_cidr_v6:
        ip_rules.append(f"IP-CIDR6,{ts_cidr_v6},DIRECT,no-resolve")
    domain_rule = f"DOMAIN-SUFFIX,{domain},Verge"
    managed_exact = set(top_rules + ip_rules + [domain_rule])
    ip_exact = {f"IP-CIDR,{ip}/32,DIRECT" for ip in hosts_map.values()}
    cleaned_rules = [
        r for r in data.get("rules", [])
        if not (isinstance(r, str) and (rule_re.match(r) or r in managed_exact or r in ip_exact))
    ]
    data["rules"] = top_rules + ip_rules + [domain_rule] + cleaned_rules

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bak = cfg_path.with_name(f"{cfg_path.name}.bak.{stamp}")
    shutil.copy2(cfg_path, bak)
    for old_bak in sorted(cfg_path.parent.glob(f"{cfg_path.name}.bak.20*"), key=lambda p: p.stat().st_mtime, reverse=True)[3:]:
        old_bak.unlink(missing_ok=True)

    tmp_out = cfg_path.with_suffix(".yaml.tmp")
    with tmp_out.open("w") as f:
        if yaml is not None:
            yaml.dump(data, f)
        else:
            _pyyaml.safe_dump(data, f, sort_keys=False, allow_unicode=True)

    subprocess.run([mihomo_bin, "-t", "-d", str(cfg_path.parent), "-f", str(tmp_out)], check=True)
    os.replace(tmp_out, cfg_path)
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:9090/configs?force=true",
            data=json.dumps({"path": str(cfg_path)}).encode(),
            headers={"Content-Type": "application/json"},
            method="PUT",
        )
        urllib.request.urlopen(req, timeout=3).read()
    except Exception:
        pass
    return f"UPDATED {cfg_path} (backup: {bak.name})"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--probe-only", action="store_true")
    parser.add_argument("--verify-egress", action="store_true")
    args = parser.parse_args()

    mihomo_bin = find_mihomo()
    if args.verify_egress:
        cfg, _ = load_cluster_and_endpoints()
        verify_egress_live(mihomo_bin, Path(args.config), cfg["cluster"]["clash"]["proxy_prefix"])
        return 0

    payload = json.load(sys.stdin)
    hosts_map, proxies, direct_domains = build_proxy_entries(payload)
    locally_reachable = probe_proxies_live(mihomo_bin, hosts_map, proxies)
    priority_names = build_priority_names(payload, proxies, locally_reachable=locally_reachable)
    if args.probe_only:
        print("PROBE ONLY SUCCEEDED")
        return 0
    print(update_clash_yaml(Path(args.config), mihomo_bin, payload["cluster"], hosts_map, proxies, direct_domains, priority_names))
    return 0


if __name__ == "__main__":
    sys.exit(main())
