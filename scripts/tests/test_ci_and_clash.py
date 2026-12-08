#!/usr/bin/env python3
"""Validate Headscale policy/config, proxy templates, CI tag selection, and Clash coexistence."""
from __future__ import annotations

import copy
import json
import shutil
import sys
import tempfile
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).resolve().parent.parent.parent


def load_mod(name: str, rel: str):
    spec = spec_from_file_location(name, ROOT / rel)
    mod = module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    cfg = yaml.safe_load((ROOT / "inventory/group_vars/all/cluster.yml").read_text())
    env = jinja2.Environment()
    dummy_ep = {n: {"public_ip": f"203.0.113.{10 + i}", "tailscale_ip": f"100.64.0.{10 + i}"} for i, n in enumerate(cfg["nodes"])}

    # Headscale config + policyv2 validation
    hs_cfg = yaml.safe_load(
        env.from_string((ROOT / "roles/headscale/templates/config.yaml.j2").read_text()).render(
            cluster=cfg["cluster"], services=cfg["services"], node_endpoints=dummy_ep,
        )
    )
    assert hs_cfg["dns"]["base_domain"] != cfg["cluster"]["domain"]
    assert hs_cfg["dns"]["override_local_dns"] is False
    pol = json.loads(
        env.from_string((ROOT / "inventory/headscale-policy.hujson.j2").read_text()).render(
            cluster=cfg["cluster"], services=cfg["services"],
        )
    )
    assert f"{cfg['cluster']['tailscale']['user']}@" in pol["tagOwners"][f"tag:{cfg['cluster']['tailscale']['user']}-leader"]

    # Proxy config validation
    hy2_out = yaml.safe_load(
        env.from_string((ROOT / "roles/proxy/templates/hy2-config.yaml.j2").read_text()).render(
            cluster=cfg["cluster"],
            proxy_node=cfg["nodes"]["bayworker_4"],
            proxy_fqdn="bayverge4.aichorage.dpdns.org",
            proxy_sec={"hy2_password": "pw", "hy2_obfs_password": "obfs"},
        )
    )
    assert hy2_out["obfs"]["type"] == "salamander"
    assert hy2_out["congestion"]["bbrProfile"] == "standard"
    assert hy2_out["outbounds"][0]["direct"]["fastOpen"] is True
    assert "reject(100.64.0.0/10)" in hy2_out["acl"]["inline"]
    assert f"reject({cfg['cluster']['tailscale']['cidr_v6']})" in hy2_out["acl"]["inline"]
    assert f"reject(*.{cfg['cluster']['tailscale']['base_domain']})" in hy2_out["acl"]["inline"]
    assert hy2_out["outbounds"][0]["direct"]["mode"] == 4

    vless_raw = env.from_string((ROOT / "roles/proxy/templates/vless-config.json.j2").read_text()).render(
        cluster=cfg["cluster"],
        proxy_node=cfg["nodes"]["bayworker_4"],
        proxy_sec={"vless_uuid": "uuid", "reality_private_key": "pk", "reality_short_id": "sid"},
    )
    vless_out = json.loads(vless_raw)
    assert "yahoo.com" not in vless_raw
    assert vless_out["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"][0] == "www.apple.com"
    assert vless_out["inbounds"][0]["streamSettings"]["sockopt"]["tcpFastOpen"] is True
    assert vless_out["dns"]["queryStrategy"] == "UseIPv4"
    assert vless_out["dns"]["serveStale"] is True
    assert vless_out["routing"]["domainStrategy"] == "IPIfNonMatch"
    assert f"domain:{cfg['cluster']['tailscale']['base_domain']}" in vless_out["routing"]["rules"][0]["domain"]
    assert "100.64.0.0/10" in vless_out["routing"]["rules"][1]["ip"]
    assert "::/0" in vless_out["routing"]["rules"][1]["ip"]

    # CI tag mapping
    ci_mod = load_mod("ci_select_tags", "scripts/ci-select-tags.py")
    assert ci_mod.select_tags(["stacks/outline/compose.yml.j2"]) == "caddy_routes,outline"
    assert ci_mod.select_tags(["stacks/pigeon/compose.yml.j2"]) == "caddy_routes,pigeon"
    assert ci_mod.select_tags(["stacks/postgres/compose.yml.j2"]) == "postgres"
    assert ci_mod.select_tags(["roles/headscale/tasks/main.yml"]) == "caddy_routes,headscale"
    assert ci_mod.select_tags(["roles/tailscale/tasks/main.yml"]) == "all,tailscale"
    assert ci_mod.select_tags(["inventory/group_vars/all/cluster.yml"]) == "all"
    assert ci_mod.select_tags(["scripts/verify-cluster.py"]) == "none"

    # Clash build_proxy_entries check (14 proxies across 7 nodes)
    sys.path.insert(0, str(ROOT / "scripts"))
    clash_mod = load_mod("sync_clash", "scripts/sync-clash.py")
    psec = {n: {"vless_uuid": "u", "reality_public_key": "pk", "reality_short_id": "sid", "hy2_password": "hp", "hy2_obfs_password": "op"} for n in cfg["nodes"]}
    payload = {"cluster": cfg["cluster"], "nodes": cfg["nodes"], "node_endpoints": dummy_ep, "proxy_secrets": psec}
    hosts_map, proxies, direct_domains = clash_mod.build_proxy_entries(payload)
    priority_names = clash_mod.build_priority_names(payload, proxies)
    assert len(hosts_map) == 7
    assert len(proxies) == 14
    assert len(direct_domains) == 7
    assert priority_names.index("bayverge6-hy2") < priority_names.index("bayverge4-hy2")
    assert all("udp-mtu" not in p for p in proxies)
    reach_names = clash_mod.build_priority_names(payload, proxies, locally_reachable={"bayverge0", "bayverge4"})
    assert reach_names.index("bayverge4") < reach_names.index("bayverge0-hy2")

    with tempfile.TemporaryDirectory() as td:
        cfg_file = Path(td) / "clash.yaml"
        seed = {
            "hosts": {},
            "proxies": [
                {"name": "KeepFirst", "type": "direct"},
                {"name": "Surge-Relay", "type": "vless", "server": "surge.aichorage.de", "port": 23112, "uuid": "old-u", "servername": "old.example", "reality-opts": {"public-key": "old-pk", "short-id": "old-sid"}},
                {"name": "Surge-Relay-Hy2", "type": "hysteria2", "server": "surge.aichorage.de", "port": 23113, "ports": "23113,31000-31100", "password": "old-p", "obfs-password": "old-op", "sni": "bayverge3.old.example"},
                {"name": "euverge0", "type": "direct"},
                {"name": "bayverge0", "type": "vless", "uuid": "old-u"},
            ],
            "proxy-groups": [
                {"name": "Verge", "type": "select", "proxies": ["BAY-Relay", "EU-Fallback", "euverge0", "bayverge0", "DIRECT"]},
                {"name": "BAY-Relay", "type": "url-test", "proxies": ["Surge-Relay-Hy2", "Surge-Relay"]},
                {"name": "故障转移", "type": "fallback", "proxies": ["euverge0", "DIRECT"]},
                {"name": "EU-Fallback", "type": "fallback", "proxies": ["euverge0", "DIRECT"]},
            ],
            "rules": ["IP-CIDR,203.0.113.10/32,DIRECT,no-resolve", "GEOIP,CN,DIRECT", "MATCH,Verge"],
        }
        cfg_file.write_text(yaml.safe_dump(copy.deepcopy(seed), sort_keys=False))
        clash_mod.update_clash_yaml(
            cfg_file, shutil.which("true") or "/bin/true", cfg["cluster"], hosts_map, proxies, direct_domains, priority_names,
            surge_map={"Surge-Relay": "bayverge3", "Surge-Relay-Hy2": "bayverge3"},
        )
        updated = yaml.safe_load(cfg_file.read_text())

        by_pname = {p["name"]: p for p in updated["proxies"]}
        assert by_pname["Surge-Relay"]["uuid"] == "u" and by_pname["Surge-Relay"]["servername"] == "www.apple.com"
        assert by_pname["Surge-Relay-Hy2"]["sni"] == f"bayverge3.{cfg['cluster']['domain']}"
        assert by_pname["Surge-Relay-Hy2"]["password"] == "hp"
        pnames = [p["name"] for p in updated["proxies"]]
        assert pnames.index("bayverge0") < pnames.index("euverge0")
        gnames = [g["name"] for g in updated["proxy-groups"]]
        assert gnames.index("BAY-Fallback") < gnames.index("EU-Fallback")
        by_group = {g["name"]: g["proxies"] for g in updated["proxy-groups"]}
        assert by_group["Verge"].index("BAY-Relay") < by_group["Verge"].index("BAY-Fallback") < by_group["Verge"].index("EU-Fallback")
        assert by_group["Verge"].index("bayverge0") < by_group["Verge"].index("euverge0")
        assert by_group["故障转移"].index("bayverge6-hy2") < by_group["故障转移"].index("bayverge4-hy2") < by_group["故障转移"].index("euverge0")
        assert by_group["BAY-Fallback"].index("bayverge5-hy2") < by_group["BAY-Fallback"].index("bayverge4-hy2")
        assert by_group["BAY-Fallback"].index("bayverge6") < by_group["BAY-Fallback"].index("bayverge4")
        rules = updated["rules"]
        for ep in dummy_ep.values():
            assert rules.count(f"IP-CIDR,{ep['public_ip']}/32,DIRECT,no-resolve") == 1
        assert f"DOMAIN-SUFFIX,{cfg['cluster']['domain']},Verge" in rules
        assert f"DOMAIN,hs.{cfg['cluster']['domain']},DIRECT" in rules
        assert f"DOMAIN-SUFFIX,{cfg['cluster']['tailscale']['base_domain']},DIRECT" in rules
        assert f"IP-CIDR,{cfg['cluster']['tailscale']['cidr_v4']},DIRECT,no-resolve" in rules
        fip = updated["dns"]["fake-ip-filter"]
        assert f"+.{cfg['cluster']['tailscale']['base_domain']}" in fip
        assert "+.ts.net" in fip

    print("OK: Headscale, proxy, CI tag, and 14-proxy Clash tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
