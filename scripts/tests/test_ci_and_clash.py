#!/usr/bin/env python3
"""Validate Headscale policy/config, proxy templates, CI tag selection, and Clash coexistence."""
from __future__ import annotations

import json
import sys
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
    assert "reject(100.64.0.0/10)" in hy2_out["acl"]["inline"]
    assert hy2_out["outbounds"][0]["direct"]["mode"] == 4

    vless_raw = env.from_string((ROOT / "roles/proxy/templates/vless-config.json.j2").read_text()).render(
        cluster=cfg["cluster"],
        proxy_sec={"vless_uuid": "uuid", "reality_private_key": "pk", "reality_short_id": "sid"},
    )
    vless_out = json.loads(vless_raw)
    assert vless_out["dns"]["queryStrategy"] == "UseIPv4"
    assert "100.64.0.0/10" in vless_out["routing"]["rules"][0]["ip"]
    assert "::/0" in vless_out["routing"]["rules"][0]["ip"]

    # CI tag mapping
    ci_mod = load_mod("ci_select_tags", "scripts/ci-select-tags.py")
    assert ci_mod.select_tags(["stacks/outline/compose.yml.j2"]) == "caddy_routes,outline"
    assert ci_mod.select_tags(["stacks/postgres/compose.yml.j2"]) == "postgres"
    assert ci_mod.select_tags(["roles/headscale/tasks/main.yml"]) == "caddy_routes,headscale"
    assert ci_mod.select_tags(["roles/tailscale/tasks/main.yml"]) == "all,tailscale"
    assert ci_mod.select_tags(["inventory/group_vars/all/cluster.yml"]) == "all"
    assert ci_mod.select_tags(["scripts/verify-cluster.py"]) == "none"

    # Clash build_proxy_entries check (14 proxies across 7 nodes)
    sys.path.insert(0, str(ROOT / "scripts"))
    clash_mod = load_mod("sync_clash", "scripts/sync-clash.py")
    psec = {n: {"vless_uuid": "u", "reality_public_key": "pk", "reality_short_id": "sid", "hy2_password": "hp", "hy2_obfs_password": "op"} for n in cfg["nodes"]}
    hosts_map, proxies, direct_domains = clash_mod.build_proxy_entries(
        {"cluster": cfg["cluster"], "nodes": cfg["nodes"], "node_endpoints": dummy_ep, "proxy_secrets": psec}
    )
    assert len(hosts_map) == 7
    assert len(proxies) == 14
    assert len(direct_domains) == 7

    print("OK: Headscale, proxy, CI tag, and 14-proxy Clash tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
