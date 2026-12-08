#!/usr/bin/env python3
"""Validate cluster schema, dynamic inventory, domain/node portability, and Compose guards."""
from __future__ import annotations

import copy
import importlib.util
import sys
from pathlib import Path

import jinja2
import yaml

ROOT = Path(__file__).resolve().parent.parent.parent


def load_dyn_inventory():
    spec = importlib.util.spec_from_file_location("hosts_inv", ROOT / "inventory/hosts.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.build_inventory()


def main() -> int:
    cfg = yaml.safe_load((ROOT / "inventory/group_vars/all/cluster.yml").read_text())
    cf = yaml.safe_load((ROOT / "inventory/group_vars/all/cloudflare.yml").read_text())
    imgs = yaml.safe_load((ROOT / "inventory/group_vars/all/images.yml").read_text())["images"]
    inv = load_dyn_inventory()

    nodes = cfg["nodes"]
    assert cfg["cluster"]["leader_node"] in nodes
    assert set(inv["leader"]["hosts"]) | set(inv["workers"]["hosts"]) == set(nodes)
    assert len({n["proxy_name"] for n in nodes.values()}) == len(nodes)
    pdef = cfg["cluster"]["proxy_defaults"]
    ts = cfg["cluster"]["tailscale"]
    reserved_ports = {int(ts["direct_udp_port"]), int(ts["stun_port"]), int(pdef["vless_port"]), int(ts["headscale_port"])}
    for nname, nd in nodes.items():
        hop_lo, hop_hi = (int(x) for x in str(nd.get("hy2_hop_range", pdef["hy2_hop_range"])).split("-"))
        assert 1024 < hop_lo <= hop_hi < 32768, f"{nname} hy2_hop_range {hop_lo}-{hop_hi} overlaps ephemeral range 32768-60999"
        for rp in reserved_ports:
            assert not (hop_lo <= rp <= hop_hi), f"{nname} hy2_hop_range overlaps reserved port {rp}"

    seen_subs: set[str] = set()
    for sname, svc in cfg["services"].items():
        assert svc["node"] in nodes, f"{sname} references unknown node"
        sub = svc.get("subdomain") or ""
        if sub:
            assert sub not in seen_subs, f"duplicate subdomain {sub}"
            seen_subs.add(sub)

    for k, v in imgs.items():
        assert "@sha256:" in v, f"image {k} must be digest-pinned: {v}"

    # Domain swap + 7->8 node scalability check
    alt = copy.deepcopy(cfg)
    alt["cluster"]["domain"] = "swap-test.example.org"
    alt["cluster"]["acme_email"] = "admin@swap-test.example.org"
    alt["nodes"]["bayworker_7"] = {
        "role": "worker", "provider": "test-node", "proxy_name": "bayverge7",
        "ram_mb": 2048, "low_resource_profile": False, "proxies": {"vless": True, "hy2": True},
    }
    dummy_ep = {n: {"public_ip": f"203.0.113.{10 + i}", "tailscale_ip": f"100.64.0.{10 + i}"} for i, n in enumerate(alt["nodes"])}

    env = jinja2.Environment()
    for tmpl_path in ("roles/caddy/templates/Caddyfile.leader.j2", "roles/caddy/templates/Caddyfile.worker.j2"):
        rendered = env.from_string((ROOT / tmpl_path).read_text()).render(
            inventory_hostname="bayworker_5" if "worker" in tmpl_path else "bayworker_3",
            cluster=alt["cluster"],
            nodes=alt["nodes"],
            node_endpoints=dummy_ep,
            services=alt["services"],
            cloudflare_ipv4_ranges=cf["cloudflare_ipv4_ranges"],
            cloudflare_ipv6_ranges=cf["cloudflare_ipv6_ranges"],
        )
        assert cfg["cluster"]["domain"] not in rendered, f"Hardcoded domain leaked in {tmpl_path}"
        assert "swap-test.example.org" in rendered, f"Swapped domain missing in {tmpl_path}"
        assert "protocols h1 h2" in rendered, f"Caddy HTTP/3 guard missing in {tmpl_path}"
        if "worker" in tmpl_path:
            assert "pigeon.swap-test.example.org" in rendered, "pigeon missing in worker Caddyfile"

    dummy_sec = {
        "deploy_ssh": {"private_key": "k", "public_key": "p"},
        "beszel": {"agent_token": "t", "admin_email": "a@b", "admin_password": "p"},
        "auther": {"session_secret": "s", "storage_encryption_key": "k", "jwt_secret": "j", "oidc_hmac_secret": "o", "admin_password": "p", "oidc_gtea_secret": "g", "oidc_filer_secret": "f", "oidc_outline_secret": "u"},
        "filer": {"admin_password": "p"},
        "outline": {"secret_key": "s", "utils_secret": "u"},
        "postgres": {"superuser_password": "p", "aichorouter_password": "p", "outline_password": "p"},
        "redis": {"password": "p"},
        "gtea": {"secret_key": "s", "internal_token": "t", "admin_password": "p"},
        "aichorouter": {"session_secret": "s", "crypto_secret": "c"},
        "cpapi": {"api_key": "k", "management_key": "m"},
        "cpamp": {"admin_key": "k"},
        "mail": {"admin_password": "p"},
        "woodpecker": {"agent_secret": "a", "github_client": "c", "github_secret": "s"},
        "aichor": {"password": "p"},
        "pigeon": {"secret_key": "s", "login_password": "p"},
    }
    templates = list((ROOT / "stacks").glob("*/compose.yml.j2")) + list((ROOT / "roles").glob("*/templates/*compose.yml.j2"))
    for yml_tmpl in templates:
        for host in ("bayleader", "bayworker_4", "bayworker_5"):
            out = env.from_string(yml_tmpl.read_text()).render(
                inventory_hostname=host,
                cluster=alt["cluster"],
                nodes=alt["nodes"],
                node_endpoints=dummy_ep,
                services=alt["services"],
                images=imgs,
                proxy_node=alt["nodes"][host],
                proxy_fqdn=f"{alt['nodes'][host]['proxy_name']}.swap-test.example.org",
                **dummy_sec,
            )
            parsed = yaml.safe_load(out)
            assert parsed and parsed.get("services"), f"Invalid compose output in {yml_tmpl} ({host})"
            for svc_name, svc_def in parsed["services"].items():
                for req in ("mem_limit", "cpus", "pids_limit"):
                    assert req in svc_def, f"{yml_tmpl.name}:{svc_name} ({host}) missing {req}"
                if yml_tmpl.name in ("vless-compose.yml.j2", "hy2-compose.yml.j2"):
                    assert str(svc_def.get("user", "")).endswith(f":{alt['cluster']['proxy_defaults']['proxy_gid']}"), f"{yml_tmpl.name} missing proxy_gid user"
                assert svc_def.get("restart") == "unless-stopped", f"{yml_tmpl.name}:{svc_name} missing restart policy"
                env_map = svc_def.get("environment") or {}
                has_hc = "healthcheck" in svc_def or str(env_map.get("X_AUTHELIA_HEALTHCHECK", "")).lower() == "true"
                assert has_hc, f"{yml_tmpl.name}:{svc_name} ({host}) missing healthcheck"

    pigeon_compose_raw = env.from_string((ROOT / "stacks/pigeon/compose.yml.j2").read_text()).render(
        cluster=alt["cluster"],
        node_endpoints=dummy_ep,
        services=alt["services"],
        images=imgs,
    )
    assert "/var/run/docker.sock" not in pigeon_compose_raw
    assert "extra_hosts" not in pigeon_compose_raw
    assert 'SESSION_COOKIE_SECURE: "true"' in pigeon_compose_raw

    mail_env_raw = env.from_string((ROOT / "stacks/mail/.env.j2").read_text()).render(
        mail=dummy_sec["mail"],
        services=alt["services"],
        node_endpoints=dummy_ep,
    )
    assert f"PIGEON_NODE_IP={dummy_ep[alt['services']['pigeon']['node']]['public_ip']}" in mail_env_raw
    mail_compose_raw = env.from_string((ROOT / "stacks/mail/compose.yml.j2").read_text()).render(
        cluster=alt["cluster"],
        services=alt["services"],
        images=imgs,
    )
    assert "PIGEON_NODE_IP" in mail_compose_raw

    print("OK: schema, dynamic inventory, domain swap, and Compose caps/healthchecks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
