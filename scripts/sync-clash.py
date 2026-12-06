#!/usr/bin/env python3
"""Live-probe all cluster proxies via Mihomo and update Clash Verge YAML non-destructively."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedSeq

from sops_io import load_cluster_and_endpoints

MIHOMO_CANDIDATES = [
    "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
    shutil.which("mihomo") or "",
    shutil.which("verge-mihomo") or "",
]


def find_mihomo() -> str:
    for candidate in MIHOMO_CANDIDATES:
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise SystemExit("Unable to locate verge-mihomo or mihomo binary")


def inline_seq(items: list[Any]) -> CommentedSeq:
    seq = CommentedSeq(items)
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


def build_priority_names(payload: dict[str, Any], proxies: list[dict[str, Any]]) -> list[str]:
    nodes = payload["nodes"]
    prio_by_pname = {
        node["proxy_name"]: (int(node.get("clash_priority", 10)), idx)
        for idx, node in enumerate(nodes.values())
    }

    def sort_key(proxy: dict[str, Any]) -> tuple[int, int, int]:
        name = str(proxy["name"])
        is_hy2 = name.endswith("-hy2")
        base = name[:-4] if is_hy2 else name
        prio, node_idx = prio_by_pname.get(base, (10, 999))
        return (prio, 0 if is_hy2 else 1, node_idx)

    return [str(p["name"]) for p in sorted(proxies, key=sort_key)]


def detect_physical_interface() -> str | None:
    if sys.platform != "darwin":
        return None
    try:
        out = subprocess.check_output(["route", "-n", "get", "default"], text=True, timeout=3)
    except Exception:
        return None
    for line in out.splitlines():
        if "interface:" in line:
            iface = line.split("interface:", 1)[1].strip()
            if iface and not iface.startswith("utun"):
                return iface
    return None


def peer_probe_hy2(hy2_proxies: list[dict[str, Any]], hosts_map: dict[str, str], check_egress: bool = False) -> None:
    """Verify Hysteria2 proxies via peer VPS nodes when local ISP blocks outbound QUIC UDP."""
    cfg, endpoints = load_cluster_and_endpoints()
    hy2_image = yaml_image("hysteria")
    leader_name = cfg["cluster"]["leader_node"]
    leader_ip = endpoints[leader_name]["public_ip"]
    worker_ip = endpoints[next(n for n in endpoints if n != leader_name)]["public_ip"]

    failures: list[str] = []
    for p in hy2_proxies:
        fqdn = str(p["server"])
        exp_ip = hosts_map.get(fqdn, "")
        src_ip = worker_ip if exp_ip == leader_ip else leader_ip
        ports_to_test = [int(p["port"])]
        if check_egress:
            ports_to_test.append(20005)
        for port in ports_to_test:
            script = (
                f"cat >/tmp/hy2p.yaml <<'EOF'\n"
                f"server: {exp_ip}:{port}\n"
                f"tls:\n  sni: {fqdn}\n"
                f"auth: {p['password']}\n"
                f"obfs:\n  type: salamander\n  salamander:\n    password: {p['obfs-password']}\n"
                f"socks5:\n  listen: 127.0.0.1:18089\nEOF\n"
                f"docker run --rm --network host -v /tmp/hy2p.yaml:/tmp/hy2p.yaml:ro {hy2_image} "
                f"client -c /tmp/hy2p.yaml >/dev/null 2>&1 &\n"
                f"pid=$!; sleep 2.5\n"
                f"ip4=$(curl -fsS --max-time 6 -x socks5h://127.0.0.1:18089 https://api64.ipify.org 2>/dev/null || echo ERR)\n"
                f"ip6=$(curl -fsS --max-time 4 -x socks5h://127.0.0.1:18089 https://api6.ipify.org 2>/dev/null || echo '')\n"
                f"kill $pid 2>/dev/null || true; rm -f /tmp/hy2p.yaml\n"
                f"printf '%s|%s\\n' \"$ip4\" \"$ip6\""
            )
            res = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", f"root@{src_ip}", script], capture_output=True, text=True, check=False)
            last = res.stdout.strip().splitlines()[-1] if res.stdout.strip() else "ERR|"
            ip4, _, ip6 = last.partition("|")
            ok = ip4 == exp_ip and not ip6
            ip6_lbl = f"LEAK({ip6})" if ip6 else "BLOCKED"
            print(f"{'PEER OK  ' if ok else 'PEER FAIL'} {p['name']:18s} port={port:<5d} ipv4={ip4:16s} ipv6={ip6_lbl}")
            if not ok:
                failures.append(f"{p['name']}@{port}: ipv4={ip4} expected={exp_ip} ipv6={ip6_lbl}")
    if failures:
        raise RuntimeError("Peer Hysteria2 verification failed:\n  " + "\n  ".join(failures))


def yaml_image(name: str) -> str:
    imgs = YAML().load((Path(__file__).resolve().parent.parent / "inventory/group_vars/all/images.yml").read_text())
    return imgs["images"][name]


def probe_proxies_live(mihomo_bin: str, hosts_map: dict[str, str], proxies: list[dict[str, Any]]) -> None:
    phys_if = detect_physical_interface()
    probe_proxies = [
        {**dict(p), "interface-name": phys_if} if phys_if else dict(p)
        for p in proxies
    ]

    with tempfile.TemporaryDirectory(prefix="mihomo-probe-") as tmpdir:
        tmp = Path(tmpdir)
        cfg = {
            "mixed-port": 17896,
            "ipv6": False,
            "mode": "rule",
            "log-level": "warning",
            "external-controller": "127.0.0.1:19096",
            "hosts": hosts_map,
            "dns": {"enable": True, "ipv6": False, "use-hosts": True, "nameserver": ["119.29.29.29", "223.5.5.5"]},
            "proxies": probe_proxies,
            "proxy-groups": [{"name": "TEST", "type": "select", "proxies": [p["name"] for p in probe_proxies]}],
            "rules": ["MATCH,TEST"],
        }
        cfg_file = tmp / "config.yaml"
        yaml = YAML()
        with cfg_file.open("w") as f:
            yaml.dump(cfg, f)

        proc = subprocess.Popen([mihomo_bin, "-d", str(tmp), "-f", str(cfg_file)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            for _ in range(30):
                try:
                    urllib.request.urlopen("http://127.0.0.1:19096/version", timeout=1).read()
                    break
                except Exception:
                    time.sleep(0.3)
            else:
                raise RuntimeError(f"Mihomo controller failed to start: {proc.stdout.read() if proc.stdout else ''}")

            if phys_if:
                print(f"Direct ISP probe interface: {phys_if}")
            vless_failures: list[str] = []
            hy2_failed_objs: list[dict[str, Any]] = []
            for p in probe_proxies:
                name = p["name"]
                url = (
                    "http://127.0.0.1:19096/proxies/" + urllib.parse.quote(name, safe="")
                    + "/delay?url=" + urllib.parse.quote("http://cp.cloudflare.com/generate_204", safe="") + "&timeout=3000"
                )
                last_exc: Exception | None = None
                for attempt in range(3):
                    try:
                        with urllib.request.urlopen(url, timeout=6) as resp:
                            delay = int(json.loads(resp.read().decode()).get("delay", 0))
                            if delay <= 0:
                                raise RuntimeError(f"invalid delay {delay}")
                            print(f"PROBE OK  {name:<18} {delay} ms (attempt {attempt + 1}/3)")
                            last_exc = None
                            break
                    except Exception as exc:
                        last_exc = exc
                        if attempt < 2:
                            time.sleep(1)
                if last_exc is not None:
                    print(f"PROBE ERR {name:<18} {last_exc}")
                    if p.get("type") == "hysteria2":
                        hy2_failed_objs.append(p)
                    else:
                        vless_failures.append(f"{name}: {last_exc}")

            if vless_failures:
                raise RuntimeError("Live VLESS verification failed:\n  " + "\n  ".join(vless_failures))
            if hy2_failed_objs:
                print("Local UDP QUIC blocked by ISP; falling back to peer VPS Hysteria2 verification...")
                peer_probe_hy2(hy2_failed_objs, hosts_map, check_egress=False)
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def update_clash_yaml(
    cfg_path: Path,
    mihomo_bin: str,
    cluster: dict[str, Any],
    hosts_map: dict[str, str],
    proxies: list[dict[str, Any]],
    direct_domains: list[str],
    priority_names: list[str] | None = None,
) -> str:
    prefix = cluster["clash"]["proxy_prefix"]
    group_name = cluster["clash"]["group_name"]
    domain = cluster["domain"]
    hs_sub = (cluster.get("tailscale") or {}).get("headscale_subdomain", "")
    prefix_re = re.compile(rf"^{re.escape(prefix)}\d+\.")
    rule_re = re.compile(rf"^DOMAIN,{re.escape(prefix)}\d+\.[^,]+,DIRECT$")

    yaml = YAML()
    yaml.preserve_quotes = True
    yaml.width = 4096
    data = yaml.load(cfg_path.read_text())
    data["ipv6"] = False
    data.setdefault("dns", {})["ipv6"] = False

    hosts = data.setdefault("hosts", {})
    for key in [k for k in list(hosts.keys()) if prefix_re.match(str(k)) and k not in hosts_map]:
        del hosts[key]
    for fqdn, ip in hosts_map.items():
        hosts[fqdn] = ip

    existing_proxies = data.setdefault("proxies", [])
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
    if eu_proxy_idx is not None:
        data["proxies"] = filtered_proxies[:eu_proxy_idx] + proxies + filtered_proxies[eu_proxy_idx:]
    else:
        data["proxies"] = filtered_proxies + proxies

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
            idx = plist.index("EU-Fallback") if "EU-Fallback" in plist else (1 if len(plist) > 0 else 0)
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
    ip_rules = [f"IP-CIDR,{ip}/32,DIRECT,no-resolve" for ip in hosts_map.values()]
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
    backups = sorted(cfg_path.parent.glob(f"{cfg_path.name}.bak.20*"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old_bak in backups[3:]:
        old_bak.unlink(missing_ok=True)

    tmp_out = cfg_path.with_suffix(".yaml.tmp")
    with tmp_out.open("w") as f:
        yaml.dump(data, f)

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


def verify_egress_live(mihomo_bin: str, cfg_path: Path, prefix: str) -> None:
    yaml = YAML()
    data = yaml.load(cfg_path.read_text())
    prefix_re = re.compile(rf"^{re.escape(prefix)}\d+\.")
    hosts_map = {str(k): str(v) for k, v in (data.get("hosts") or {}).items() if prefix_re.match(str(k))}
    bay_proxies = [
        p for p in data.get("proxies", [])
        if isinstance(p, dict) and str(p.get("name", "")).startswith(prefix)
    ]
    if not bay_proxies:
        raise SystemExit(f"No {prefix}* proxies found in {cfg_path}")

    phys_if = detect_physical_interface()
    probe_proxies = [{**dict(p), "interface-name": phys_if} if phys_if else dict(p) for p in bay_proxies]
    listeners = [{"name": f"egress-{i}", "type": "http", "port": 19220 + i, "listen": "127.0.0.1", "proxy": p["name"]} for i, p in enumerate(probe_proxies)]

    with tempfile.TemporaryDirectory(prefix="mihomo-egress-") as tmpdir:
        tmp = Path(tmpdir)
        cfg = {
            "log-level": "silent",
            "ipv6": False,
            "hosts": hosts_map,
            "dns": {"enable": True, "ipv6": False, "use-hosts": True, "enhanced-mode": "normal", "nameserver": ["223.5.5.5", "1.1.1.1"]},
            "listeners": listeners,
            "proxies": probe_proxies,
        }
        cfg_file = tmp / "egress.yaml"
        with cfg_file.open("w") as f:
            yaml.dump(cfg, f)

        proc = subprocess.Popen([mihomo_bin, "-d", str(tmp), "-f", str(cfg_file)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(1.5)
            vless_failures: list[str] = []
            hy2_failed_objs: list[dict[str, Any]] = []
            for idx, p in enumerate(probe_proxies):
                port = 19220 + idx
                expected_ip = hosts_map.get(str(p.get("server", "")), "")
                r4 = subprocess.run(["curl", "-fsS", "--max-time", "10", "-x", f"http://127.0.0.1:{port}", "https://api64.ipify.org"], capture_output=True, text=True, check=False)
                r6 = subprocess.run(["curl", "-fsS", "--max-time", "6", "-x", f"http://127.0.0.1:{port}", "https://api6.ipify.org"], capture_output=True, text=True, check=False)
                ip4 = r4.stdout.strip() if r4.returncode == 0 else f"ERR({r4.returncode})"
                ip6_leaked = r6.returncode == 0 and bool(r6.stdout.strip())
                ok = r4.returncode == 0 and (not expected_ip or ip4 == expected_ip) and not ip6_leaked
                ip6_label = f"LEAK({r6.stdout.strip()})" if ip6_leaked else f"BLOCKED({r6.returncode})"
                print(f"{'OK  ' if ok else 'FAIL'} {p['name']:16s} ipv4={ip4:16s} ipv6={ip6_label}")
                if not ok:
                    if p.get("type") == "hysteria2":
                        hy2_failed_objs.append(p)
                    else:
                        vless_failures.append(f"{p['name']}: ipv4={ip4} expected={expected_ip} ipv6={ip6_label}")
            if vless_failures:
                raise SystemExit("VLESS egress verification failed:\n  " + "\n  ".join(vless_failures))
            if hy2_failed_objs:
                print("Local UDP QUIC blocked by ISP; running peer VPS Hysteria2 egress verification...")
                peer_probe_hy2(hy2_failed_objs, hosts_map, check_egress=True)
        finally:
            proc.terminate()
            proc.wait(timeout=5)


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
    priority_names = build_priority_names(payload, proxies)
    probe_proxies_live(mihomo_bin, hosts_map, proxies)
    if args.probe_only:
        print("PROBE ONLY SUCCEEDED")
        return 0
    print(update_clash_yaml(Path(args.config), mihomo_bin, payload["cluster"], hosts_map, proxies, direct_domains, priority_names))
    return 0


if __name__ == "__main__":
    sys.exit(main())
