#!/usr/bin/env python3
"""Update SOPS-encrypted nodes.sops.yml with discovered Tailscale IPs."""
from __future__ import annotations

import json
import sys

from sops_io import NODES_FILE, load_sops_or_empty, write_sops


def main() -> int:
    discovered: dict[str, str] = json.load(sys.stdin)
    doc = load_sops_or_empty(NODES_FILE)
    endpoints = doc.setdefault("node_endpoints", {})
    changed = False

    for node, ts_ip in discovered.items():
        if not ts_ip or not ts_ip.startswith("100."):
            raise SystemExit(f"Invalid Tailscale IP for {node}: {ts_ip!r}")
        entry = endpoints.setdefault(node, {})
        if entry.get("tailscale_ip") != ts_ip:
            entry["tailscale_ip"] = ts_ip
            changed = True

    if changed:
        write_sops(NODES_FILE, doc)
        print(f"UPDATED {NODES_FILE.name} ({len(discovered)} nodes)")
    else:
        print(f"UNCHANGED {NODES_FILE.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
