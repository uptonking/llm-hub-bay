# llm-hub-bay

Ansible + `uv` + SOPS/`age` + Self-Hosted Headscale/Tailscale + Docker Compose v2 + Woodpecker CI/CD infrastructure for the 7-node `llm-hub-bay` cluster (`aichorage.dpdns.org`).

## Security & Single-Source Design

- **Zero Plaintext Node IPs in Git**: Real VPS public IPs and Tailscale IPs live exclusively inside SOPS/`age`-encrypted [`inventory/group_vars/all/nodes.sops.yml`](inventory/group_vars/all/nodes.sops.yml).
- **Single-Source Metadata**: Cluster domain, Tailscale mesh parameters, node profiles, and service definitions live in [`inventory/group_vars/all/cluster.yml`](inventory/group_vars/all/cluster.yml), consumed dynamically by [`inventory/hosts.py`](inventory/hosts.py).
- **Self-Hosted Tailscale Control Plane**: Headscale (`hs.aichorage.dpdns.org:9443`) runs on `bayleader` with embedded DERP/STUN (`3478/udp`) and ACLs (`inventory/headscale-policy.hujson.j2`), pairing with `tailscaled` (`tailscale0`, direct P2P `41641/udp`) across all 7 nodes.

## Cluster Node & Service Map

| Node | Provider Profile | Direct Proxies | Services (`*.aichorage.dpdns.org`) |
| :--- | :--- | :--- | :--- |
| `bayleader` | `dedirock-la-2g` (~2 GiB) | `bayverge0`, `bayverge0-hy2` | Edge Caddy, `hs` (Headscale), `status` (Beszel Hub/Agent), `auther` (Authelia OIDC), `ci` (Woodpecker) |
| `bayworker_1` | `racknerd-la-1.5g` (~1.5 GiB) | `bayverge1`, `bayverge1-hy2` | Worker Caddy, Beszel Agent, `postgres` (bound strictly to `tailscale_ip:5432`) |
| `bayworker_2` | `firevps-la-2g` (~2 GiB) | `bayverge2`, `bayverge2-hy2` | Worker Caddy, Beszel Agent, `redis` (bound strictly to `tailscale_ip:6379`), `gtea` (Gitea + OIDC) |
| `bayworker_3` | `readydedis-la-2g` (~2 GiB) | `bayverge3`, `bayverge3-hy2` | Worker Caddy, Beszel Agent, `aichorouter` (`new-api`), `cpapi`, `cpamp` |
| `bayworker_4` | `vpsnerds-jp-1g` (~1 GiB) | `bayverge4`, `bayverge4-hy2` | Worker Caddy, Beszel Agent, `mail` (Stalwart Mail: direct `25,443,465,587,993,4190/tcp`) |
| `bayworker_5` | `dedirock-la-3g` (~3 GiB) | `bayverge5`, `bayverge5-hy2` | Worker Caddy, Beszel Agent, `outline` (Outline Wiki + OIDC), `filer` (FileBrowser + OIDC), `pigeon` (outlookEmail) |
| `bayworker_6` | `hostodo-la-1.5g` (~1.5 GiB) | `bayverge6`, `bayverge6-hy2` | Worker Caddy, Beszel Agent, `aichor` (Paseo + bundled coding agent CLIs) |

## Day-2 Operations

```bash
make setup            # Install local CLI tools, Python venv, and Ansible collections
make init-secrets     # Generate/update SOPS-encrypted nodes, secrets, and proxy keys
make lint             # Code size (<600 LOC), ansible-lint, playbook syntax checks
make test             # Offline IP-leak, schema, Compose caps/healthchecks, and CI tag tests
make dns              # Reconcile Cloudflare DNS records and SSL mode (full)
make waf              # Apply Cloudflare Free-tier scanner/exploit WAF rules
make bootstrap        # Bootstrap OS baseline, firewall, Headscale, and Tailscale mesh
make deploy           # Reconcile firewall, Caddy, Headscale, Beszel, DBs, apps, proxies, CI
make clash            # Probe all 14 live bayverge* proxies & update Clash Verge YAML
make recover          # Trigger offline local container recovery across nodes
make verify           # Verify live HTTPS endpoints, OIDC, Mail TLS/DNS, mesh, and bindings
make verify-proxies   # Verify all 14 bayverge* proxies IPv4 egress and zero IPv6 leak
```

## Extensibility

- **Toggle a service**: Set `services.<name>.enabled: true` or `false` in `inventory/group_vars/all/cluster.yml`, then run `make deploy && make dns`.
- **Change root domain**: Update `cluster.domain` and `cluster.acme_email` in `inventory/group_vars/all/cluster.yml`, then run `make test && make dns && make deploy`.
- **Add or replace a VPS**: Edit `nodes` in `inventory/group_vars/all/cluster.yml` and encrypted `node_endpoints` via `sops inventory/group_vars/all/nodes.sops.yml`, run `make init-secrets`, then `make dns && make bootstrap && make deploy`.
