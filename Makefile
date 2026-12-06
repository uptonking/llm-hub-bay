SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

export SOPS_AGE_KEY_FILE ?= $(HOME)/.config/sops/age/keys.txt
UV ?= uv
ANSIBLE_PLAYBOOK := $(UV) run ansible-playbook
TAGS ?= all
LIMIT ?= all

.PHONY: help setup init-secrets lint test dns waf bootstrap deploy recover clash verify verify-proxies

help:
	@printf 'Targets:\n'
	@printf '  make setup           Install local CLI tools, Python deps, and Ansible collections\n'
	@printf '  make init-secrets    Generate/update SOPS-encrypted nodes, secrets, and proxy keys\n'
	@printf '  make lint            Run <600 LOC check, ansible-lint, and playbook syntax checks\n'
	@printf '  make test            Run offline schema, IP-leak, render, and CI tag tests\n'
	@printf '  make dns             Reconcile Cloudflare DNS records and SSL mode\n'
	@printf '  make waf             Apply Cloudflare Free-tier scanner WAF ruleset\n'
	@printf '  make bootstrap       Bootstrap all VPS hosts, Headscale, Tailscale mesh, and firewall\n'
	@printf '  make deploy          Deploy/reconcile cluster services (TAGS=..., LIMIT=...)\n'
	@printf '  make recover         Run local recovery check across nodes\n'
	@printf '  make clash           Probe all bayverge* proxies via Mihomo & update Clash YAML\n'
	@printf '  make verify          Verify live HTTPS endpoints, OIDC, Headscale, mesh, and bindings\n'
	@printf '  make verify-proxies  Verify bayverge* proxies IPv4 egress and zero IPv6 leak\n'

setup:
	chmod +x scripts/setup-deps.sh
	./scripts/setup-deps.sh
	$(UV) sync
	$(UV) run ansible-galaxy collection install -r requirements.yml

init-secrets:
	$(UV) run python3 scripts/init-secrets.py

lint:
	./scripts/tests/check-code-size.sh
	$(UV) run ansible-lint
	$(ANSIBLE_PLAYBOOK) --syntax-check playbooks/bootstrap.yml playbooks/site.yml playbooks/recover.yml playbooks/clash-local.yml

test:
	./scripts/tests/run-all.sh

dns:
	$(UV) run python3 scripts/sync-cloudflare.py dns --prune

waf:
	$(UV) run python3 scripts/sync-cloudflare.py waf

bootstrap:
	$(ANSIBLE_PLAYBOOK) playbooks/bootstrap.yml --limit $(LIMIT)

deploy:
	$(ANSIBLE_PLAYBOOK) playbooks/site.yml --tags $(TAGS) --limit $(LIMIT)

recover:
	$(ANSIBLE_PLAYBOOK) playbooks/recover.yml --limit $(LIMIT)

clash:
	$(ANSIBLE_PLAYBOOK) playbooks/clash-local.yml

verify:
	$(UV) run python3 scripts/verify-cluster.py

verify-proxies:
	$(UV) run python3 scripts/sync-clash.py --config "$(HOME)/.config/clash.meta/verge2609.yaml" --verify-egress
