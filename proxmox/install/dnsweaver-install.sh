#!/usr/bin/env bash

# Copyright (c) 2021-2026 community-scripts ORG
# Author: itwormz
# License: MIT | https://github.com/community-scripts/DevScripts/raw/main/LICENSE
# Source: https://github.com/maxfield-allison/dnsweaver

source /dev/stdin <<<"$FUNCTIONS_FILE_PATH"
color
verb_ip6
catch_errors
setting_up_container
network_check
update_os

RELEASE=$(get_latest_github_release "maxfield-allison/dnsweaver")
ASSET="dnsweaver-v${RELEASE}-linux-$(arch_resolve amd64 arm64).tar.gz"
DNSWEAVER_TMP=$(mktemp -d)

msg_info "Downloading DNSweaver v${RELEASE}"
if ! curl -fsSL --retry 3 -o "$DNSWEAVER_TMP/$ASSET" "https://github.com/maxfield-allison/dnsweaver/releases/download/v${RELEASE}/$ASSET" ||
  ! curl -fsSL --retry 3 -o "$DNSWEAVER_TMP/SHA256SUMS" "https://github.com/maxfield-allison/dnsweaver/releases/download/v${RELEASE}/SHA256SUMS"; then
  rm -rf "$DNSWEAVER_TMP"
  msg_error "Could not download DNSweaver v${RELEASE}"
  exit 1
fi
msg_ok "Downloaded DNSweaver v${RELEASE}"

msg_info "Verifying DNSweaver"
if ! (cd "$DNSWEAVER_TMP" &&
  awk -v asset="$ASSET" '$2 == asset {print; found++} END {exit found != 1}' SHA256SUMS >"$ASSET.sha256" &&
  sha256sum --check --strict --status "$ASSET.sha256" &&
  tar -xzf "$ASSET" dnsweaver); then
  rm -rf "$DNSWEAVER_TMP"
  msg_error "The DNSweaver archive does not match SHA256SUMS of its release"
  exit 1
fi
mkdir -p /opt/dnsweaver
install -m 0755 "$DNSWEAVER_TMP/dnsweaver" /opt/dnsweaver/dnsweaver
ln -sf /opt/dnsweaver/dnsweaver /usr/local/bin/dnsweaver
rm -rf "$DNSWEAVER_TMP"
echo "$RELEASE" >~/.dnsweaver
msg_ok "Verified DNSweaver v${RELEASE}"

msg_info "Configuring DNSweaver"
useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin dnsweaver
install -d -o root -g dnsweaver -m 0750 /etc/dnsweaver
cat <<'EOF' >/etc/dnsweaver/dnsweaver.env
# DNSweaver settings, read by dnsweaver.service.
# Reference: https://maxfield-allison.github.io/dnsweaver/configuration/environment/
# Guide:     https://maxfield-allison.github.io/dnsweaver/deployment/proxmox-lxc/
#
# Fill in a source and a DNS provider, then run: systemctl enable --now dnsweaver
# Keep dry run on until the journal shows the records you expect.
# Put secrets in files in /etc/dnsweaver owned by root:dnsweaver with mode 0640.

DNSWEAVER_PLATFORM=none
DNSWEAVER_DRY_RUN=true

# Source: https://maxfield-allison.github.io/dnsweaver/sources/
DNSWEAVER_SOURCES=proxmox
#DNSWEAVER_PROXMOX_URL=https://pve.example.test:8006
#DNSWEAVER_PROXMOX_TOKEN_ID=dnsweaver@pve!dnsweaver
#DNSWEAVER_PROXMOX_TOKEN_SECRET_FILE=/etc/dnsweaver/proxmox-token
#DNSWEAVER_PROXMOX_TLS_CA_FILE=/etc/dnsweaver/proxmox-ca.pem
#DNSWEAVER_PROXMOX_DOMAIN_SUFFIX=lab.example.test

# DNS provider: https://maxfield-allison.github.io/dnsweaver/providers/
#DNSWEAVER_INSTANCES=dns
#DNSWEAVER_DNS_TYPE=technitium
#DNSWEAVER_DNS_URL=http://dns.example.test:5380
#DNSWEAVER_DNS_TOKEN_FILE=/etc/dnsweaver/dns-token
#DNSWEAVER_DNS_ZONE=lab.example.test
#DNSWEAVER_DNS_RECORD_TYPE=A
# Required even when the source supplies each guest's address.
#DNSWEAVER_DNS_TARGET=192.0.2.1
#DNSWEAVER_DNS_DOMAINS=*.lab.example.test
EOF
chown root:dnsweaver /etc/dnsweaver/dnsweaver.env
chmod 0640 /etc/dnsweaver/dnsweaver.env
msg_ok "Configured DNSweaver"

# Namespace hardening such as ProtectSystem= fails with 226/NAMESPACE in an
# unprivileged LXC without nesting, so the unit sets only NoNewPrivileges.
msg_info "Creating Service"
cat <<'EOF' >/etc/systemd/system/dnsweaver.service
[Unit]
Description=dnsweaver DNS reconciliation
Documentation=https://maxfield-allison.github.io/dnsweaver/
Wants=network-online.target
After=network-online.target

[Service]
User=dnsweaver
Group=dnsweaver
EnvironmentFile=/etc/dnsweaver/dnsweaver.env
ExecStartPre=/opt/dnsweaver/dnsweaver --validate
ExecStart=/opt/dnsweaver/dnsweaver
Restart=on-failure
RestartSec=10s
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
msg_ok "Created Service"

motd_ssh
# Add the project links after the engine's container details at login.
cat <<'EOF' >/etc/profile.d/01_dnsweaver-details.sh
echo -e "  🔗  \033[m\033[33mDNSweaver: \033[1;92mhttps://github.com/maxfield-allison/dnsweaver\033[m"
echo -e "  📖  \033[m\033[33mDocs: \033[1;92mhttps://maxfield-allison.github.io/dnsweaver/\033[m"
echo ""
EOF
customize
cleanup_lxc
