---
title: Proxmox VE LXC
description: Install dnsweaver as a standalone systemd service in an unprivileged Debian LXC on Proxmox VE
---

# Proxmox VE LXC

Run dnsweaver as a systemd service in an unprivileged Debian LXC. The service connects to the Proxmox API to discover guests and to your DNS provider to reconcile records. It needs neither a Docker socket nor access to the host filesystem.

Run the commands as root inside the LXC. Open its console or run `pct enter <vmid>` from the Proxmox host.

## Install the release binary

In the LXC, choose a [dnsweaver release](https://github.com/maxfield-allison/dnsweaver/releases) that lists Linux archives and set `tag` to its version. Archives exist for `amd64` and `arm64`. Download the archive for this container's architecture and the release's `SHA256SUMS`:

```bash
apt-get update
apt-get install -y curl ca-certificates
tag=vX.Y.Z
arch=$(dpkg --print-architecture)
asset="dnsweaver-${tag}-linux-${arch}.tar.gz"
base="https://github.com/maxfield-allison/dnsweaver/releases/download/${tag}"
curl -fLO "${base}/${asset}" -O "${base}/SHA256SUMS"
```

Verify the archive before extracting it:

```bash
awk -v asset="$asset" '$2 == asset { print; matches++ } END { if (matches != 1) exit 1 }' \
  SHA256SUMS > "$asset.sha256" && sha256sum --check "$asset.sha256"
```

After the checksum reports `OK`, extract and install the executable:

```bash
tar -xzf "$asset" dnsweaver
install -m 0755 dnsweaver /usr/local/bin/dnsweaver
dnsweaver --version
```

## Configure discovery and DNS

Create a [Proxmox API token](../sources/proxmox.md#pve-api-token) and an API key for a [supported DNS provider](../providers/index.md). Start with one test guest and a DNS suffix used only for testing. The example uses [UniFi Network](../providers/unifi.md), which requires its local Integration API.

Create a dedicated service user and keep the configuration outside the binary's install directory:

```bash
useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin dnsweaver
install -d -o root -g dnsweaver -m 0750 /etc/dnsweaver
```

Save the Proxmox token secret and UniFi key in the files named below. Set ownership to `root:dnsweaver` and mode `0640` so the service can read them. The Proxmox source now verifies the API certificate by default. On v3.6.0, set `DNSWEAVER_PROXMOX_VERIFY_TLS=true` to enable verification with the system trust store. If the Proxmox API certificate uses a private CA, place the CA certificate at the path shown in the example and uncomment that line. The API hostnames must match the certificates. If UniFi uses a private CA, provide it with `DNSWEAVER_UNIFI_TLS_CA_FILE` as well.

Save this as `/etc/dnsweaver/dnsweaver.env`. Replace the API addresses, token ID and test suffix. Tag the test guest `dns-test` and leave dry run enabled for the first start. The tag filter matches a prefix.

```ini
DNSWEAVER_PLATFORM=none
DNSWEAVER_SOURCES=proxmox
DNSWEAVER_DRY_RUN=true
DNSWEAVER_PROXMOX_URL=https://pve.example.test:8006
DNSWEAVER_PROXMOX_TOKEN_ID=dnsweaver@pve!dnsweaver
DNSWEAVER_PROXMOX_TOKEN_SECRET_FILE=/etc/dnsweaver/proxmox-token
# Uncomment if your Proxmox API uses a private CA.
# DNSWEAVER_PROXMOX_TLS_CA_FILE=/etc/dnsweaver/proxmox-ca.pem
DNSWEAVER_PROXMOX_TAG_FILTER=dns-test
DNSWEAVER_PROXMOX_DOMAIN_SUFFIX=lab.example.test

DNSWEAVER_INSTANCES=unifi
DNSWEAVER_UNIFI_TYPE=unifi
DNSWEAVER_UNIFI_URL=https://unifi.example.test
DNSWEAVER_UNIFI_API_KEY_FILE=/etc/dnsweaver/unifi-api-key
DNSWEAVER_UNIFI_SITE=default
DNSWEAVER_UNIFI_RECORD_TYPE=A
DNSWEAVER_UNIFI_TARGET=192.0.2.1
DNSWEAVER_UNIFI_DOMAINS=*.lab.example.test
DNSWEAVER_UNIFI_MODE=additive
# Keeps the IDs of the records dnsweaver creates. 4.0 adds no UniFi records without it.
DNSWEAVER_UNIFI_STATE_DIR=/var/lib/dnsweaver
```

UniFi requires a configured target even when the Proxmox source supplies the guest IP. `192.0.2.1` is only for the dry-run example. Choose a valid value for your instance before allowing writes, and verify the test guest resolves to its own address.

## Validate and start

Save this unit as `/etc/systemd/system/dnsweaver.service`:

```ini
[Unit]
Description=dnsweaver DNS reconciliation
Wants=network-online.target
After=network-online.target

[Service]
User=dnsweaver
Group=dnsweaver
EnvironmentFile=/etc/dnsweaver/dnsweaver.env
StateDirectory=dnsweaver
ExecStartPre=/usr/local/bin/dnsweaver --validate
ExecStart=/usr/local/bin/dnsweaver
Restart=on-failure
RestartSec=10s
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

Follow the journal through the first reconciliation. Press Ctrl-C to leave the journal, then run the health check.

```bash
systemctl daemon-reload
systemctl start dnsweaver
journalctl -fu dnsweaver
dnsweaver --healthcheck
```

The unit sets only `NoNewPrivileges`. Namespace-based hardening such as `ProtectSystem=` or `PrivateTmp=` can fail in an unprivileged container without nesting, and systemd then refuses to start the service with status `226/NAMESPACE`. Add those options only after testing them in your container.

The unit validates the configuration as the service user before starting. Validation checks local configuration. Use the first dry-run logs to verify discovery, provider connectivity and the planned records. Once that matches the test guest, set `DNSWEAVER_DRY_RUN=false`, restart the service and query your DNS server to confirm the record. Enable the service at boot with `systemctl enable dnsweaver` after that check passes.

## Upgrade or roll back

Before upgrading from 3.x to 4.0, read the [4.0 upgrade guide](../upgrading/4.0.md) and complete the steps for your providers. Verify and extract the new archive. Run `systemctl stop dnsweaver` and confirm the service has stopped before changing any files. Save the current unit and environment file. Keep the existing dnsweaver instance ID, including an unset ID, and retain any existing state files.

For the UniFi instance shown above, set `DNSWEAVER_UNIFI_STATE_DIR=/var/lib/dnsweaver` in `/etc/dnsweaver/dnsweaver.env` and add `StateDirectory=dnsweaver` to the unit's `[Service]` section. systemd creates the directory for the service account. If you already use a persistent state directory writable by that account, keep that path and its ledger. Without a state directory, 4.0 holds new UniFi workload records.

Set `DNSWEAVER_DRY_RUN=true` for the first start. Replace the executable while keeping a copy of the working version.

```bash
cp -p /usr/local/bin/dnsweaver /usr/local/bin/dnsweaver.previous
install -m 0755 dnsweaver /usr/local/bin/dnsweaver.new
mv -T /usr/local/bin/dnsweaver.new /usr/local/bin/dnsweaver
```

Run `systemctl daemon-reload` if you changed the unit, then start dnsweaver in dry-run mode. Check the journal, the health endpoint and the planned records. Verify separately that the service account can access and write to the configured state directory. Enable writes only after these checks pass.

Before rolling back from 4.0 to 3.x, follow the rollback checks in the [4.0 upgrade guide](../upgrading/4.0.md). Run `systemctl stop dnsweaver` and confirm the service has stopped before restoring any files. Restore the previous binary, unit and environment while keeping the state directory and its files. Set `DNSWEAVER_DRY_RUN=true` in the restored environment. Run `systemctl daemon-reload` if the unit changed, then start the older version. Verify discovery and ownership before allowing writes.
