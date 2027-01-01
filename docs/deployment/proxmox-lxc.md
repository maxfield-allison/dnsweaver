---
title: Proxmox VE LXC
description: Install dnsweaver as a standalone systemd service in an unprivileged Debian LXC on Proxmox VE
---

# Proxmox VE LXC

Run dnsweaver as a systemd service in an unprivileged Debian LXC. The service connects to the Proxmox API to discover guests and to your DNS provider to reconcile records. It needs neither a Docker socket nor access to the host filesystem.

## Install with the helper script

Run as root in the Proxmox node shell:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/maxfield-allison/dnsweaver/main/proxmox/ct/dnsweaver.sh)"
```

The script uses the [community-scripts](https://community-scripts.org) engine, with the same menus as the Proxmox VE Helper-Scripts. It loads the engine from a fixed commit of [community-scripts/core](https://github.com/community-scripts/core), not from its `main` branch, because the engine runs as root on the Proxmox host. A new engine version reaches installs only when the commit in `proxmox/ct/dnsweaver.sh` changes here. **Default** creates an unprivileged Debian 13 container with DHCP. **Advanced** lets you set the storage, bridge, VLAN, static IPv4, DNS, CPU, RAM and disk size. The engine asks once per Proxmox host whether to send anonymous install diagnostics to community-scripts and stores the answer in `/usr/local/community-scripts/diagnostics`.

Inside the container the script installs the latest release the same way as the manual steps below: it checks the archive against the release's `SHA256SUMS`, creates the `dnsweaver` user and the systemd unit, and writes a dry-run settings template.

- Binary: `/opt/dnsweaver/dnsweaver`, linked from `/usr/local/bin/dnsweaver`.
- Settings: `/etc/dnsweaver/dnsweaver.env`. Fill in a source and a DNS provider as described in [Configure discovery and DNS](#configure-discovery-and-dns), then run `systemctl enable --now dnsweaver`. The service is not enabled until you do.
- Updates: run `update` inside the container. When the service is enabled, the script first validates your settings with the new version as the `dnsweaver` user and keeps the installed version if validation fails. It keeps the replaced binary as `/opt/dnsweaver/dnsweaver.previous`. If the service was running, it restarts it and puts the previous binary back if the new version does not stay up for 10 seconds.
- Major versions: when a new major is out, `update` shows its upgrade guide and asks whether to stay on your major version, which is the default, or move to the new one. Without a terminal it stays, so a 3.x install keeps getting 3.x releases after 4.0.0 ships. `DNSWEAVER_MAJOR=4 update` moves without the menu.

### Move from 3.x to 4.x with the helper script

Read the [upgrade guide](../upgrading/4.0.md) first, because the script cannot check everything your providers need. When you choose 4.x, `update`:

1. Installs the newest 3.x release. This is the version that stays if a later step stops the move. The check needs 3.7.0 or later.
2. Runs `dnsweaver config check` on `/etc/dnsweaver/dnsweaver.env`. If 4.0 reads some values differently, it lists them and offers to rewrite them with `--write`, which saves a `.bak` copy first. It stops if you decline or if a value, such as a typo, needs your decision.
3. Stops if the running service logged that a Pi-hole instance uses v5 API mode, which 4.0 removes.
4. Asks you to confirm that you read the guide, unless you set `DNSWEAVER_MAJOR=4`.
5. Validates, installs and restarts as in any update.

Without a terminal the script does not rewrite settings: it lists them and stops. The check does not read a dnsweaver YAML file; step 5 validates it with the new version.

## Install manually

Run the commands as root inside the LXC. Open its console or run `pct enter <vmid>` from the Proxmox host.

### Install the release binary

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

### Configure discovery and DNS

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
```

UniFi requires a configured target even when the Proxmox source supplies the guest IP. `192.0.2.1` is only for the dry-run example. Choose a valid value for your instance before allowing writes, and verify the test guest resolves to its own address.

### Validate and start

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

For an upgrade, verify and extract the new archive, then replace the executable while keeping a copy of the working version. The rename keeps the running executable intact until the service restarts. The configuration stays in `/etc/dnsweaver`.

```bash
cp -p /usr/local/bin/dnsweaver /usr/local/bin/dnsweaver.previous
install -m 0755 dnsweaver /usr/local/bin/dnsweaver.new
mv -T /usr/local/bin/dnsweaver.new /usr/local/bin/dnsweaver
```

If the service was running, restart it and check the journal and health endpoint. If the new version fails, move `dnsweaver.previous` back over `/usr/local/bin/dnsweaver` and restart the service.
