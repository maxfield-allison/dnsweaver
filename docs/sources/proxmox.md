---
title: Proxmox VE Source
description: Automatic DNS A record creation for Proxmox VE virtual machines and LXC containers
icon: material/server
---

# Proxmox VE Source

By default, the Proxmox source discovers running VMs and LXC containers. In `guest-ip` mode it publishes A or AAAA records for their resolved addresses. In `instance` mode the matching provider supplies the record type and target. It polls the PVE API to discover workloads and resolves each resource's IP address, using the QEMU guest agent (VMs) or the LXC network configuration.

!!! tip "Run it without Docker"
    The Proxmox source needs only the PVE API. To run dnsweaver without a container runtime, install the standalone Linux binary in an LXC: see [Proxmox VE LXC](../deployment/proxmox-lxc.md).

## How It Works

```mermaid
flowchart LR
    A["PVE API<br/>/cluster/resources"] -->|"Poll interval"| B["List VMs / LXC"]
    B -->|"Filter: node / tag / state"| C["Resolve IP"]
    C -->|"QEMU guest agent (VM)<br/>or netN config / live interfaces (LXC)"| D["Hostname + IP"]
    D --> E["Proxmox Source"]
    E -->|"A / AAAA record"| F["Reconciler → DNS"]
```

1. **Lister** polls `/cluster/resources` and applies node, tag, and state filters
2. **IP resolver** calls the QEMU guest agent for VMs, or reads `netN` config and live interfaces for LXC containers
3. **Source** maps the VM name + configured domain suffix to a fully-qualified hostname
4. **Reconciler** creates or updates records via the matching DNS provider

## Configuration

### Environment Variables

| Variable | Required | Default | Description |
| :------- | :------- | :------ | :---------- |
| `DNSWEAVER_PROXMOX_URL` | **Yes** | — | PVE API base URL, e.g. `https://pve.example.com:8006` |
| `DNSWEAVER_PROXMOX_TOKEN_ID` | **Yes** | — | API token ID, e.g. `dnsweaver@pve!dnsweaver` |
| `DNSWEAVER_PROXMOX_TOKEN_SECRET` | **Yes** | — | API token secret (UUID). Supports `_FILE` suffix. |
| `DNSWEAVER_PROXMOX_TOKEN_SECRET_FILE` | Alt | — | Path to a file containing the token secret (Docker secrets) |
| `DNSWEAVER_PROXMOX_TLS_CA_FILE` | No | — | Path to PEM CA bundle that issued the PVE certificate (typical for homelab CAs). |
| `DNSWEAVER_PROXMOX_TLS_CERT_FILE` | No | — | Client certificate for mutual TLS against the PVE API (pair with `TLS_KEY_FILE`). |
| `DNSWEAVER_PROXMOX_TLS_KEY_FILE` | No | — | Client private key for mutual TLS. |
| `DNSWEAVER_PROXMOX_TLS_SERVER_NAME` | No | — | SNI / verification hostname override. |
| `DNSWEAVER_PROXMOX_TLS_MIN_VERSION` | No | `1.2` | Minimum TLS protocol version (`1.2` or `1.3`). |
| `DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY` | No | `false` | Skip PVE TLS certificate verification. Prefer `TLS_CA_FILE`. |
| `DNSWEAVER_PROXMOX_VERIFY_TLS` | No | `true` | **Deprecated** inverted-polarity alias. `TLS_SKIP_VERIFY` takes precedence when both are set. |
| `DNSWEAVER_PROXMOX_NODE_FILTER` | No | _(all nodes)_ | Restrict discovery to a single PVE node name |
| `DNSWEAVER_PROXMOX_TAG_FILTER` | No | _(all tags)_ | Only include resources with this tag (prefix match) |
| `DNSWEAVER_PROXMOX_HOSTNAME_TAG_PREFIX` | No | — | Optional tag prefix in the form `<prefix>+<hostname>` used to override the discovered hostname. The first matching tag wins if multiple tags share the prefix. |
| `DNSWEAVER_PROXMOX_INTERFACE_TAG_PREFIX` | No | — | Optional tag prefix in the form `<prefix>+<interface>` that selects a specific guest interface for IP resolution. A matching tag overrides the allow-list and can target an interface even if it is not otherwise allowed. |
| `DNSWEAVER_PROXMOX_ALLOWED_INTERFACES` | No | — | Comma-separated allow-list of guest interface prefixes to consider when resolving IPs (for example `eth,ens`). Prefix matching is used, so `eth` matches `eth0` and `eth1`. If no allow-listed or tagged interface yields a usable address for a requested family, dnsweaver falls back to the first usable address of that family on any interface instead of skipping the VM. |
| `DNSWEAVER_PROXMOX_STATE_FILTER` | No | `running` | PVE resource status filter (`running`, `stopped`, etc.), or `all` to accept any known status. See [By State](#by-state). |
| `DNSWEAVER_PROXMOX_IP_VERSION` | No | `ipv4` | Address families to resolve. `ipv4` emits A records, `ipv6` emits AAAA records, `dual` emits both for guests that have both. |
| `DNSWEAVER_PROXMOX_DOMAIN_SUFFIX` | No | — | Domain suffix appended to VM names, e.g. `home.example.com` |
| `DNSWEAVER_PROXMOX_TARGET_MODE` | No | `guest-ip` | Target resolution mode. `guest-ip` (default) emits an A or AAAA record per VM IP. `instance` defers record type and target to the matching provider instance — useful for pointing all VMs at a reverse proxy via CNAME. |

### Source Registration

Add `proxmox` to `DNSWEAVER_SOURCES`:

```bash
DNSWEAVER_SOURCES=proxmox
```

!!! tip "Auto-registration"
    When `DNSWEAVER_PROXMOX_URL` is set, the Proxmox source is **automatically registered**
    even if not listed in `DNSWEAVER_SOURCES`. You only need to list it explicitly if
    you want to control source ordering relative to other sources.

## Hostname Resolution

The source determines the DNS hostname for each workload using this logic. A hostname tag override (see below) takes precedence over these three rules; an override without a dot gets the domain suffix.

1. **VM name contains a dot** — used directly as an FQDN (e.g., `webserver.home.example.com`)
2. **Domain suffix configured** — appended to the VM name (e.g., `webserver` + `home.example.com` → `webserver.home.example.com`)
3. **Neither condition** — the workload is skipped; a debug log entry is emitted

When `DNSWEAVER_PROXMOX_HOSTNAME_TAG_PREFIX` is configured, the source uses the first
matching `<prefix>+<hostname>` tag it finds and ignores any later matches.

!!! note "Proxmox tag restrictions"
    Proxmox normalizes tag values, and stricter datacenter `tag-style` /
    `allowed-characters` settings may reject `.` or `+`. If you plan to use
    dotted FQDN overrides with `DNSWEAVER_PROXMOX_HOSTNAME_TAG_PREFIX`, ensure
    your PVE tag style allows those characters.

!!! warning "Domain suffix is strongly recommended"
    Without a domain suffix, a guest name produces a DNS record only if it
    already contains a dot. A hostname from a tag is then used as written,
    with or without a dot. Set `DNSWEAVER_PROXMOX_DOMAIN_SUFFIX` to ensure all
    workloads are registered.

## IP Address Resolution

IP resolution differs by resource type:

| Type | Method | Notes |
| :--- | :----- | :---- |
| **VM (QEMU)** | QEMU guest agent (`/agent/network-get-interfaces`), then the static cloud-init `ipconfigN` address if the agent is absent | Install and run `qemu-guest-agent` in the VM; a fixed `ipconfigN` address keeps the VM resolved while the agent is absent |
| **LXC container** | `netN` config fields, then the live interfaces API | Reads directly from the PVE API; no agent required |

A running VM whose guest agent is absent falls back to its static configuration (see [Running VMs without a working guest agent](#running-vms-without-a-working-guest-agent)). To resolve the live address, install and enable `qemu-guest-agent` inside the guest.

### Running VMs without a working guest agent

The guest agent is always asked first for a running VM, and an answer from it is used as it stands. If Proxmox reports that the agent is not running or not configured, dnsweaver reads the VM's `/nodes/{node}/qemu/{vmid}/config` and resolves the address from the cloud-init `ipconfigN` `ip=` entry (and `ip6=` when `IP_VERSION` wants IPv6) by the same rules as for a [stopped guest](#guests-that-are-not-running). It uses the static address only when that address covers every family `IP_VERSION` asks for: IPv4 for `ipv4`, IPv6 for `ipv6`, and both for `dual`. A static address that covers only some of them is ignored, because publishing it would remove the record for the missing family.

| Agent state | Static `ipconfigN` address | Result |
| :---------- | :------------------------- | :----- |
| Answers | Either | The agent's address; the config is not read |
| Not running or not configured | Covers every wanted family | The static address, with a debug log line |
| Not running or not configured | Missing, covers only some requested families, or the config request fails | dnsweaver leaves the VM's existing address records unchanged and creates no new records for its names. Other workloads can still publish, and normal orphan cleanup continues. |
| Fails for any other reason (for example a permission error or a timeout) | Either; the config is not read | The whole listing fails, so the reconciler keeps its previous records instead of deleting them |

For example, with `IP_VERSION=dual`, a VM with static IPv4 and DHCP for IPv6 has no complete static answer. While its agent is absent, both existing records stay in DNS. If dnsweaver has never been able to read an address for the VM, it creates no record for it. To publish or update a held VM, restore the agent or configure static addresses for every requested family and allow the token to read them. To stop managing the VM, filter it out. Its records then follow the usual orphan cleanup rules.

The static address comes from the VM's configuration. If the VM reports a different address when
the agent returns, dnsweaver uses the agent's address. As for a stopped guest, `ipconfigN` has no
interface name, so the interface preference and allow-list do not apply.

### Guests that are not running

A guest that is not running has no live address to query. With
`DNSWEAVER_PROXMOX_STATE_FILTER=all` (or `stopped`), dnsweaver resolves such a guest from
its static configuration only, with no guest-agent or live-interfaces call:

| Type | Source of the address |
| :--- | :-------------------- |
| **VM (QEMU)** | Cloud-init `ipconfigN` `ip=` (and `ip6=` when `IP_VERSION` wants IPv6), read from `/nodes/{node}/qemu/{vmid}/config` |
| **LXC container** | `netN` `ip=` / `ip6=`, as for a running container |

`dhcp`, `auto` and `manual` supply no static address for that family. dnsweaver skips a
stopped guest if none of the requested families has a usable static address.
`ipconfigN` has no interface name, so the interface
preference and allow-list do not apply to a stopped VM. The lowest-numbered entry with a
routable address wins. An HTTP 403 reading a stopped VM's config fails the listing, as does a
config-read error for an LXC container. Other stopped VM config-read failures, such as an API
timeout or server error, leave that VM's address records unchanged for this poll. Other workloads can
still publish, and normal orphan cleanup continues.

A guest with a static address keeps the same record when it stops and starts, provided the
address that the guest agent (or live interfaces) reports while running is the one in its
config. In `guest-ip` mode, a stopped guest with DHCP for IPv4 and a static IPv6 address
can still publish an AAAA record.

Templates are never published. Proxmox marks a VM or container template with `template` in
`/cluster/resources`, and dnsweaver skips it under every state filter, since a template is a
disk image to clone and not a guest.

!!! warning "Stopped guests that share a name add records"
    In `guest-ip` mode, dnsweaver publishes a stopped guest's address under its name. When
    a stopped guest has the same name as another guest, for example an old copy of a VM that
    was cloned or restored, each guest with a different address adds one more A or AAAA record
    at that hostname. The stopped copy's address then keeps answering until the copy is deleted,
    renamed or filtered out with `DNSWEAVER_PROXMOX_TAG_FILTER`. Under the default `running`
    filter the stopped copy is not listed, so it adds nothing.

### LXC containers

Containers are resolved in two steps:

1. **Container config** — every `netN` interface is read, not just `net0`, and any
   statically configured `ip=` / `ip6=` value is used.
2. **Live interfaces** — if the config yields no usable address for a wanted family,
   dnsweaver queries `/nodes/{node}/lxc/{vmid}/interfaces`, which inspects the running
   container's network namespace.

Step 2 is what makes **DHCP containers** resolvable: their config records `ip=dhcp`
with no address, so the live lookup is the only place the real address exists. The
same applies to `ip6=auto` under SLAAC.

!!! note "No extra privilege, no extra call when it isn't needed"
    The interfaces endpoint requires only `VM.Audit`, which the documented role
    already grants. It is queried only when the config comes up short, so
    statically addressed containers make exactly the same number of API calls
    as before.

!!! warning "The endpoint needs a running container"
    PVE resolves the container PID before reading its namespace, so a stopped
    container returns an empty result. On PVE releases that predate the endpoint,
    the lookup fails and dnsweaver falls back to config-derived addresses only,
    logging at debug level rather than failing the resource. Only that "not implemented" answer (HTTP 501) falls back; any other error from the live lookup fails the whole listing.

## Dual-Stack (IPv6)

By default the source resolves IPv4 only and emits A records. Set
`DNSWEAVER_PROXMOX_IP_VERSION` to change that:

| Value | Records emitted |
| :---- | :-------------- |
| `ipv4` *(default)* | `A` only |
| `ipv6` | `AAAA` only |
| `dual` | `A` and `AAAA` for guests that have both |

```bash
DNSWEAVER_PROXMOX_IP_VERSION=dual
```

In `dual` mode a guest with both families produces two records for the same
hostname, which is a legal pair that the reconciler allows to coexist. A guest
with only one family produces only that record.

Address family is determined by parsing each address, not by trusting the API's
family label — the QEMU guest agent reports `ipv4`/`ipv6` while the LXC
interfaces endpoint passes through the kernel's `inet`/`inet6`.

!!! note "Which addresses are eligible"
    Loopback, link-local (`fe80::/10`), unspecified, multicast, documentation
    (`2001:db8::/32`), and discard-prefix addresses are skipped, as are the IPv4 documentation, benchmarking and reserved ranges (for example `192.0.2.0/24`). IPv6 unique
    local addresses (`fc00::/7`) are kept, for the same reason RFC 1918 space is
    kept on the IPv4 side: they are what homelab guests actually use.

When interface selection is configured, dnsweaver resolves VM IPs in this order:

1. A matching interface tag from `DNSWEAVER_PROXMOX_INTERFACE_TAG_PREFIX` (if present)
2. The first interface whose name matches one of the prefixes in `DNSWEAVER_PROXMOX_ALLOWED_INTERFACES` (if configured)
3. The first usable address of each requested family on any interface, as a fallback

This keeps the behavior predictable for multi-interface VMs while still avoiding host-only adapters by default when you configure an allow-list.

## Target Mode

`DNSWEAVER_PROXMOX_TARGET_MODE` controls what the source emits for each discovered workload:

| Mode | Record Type | Target | Use Case |
| :--- | :---------- | :----- | :------- |
| `guest-ip` *(default)* | `A` or `AAAA` | VM's resolved IP | Direct DNS resolution to each VM/LXC |
| `instance` | _from instance_ | _from instance_ | Point all Proxmox-discovered hostnames at a reverse proxy |

In `instance` mode, the source emits the hostname only (no record-type or target hints).
The matching provider instance's `RECORD_TYPE` and `TARGET` drive the resulting record,
so a CNAME instance pointed at NPMplus / Traefik / Caddy will create CNAME records for
every Proxmox workload that matches its `DOMAINS` filter.

!!! note "IP is still required"
    A VM with no resolved IP is skipped in **both** modes — the IP existence acts as a
    liveness gate. Don't treat `instance` mode as a way to register records for
    powered-off VMs.

### Example: CNAME everything to a reverse proxy

```bash
DNSWEAVER_PLATFORM=none
DNSWEAVER_SOURCES=proxmox
DNSWEAVER_PROXMOX_URL=https://pve.home.example.com:8006
DNSWEAVER_PROXMOX_TOKEN_ID=dnsweaver@pve!dnsweaver
DNSWEAVER_PROXMOX_TOKEN_SECRET_FILE=/run/secrets/pve_token
DNSWEAVER_PROXMOX_DOMAIN_SUFFIX=home.example.com
DNSWEAVER_PROXMOX_TARGET_MODE=instance         # opt in

DNSWEAVER_INSTANCES=npmplus
DNSWEAVER_NPMPLUS_TYPE=technitium
DNSWEAVER_NPMPLUS_ZONE=home.example.com
DNSWEAVER_NPMPLUS_RECORD_TYPE=CNAME
DNSWEAVER_NPMPLUS_TARGET=npmplus.home.example.com   # all VMs point here
DNSWEAVER_NPMPLUS_DOMAINS=*.home.example.com
DNSWEAVER_NPMPLUS_URL=https://technitium.home.example.com
DNSWEAVER_NPMPLUS_TOKEN_FILE=/run/secrets/technitium_token
```

Every Proxmox VM/LXC matching `*.home.example.com` will get a CNAME pointing to
`npmplus.home.example.com` instead of an A record pointing at the guest's own IP.

## PVE API Token

Use a dedicated API token for discovery. `VM.Audit` covers guest inventory,
LXC configuration and LXC live interfaces. QEMU IP discovery through the guest
agent needs `VM.GuestAgent.Audit` on Proxmox VE 9. Proxmox VE 8 uses `VM.Monitor`
for that endpoint. If you only discover LXC containers, omit the QEMU privilege.

To create a dedicated role and token on **Proxmox VE 9**, run the following on a
PVE node. On **Proxmox VE 8**, substitute `VM.Monitor` for `VM.GuestAgent.Audit`.

```bash
# On any PVE node (or via Datacenter → Permissions → Roles in the web UI)
pveum role add DNSWeaver -privs "VM.Audit,VM.GuestAgent.Audit,Pool.Audit"
pveum user add dnsweaver@pve --comment "dnsweaver discovery"
pveum aclmod / -user dnsweaver@pve -role DNSWeaver
pveum user token add dnsweaver@pve dnsweaver --privsep=0
```

| Privilege | Why it is required |
| :-------- | :----------------- |
| `VM.Audit` | List VMs and LXC containers via `/cluster/resources`, read LXC config, query LXC live interfaces (`/lxc/{vmid}/interfaces`), and read the QEMU config of stopped VMs when `STATE_FILTER` includes them and of running VMs whose guest agent is absent |
| `VM.GuestAgent.Audit` (PVE 9) or `VM.Monitor` (PVE 8) | Query the QEMU guest agent (`/agent/network-get-interfaces`) for VM IPs |
| `Pool.Audit` | Required for `/cluster/resources` to enumerate pool-scoped resources and report each resource's pool |

The token ID format is `<user>@<realm>!<tokenname>`, for example:
`dnsweaver@pve!dnsweaver`

!!! note "Privilege separation"
    `--privsep=0` propagates the user's role to the token directly. If you set
    `--privsep=1`, you must also explicitly grant the role to the token itself
    via `pveum aclmod / -token 'dnsweaver@pve!dnsweaver' -role DNSWeaver` —
    otherwise the token will have no permissions.

!!! tip "Verify the token"
    Confirm the token has the expected privileges:

    ```bash
    pveum user token permissions dnsweaver@pve dnsweaver --path /
    # On PVE 9 expect Pool.Audit, VM.Audit, and VM.GuestAgent.Audit
    # On PVE 8 expect Pool.Audit, VM.Audit, and VM.Monitor
    ```

## Workload Labels

The Proxmox source exposes PVE tags as workload labels with the prefix `proxmox.tag/`.
For example, a VM tagged `web` will have the label `proxmox.tag/web=true`.

It also exposes the PVE **resource pool** as `proxmox.pool/<pool>=true`, and as the
`pool` workload metadata key. A VM in the `tenant-alice` pool gets
`proxmox.pool/tenant-alice=true`. Guests without a pool have neither the label
nor the metadata key.

No setting filters or routes on these labels. Use `DNSWEAVER_PROXMOX_TAG_FILTER` to
filter guests by tag.

## Example: Docker Compose

```yaml
services:
  dnsweaver:
    image: ghcr.io/maxfield-allison/dnsweaver:v3
    environment:
      DNSWEAVER_PLATFORM: none
      DNSWEAVER_SOURCES: proxmox
      DNSWEAVER_PROXMOX_TARGET_MODE: instance
      DNSWEAVER_PROXMOX_URL: https://pve.home.example.com:8006
      DNSWEAVER_PROXMOX_TOKEN_ID: dnsweaver@pve!dnsweaver
      DNSWEAVER_PROXMOX_TOKEN_SECRET_FILE: /run/secrets/pve_token
      # Trust the internal CA that issued the PVE certificate.
      DNSWEAVER_PROXMOX_TLS_CA_FILE: /run/secrets/internal_ca
      DNSWEAVER_PROXMOX_DOMAIN_SUFFIX: home.example.com
      DNSWEAVER_PROXMOX_TAG_FILTER: dnsweaver
      DNSWEAVER_INSTANCES: npmplus
      DNSWEAVER_NPMPLUS_TYPE: technitium
      DNSWEAVER_NPMPLUS_ZONE: home.example.com
      DNSWEAVER_NPMPLUS_URL: https://technitium.home.example.com
      DNSWEAVER_NPMPLUS_TOKEN_FILE: /run/secrets/technitium_token
      DNSWEAVER_NPMPLUS_DOMAINS: "*.home.example.com"
      DNSWEAVER_NPMPLUS_RECORD_TYPE: CNAME
      DNSWEAVER_NPMPLUS_TARGET: npmplus.home.example.com
    secrets:
      - pve_token
      - internal_ca
      - technitium_token

secrets:
  technitium_token:
    file: ./secrets/technitium_token.txt
  internal_ca:
    file: ./secrets/internal_ca.pem
  pve_token:
    file: ./secrets/pve_token.txt
```

## Example: Kubernetes Secret

Add the following Secret and pod template settings to an existing dnsweaver Deployment with a configured DNS provider. These settings are for a dedicated Proxmox deployment without Docker or Kubernetes discovery.

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: dnsweaver-proxmox
  namespace: dnsweaver
type: Opaque
stringData:
  token-secret: "<your-token-secret>"
  internal_ca.pem: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: dnsweaver
  namespace: dnsweaver
spec:
  template:
    spec:
      containers:
        - name: dnsweaver
          env:
            - name: DNSWEAVER_PLATFORM
              value: none
            - name: DNSWEAVER_SOURCES
              value: proxmox
            - name: DNSWEAVER_PROXMOX_URL
              value: https://pve.home.example.com:8006
            - name: DNSWEAVER_PROXMOX_TOKEN_ID
              value: dnsweaver@pve!dnsweaver
            - name: DNSWEAVER_PROXMOX_TOKEN_SECRET
              valueFrom:
                secretKeyRef:
                  name: dnsweaver-proxmox
                  key: token-secret
            - name: DNSWEAVER_PROXMOX_TLS_CA_FILE
              value: /etc/dnsweaver/tls/internal_ca.pem
            - name: DNSWEAVER_PROXMOX_DOMAIN_SUFFIX
              value: home.example.com
          volumeMounts:
            - name: proxmox-ca
              mountPath: /etc/dnsweaver/tls
              readOnly: true
      volumes:
        - name: proxmox-ca
          secret:
            secretName: dnsweaver-proxmox
            items:
              - key: internal_ca.pem
                path: internal_ca.pem
```

## Filtering Workloads

### By Node

Only include resources from a specific PVE node:

```bash
DNSWEAVER_PROXMOX_NODE_FILTER=node1
```

### By Tag

Only include resources that have a specific tag (prefix match):

```bash
# Include only resources tagged with "dnsweaver" (or any tag starting with "dnsweaver")
DNSWEAVER_PROXMOX_TAG_FILTER=dnsweaver
```

Tag resources in PVE under `Options → Tags` in the web UI, or via the API:

```bash
pvesh set /nodes/node1/qemu/100/config --tags dnsweaver
```

### By State

Only include resources in a specific state (default: `running`):

```bash
DNSWEAVER_PROXMOX_STATE_FILTER=running
```

Set `all` to include stopped guests in discovery. dnsweaver skips templates and stopped guests without a usable static address. Stopped guests resolve from
static configuration only; see [Guests that are not running](#guests-that-are-not-running).

```bash
DNSWEAVER_PROXMOX_STATE_FILTER=all
```

Only environment variables configure the Proxmox source; there is no YAML file setting.

## Troubleshooting

### Guest inventory is incomplete

If an in-scope guest has an `unknown` or blank runtime status, or a guest row
has no node, dnsweaver skips that reconciliation cycle. Existing records stay
in DNS, and all configured sources in the same dnsweaver instance pause DNS
creates, updates, and cleanup for that cycle.

Check the guest ID and node reported in the log, then check the guest's status
in Proxmox. `DNSWEAVER_PROXMOX_NODE_FILTER` excludes guests on other nodes when
their node is known. The state and tag filters apply after dnsweaver checks
inventory completeness.

### VM has no resolved IP

- Ensure `qemu-guest-agent` is installed and running inside the VM
- Check with: `pvesh get /nodes/<node>/qemu/<vmid>/agent/network-get-interfaces`
- If the agent is absent, check that dnsweaver can read a static cloud-init address for each requested family. [An incomplete fallback holds the VM's names](#running-vms-without-a-working-guest-agent), and the log shows `proxmox guest addresses unavailable; keeping its existing records` for it.

### LXC container has no resolved IP

- Confirm the container is running — the live interfaces lookup reads the
  container's network namespace and returns nothing for a stopped container
- Check what PVE reports: `pvesh get /nodes/<node>/lxc/<vmid>/interfaces`
- If that command errors with "no such resource", your PVE release predates the
  endpoint; only statically configured (`ip=<address>/prefix`) containers can be
  resolved, and DHCP containers will be skipped
- If the container's only address is link-local or in a filtered range, it is
  skipped by design — see [Dual-Stack](#dual-stack-ipv6)

### TLS certificate errors

If the PVE API uses a certificate from a private/internal CA (typical in
homelabs), provide the CA bundle so the chain validates normally:

```bash
DNSWEAVER_PROXMOX_TLS_CA_FILE=/run/secrets/internal_ca.pem
```

For mutual-TLS environments (PVE in front of an mTLS proxy):

```bash
DNSWEAVER_PROXMOX_TLS_CA_FILE=/run/secrets/internal_ca.pem
DNSWEAVER_PROXMOX_TLS_CERT_FILE=/run/secrets/dnsweaver.crt
DNSWEAVER_PROXMOX_TLS_KEY_FILE=/run/secrets/dnsweaver.key
```

!!! warning "Mounted certs must be readable by uid/gid 1000"
    The container drops privileges to the unprivileged `dnsweaver` user, so a
    client key mounted `root:root 0600` yields `permission denied`. See
    [TLS Certificate File Permissions](../configuration/environment.md#tls-certificate-file-permissions).

As a last resort for self-signed certificates that cannot be provided as a CA
bundle, you can disable verification entirely — this removes MITM protection
and is **not recommended for production**:

```bash
DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY=true
```

The legacy `DNSWEAVER_PROXMOX_VERIFY_TLS` variable (note inverted polarity)
still works but emits a deprecation warning and will be removed in a future major release.

### No records created

1. Verify `DNSWEAVER_PROXMOX_URL` is reachable from dnsweaver
2. Check the token's effective privileges against the [requirements for your PVE version](#pve-api-token):
   `pveum user token permissions dnsweaver@pve dnsweaver --path /`
3. Check that VMs are in the `running` state (or adjust `DNSWEAVER_PROXMOX_STATE_FILTER`; stopped guests also need a static IP in their config)
4. Confirm `DNSWEAVER_PROXMOX_DOMAIN_SUFFIX` is set if VM names are not already FQDNs
5. Enable debug logging: `DNSWEAVER_LOG_LEVEL=debug`

### No records, and the listing fails with 403

If the guest-agent request returns 403, the whole Proxmox listing fails and dnsweaver skips that reconciliation for every platform. Check the token's role. Reading VM addresses requires `VM.GuestAgent.Audit` on PVE 9 or `VM.Monitor` on PVE 8. See [PVE API Token](#pve-api-token) for the role and verification command.
