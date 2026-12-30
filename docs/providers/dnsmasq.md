---
title: dnsmasq DNS Provider
description: Automatically manage dnsmasq A and CNAME records from Docker and Kubernetes with dnsweaver through file-based configuration.
---

# dnsmasq

dnsmasq is a lightweight DNS/DHCP server commonly used in routers and containers. dnsweaver manages dnsmasq through configuration files.

## Requirements

- Write access to dnsmasq's configuration directory
- A repeatable activation command that you have confirmed makes the serving process read changed configuration files. See [Reloading dnsmasq](#reloading-dnsmasq).
- A regular managed file, not a symlink. Writes create a temporary file in the same directory and replace the managed file atomically, so mount the directory rather than a single file and allow file creation and rename there.
- For SSH mode, an SFTP server with the OpenSSH `posix-rename@openssh.com` extension. Updates fail when this extension is unavailable; dnsweaver does not fall back to a non-atomic remote overwrite.
- For SSH mode, the `flock` command on the remote host (util-linux or BusyBox). dnsweaver locks the file before reading it for an update. Losing the connection ends the update. A later attempt takes a new lock and reads the file again.
- A directory on the same host as every process that writes the file. The lock is a `flock` on a `.lock` file beside the managed file, so it protects writers that share a host or a bind mount. It does not protect a directory on NFS from writers on other machines.

## Basic Configuration

The examples use `/usr/local/sbin/apply-dnsmasq-config` as a placeholder for an operator-supplied executable. Replace it with a command you have tested on the host that runs it. dnsweaver does not install this executable.

```yaml
environment:
  - DNSWEAVER_INSTANCES=dnsmasq

  - DNSWEAVER_DNSMASQ_TYPE=dnsmasq
  - DNSWEAVER_DNSMASQ_CONFIG_DIR=/etc/dnsmasq.d
  - DNSWEAVER_DNSMASQ_RELOAD_COMMAND=/usr/local/sbin/apply-dnsmasq-config
  - DNSWEAVER_DNSMASQ_RECORD_TYPE=A
  - DNSWEAVER_DNSMASQ_TARGET=192.0.2.100
  - DNSWEAVER_DNSMASQ_DOMAINS=*.home.example.com
volumes:
  - /path/to/dnsmasq.d:/etc/dnsmasq.d
```

## Configuration Reference

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `TYPE` | Yes | - | Must be `dnsmasq` |
| `CONFIG_DIR` | No | `/etc/dnsmasq.d` | Path to dnsmasq config directory |
| `CONFIG_FILE` | No | `dnsweaver-<instance ID>.conf` | Filename for managed records. With no `DNSWEAVER_INSTANCE_ID` the default is `dnsweaver-default.conf`. |
| `RELOAD_COMMAND` | For writes | - | Operator-supplied command that makes the serving process read the managed file. Omit it or leave it blank to hold writes. |
| `ZONE` | No | - | DNS zone for record filtering |
| `TTL` | No | `300` | Record TTL in seconds. It is tracked but not written to the file. |
| `RECORD_TYPE` | No | `A` | `A` or `CNAME` |
| `TARGET` | Yes, unless `TARGET_MODE` is set | - | Record value |
| `DOMAINS` | Yes, or `DOMAINS_REGEX` | - | Glob patterns to match |
| `EXCLUDE_DOMAINS` | No | - | Patterns to exclude |

### SSH Configuration

When managing a remote dnsmasq instance, add these variables to enable SSH mode:

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `SSH_HOST` | Yes* | - | SSH server hostname or IP |
| `SSH_PORT` | No | `22` | SSH server port |
| `SSH_USER` | Yes* | - | SSH username |
| `SSH_KEY_FILE` | No† | - | Path to SSH private key file |
| `SSH_PASSWORD` | No† | - | SSH password |
| `SSH_KNOWN_HOSTS_FILE` | Yes‡ | - | Path to an OpenSSH `known_hosts` file used to verify the server's host key |
| `SSH_STRICT_HOST_KEY_CHECKING` | No | `true` | Require a known-hosts file. With `false`, SSH can connect without verification if no file is supplied (**insecure**). |

\* Required when SSH mode is enabled (`SSH_HOST`, `SSH_USER`, `SSH_KEY_FILE` or `SSH_PASSWORD` is set).

† At least one authentication method is required: `SSH_KEY_FILE` or `SSH_PASSWORD`. Key-based authentication is strongly recommended.

‡ Required when `SSH_STRICT_HOST_KEY_CHECKING` is `true` (the default). Either provide a `known_hosts` file, or explicitly set `SSH_STRICT_HOST_KEY_CHECKING=false` to opt out of verification.

Set `SSH_KEY_FILE` and `SSH_KNOWN_HOSTS_FILE` directly to the paths of the mounted private key and known-hosts files. `SSH_PASSWORD_FILE` reads the password from a mounted [secret](../configuration/secrets.md).

## How It Works

For instance `prod-01`, the default file in `/etc/dnsmasq.d` is `dnsweaver-prod-01.conf`. Its first line identifies the owner.

```
# dnsweaver-owner=v1 instance=prod-01
# Managed by dnsweaver - DO NOT EDIT MANUALLY
address=/app.home.example.com/192.0.2.100
address=/web.home.example.com/192.0.2.100
cname=alias.home.example.com,target.home.example.com
```

Every write takes a lock first (a `flock` on `dnsweaver-prod-01.conf.lock` beside the file) and replaces the file atomically, so two dnsweaver processes that write the same file cannot lose each other's records.

## Ownership and Managed Mode

dnsmasq has no TXT records, so dnsweaver cannot store ownership markers (`_dnsweaver.*`) for this
provider. It gets ownership from the file instead. The managed file is a container only one
dnsweaver instance writes, so every line in it is that instance's own, and dnsweaver reads the file
back after a restart to know which records it owns. A record removed from the declared set
disappears from the file on the next cycle, with no `DNSWEAVER_ADOPT_EXISTING` step.

dnsweaver treats a file as its own only while the first line names its instance. It lists nothing
from, and writes nothing to, a file where that line:

- names another instance,
- is missing, as in a file dnsweaver 3.x or you wrote by hand, or
- was edited.

The log says which of these it found and which file. dnsweaver keeps retrying and keeps that file
as it is. To resolve it, give each instance its own `CONFIG_FILE` (or a distinct
`DNSWEAVER_INSTANCE_ID`), or move the old file aside after you have reviewed it.

!!! warning "Upgrading from 3.x: the old shared file is left alone"
    dnsweaver 3.x wrote `dnsweaver.conf` with no owner line. In 4.0 the default file is
    `dnsweaver-<instance ID>.conf`. The old file stays in place. Its entries can keep serving stale
    addresses. A duplicate CNAME can prevent dnsmasq from starting even when both targets match.

    Before adding a CNAME, 4.0 checks the alias against the managed file and the old default
    `dnsweaver.conf` in the same directory. If the alias is already in the old file, the write
    fails and the old file stays untouched. This check cannot find every conflict in other files
    or repair duplicates that already exist.

    Stop the old writer and back up the configuration before upgrading. Rehearse the change on a
    copy. Check all included files for overlapping names, including custom filenames. Keep manual
    records and make sure each alias appears only once. Validate the complete configuration with
    `dnsmasq --test` using the same configuration arguments as the service, then check the served
    answers on a disposable instance. If validation fails, keep the working 3.x configuration.
    Do not point 4.0 at an unmarked 3.x file. It refuses to write that file.

See [Operational Modes](../configuration/modes.md) for details.

## Record Types

### A Records

```yaml
- DNSWEAVER_DNSMASQ_RECORD_TYPE=A
- DNSWEAVER_DNSMASQ_TARGET=192.0.2.100
```

Produces:
```
address=/hostname.example.com/192.0.2.100
```

### CNAME Records

```yaml
- DNSWEAVER_DNSMASQ_RECORD_TYPE=CNAME
- DNSWEAVER_DNSMASQ_TARGET=proxy.example.com
```

Produces:
```
cname=hostname.example.com,proxy.example.com
```

When the target changes, dnsweaver checks the exact old alias in the file owned by this instance.
After complete discovery, it locks the file, checks the owner and old target again, replaces the
directive in one rename, and reads back the result. Other directives stay in place. This also
works in additive mode because it requires no delete. A changed owner, an ambiguous alias or a
conflicting address stops the update.

Dry run shows the proposed change from discovery. It does not take the write lock or check the
old shared file for conflicts. Check the included files before enabling writes. If the connection
drops during a rename or readback, inspect both the file and the served answer before retrying.

## Reloading dnsmasq

dnsweaver writes `address=` and `cname=` directives into a configuration file. **SIGHUP does not make dnsmasq reread that file.** The [dnsmasq manual](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html) explains which inputs the signal reloads. Watching a directory of hosts files does not activate these configuration directives either.

Set `RELOAD_COMMAND` to a repeatable command you have confirmed works with your service. For example, `systemctl reload dnsmasq` can exit successfully while the old answer remains in use. A deployment that needs a service restart should validate its full configuration first and account for the DNS interruption.

1. Verify that dnsmasq includes the managed file. Include only the intended configuration files, excluding lock files.
2. Use a test name and run the configured activation command against a disposable instance. Local mode runs the command in the dnsweaver process environment. SSH mode runs it on the remote host.
3. Query the serving instance directly after adding and after removing the name. Confirm an unrelated answer stays intact. A successful file write alone does not prove that clients can resolve the new name.

dnsweaver runs the command after each managed file change. If activation fails, dnsweaver reports the failure, holds further writes and retries the command on a complete writable reconciliation, even when there are no record changes. Dry runs and partial reconciliations leave pending activation alone. After dnsweaver restarts, the first complete writable reconciliation also tries to activate an existing managed file. Check the served answer directly to verify that clients will receive it.

After an interrupted write or readback, the running dnsweaver process holds later writes until a complete writable reconciliation verifies the file. If the file still matches its earlier contents, dnsweaver can resume writes. If the file matches the attempted change, dnsweaver retries activation. If neither matches, inspect the file and the served answer before intervening.

## SSH Remote Management

dnsweaver can manage dnsmasq instances running on remote hosts via SSH. When SSH mode is enabled, dnsweaver uses SFTP to write configuration files and SSH exec to run reload commands on the remote system — no shared volumes or local mounts required.

### When to Use SSH Mode

| Scenario | SSH Mode? | Notes |
|----------|-----------|-------|
| dnsmasq in a sidecar/shared Docker volume | No | Use volume mounts |
| dnsmasq on a remote server or VM | **Yes** | SSH manages files remotely |
| dnsmasq on a router (OpenWrt, DD-WRT) | **If supported** | Requires SFTP with the POSIX rename extension; SSH shell access alone is insufficient |
| dnsmasq in a different Docker host | **Yes** | No shared filesystem |

### Basic SSH Configuration

```yaml
environment:
  - DNSWEAVER_INSTANCES=router

  - DNSWEAVER_ROUTER_TYPE=dnsmasq
  - DNSWEAVER_ROUTER_CONFIG_DIR=/tmp/dnsmasq.d
  - DNSWEAVER_ROUTER_RECORD_TYPE=A
  - DNSWEAVER_ROUTER_TARGET=192.0.2.100
  - DNSWEAVER_ROUTER_DOMAINS=*.home.example.com
  - DNSWEAVER_ROUTER_RELOAD_COMMAND=/usr/local/sbin/apply-dnsmasq-config

  # SSH connection
  - DNSWEAVER_ROUTER_SSH_HOST=192.168.1.1
  - DNSWEAVER_ROUTER_SSH_PORT=22
  - DNSWEAVER_ROUTER_SSH_USER=root
  - DNSWEAVER_ROUTER_SSH_KEY_FILE=/run/secrets/router_ssh_key
  - DNSWEAVER_ROUTER_SSH_KNOWN_HOSTS_FILE=/ssh/known_hosts
```

!!! note
    When SSH mode is enabled, `CONFIG_DIR` refers to a path **on the remote host**, not inside the dnsweaver container. `RELOAD_COMMAND` also executes on the remote host via SSH exec.

### Authentication Methods

SSH supports two authentication methods, in order of preference:

#### 1. Key File (Recommended)

Mount a private key file into the container:

```yaml
environment:
  - DNSWEAVER_ROUTER_SSH_KEY_FILE=/ssh/id_ed25519
volumes:
  - ./ssh_keys/router_key:/ssh/id_ed25519:ro
```

Or use Docker secrets:

```yaml
environment:
  - DNSWEAVER_ROUTER_SSH_KEY_FILE=/run/secrets/router_ssh_key
secrets:
  - router_ssh_key
```

#### 2. Password Authentication

Use password auth as a fallback (not recommended for production):

```yaml
environment:
  - DNSWEAVER_ROUTER_SSH_PASSWORD_FILE=/run/secrets/router_password
secrets:
  - router_password
```

### Host Key Verification

dnsweaver verifies the remote host key against a `known_hosts` file by default, protecting SSH sessions against man-in-the-middle attacks. `SSH_STRICT_HOST_KEY_CHECKING` defaults to `true`, so a `known_hosts` file is required whenever SSH mode is enabled.

Generate a `known_hosts` entry from a host you trust and mount it into the container:

```yaml
environment:
  - DNSWEAVER_ROUTER_SSH_KNOWN_HOSTS_FILE=/ssh/known_hosts
volumes:
  - ./ssh_keys/known_hosts:/ssh/known_hosts:ro
```

Populate the file with `ssh-keyscan` (verify the fingerprint out-of-band before trusting it):

```bash
ssh-keyscan -t ed25519 192.168.1.1 >> ./ssh_keys/known_hosts
```

You can mount the known-hosts file as a Docker secret and point `SSH_KNOWN_HOSTS_FILE` at it:

```yaml
environment:
  - DNSWEAVER_ROUTER_SSH_KNOWN_HOSTS_FILE=/run/secrets/router_known_hosts
secrets:
  - router_known_hosts
```

If the remote host key changes (rotation, reinstall, or an actual MITM), the connection fails fast at startup with a clear error rather than silently trusting the new key. Update the `known_hosts` file once you have confirmed the new key is legitimate.

!!! warning "Disabling verification"
    SSH verifies the host key whenever you supply a known-hosts file. Setting `SSH_STRICT_HOST_KEY_CHECKING=false` without a file allows unverified connections. dnsweaver logs a warning when it skips verification.

### Docker Compose with SSH

Set `DNSWEAVER_IMAGE` to the exact 4.0 image you are testing. Install and test the activation command on the router first.

```yaml
services:
  dnsweaver:
    image: ${DNSWEAVER_IMAGE:?Set DNSWEAVER_IMAGE}
    environment:
      - DNSWEAVER_INSTANCES=router
      - DNSWEAVER_ROUTER_TYPE=dnsmasq
      - DNSWEAVER_ROUTER_CONFIG_DIR=/tmp/dnsmasq.d
      - DNSWEAVER_INSTANCE_ID=router
      - DNSWEAVER_ROUTER_RECORD_TYPE=A
      - DNSWEAVER_ROUTER_TARGET=192.0.2.100
      - DNSWEAVER_ROUTER_DOMAINS=*.home.example.com
      - DNSWEAVER_ROUTER_RELOAD_COMMAND=/usr/local/sbin/apply-dnsmasq-config
      - DNSWEAVER_ROUTER_SSH_HOST=192.168.1.1
      - DNSWEAVER_ROUTER_SSH_USER=root
      - DNSWEAVER_ROUTER_SSH_KEY_FILE=/run/secrets/router_ssh_key
      - DNSWEAVER_ROUTER_SSH_KNOWN_HOSTS_FILE=/ssh/known_hosts
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./ssh_keys/known_hosts:/ssh/known_hosts:ro
    secrets:
      - router_ssh_key

secrets:
  router_ssh_key:
    file: ./ssh_keys/router_id_ed25519
```

## Docker Deployment

This fragment shows shared storage only. Set both image variables to the versions you are testing. A shared volume alone cannot tell the other container to read the file. Supply and test an [activation command](#reloading-dnsmasq) before enabling writes.

```yaml
services:
  dnsweaver:
    image: ${DNSWEAVER_IMAGE:?Set DNSWEAVER_IMAGE}
    environment:
      - DNSWEAVER_DNSMASQ_CONFIG_DIR=/etc/dnsmasq.d
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - dnsmasq_config:/etc/dnsmasq.d

  dnsmasq:
    image: ${DNSMASQ_IMAGE:?Set DNSMASQ_IMAGE}
    volumes:
      - dnsmasq_config:/etc/dnsmasq.d
    ports:
      - "53:53/udp"

volumes:
  dnsmasq_config:
```

## Router Integration

For routers running dnsmasq (OpenWrt, DD-WRT, etc.), SSH mode is an option when the router's SFTP server meets the [requirements](#requirements). Check its SFTP capabilities before relying on this deployment path.

### SSH Mode

Use SSH to manage the router's dnsmasq configuration directly:

```yaml
environment:
  - DNSWEAVER_ROUTER_TYPE=dnsmasq
  - DNSWEAVER_ROUTER_CONFIG_DIR=/tmp/dnsmasq.d
  - DNSWEAVER_ROUTER_RELOAD_COMMAND=/usr/local/sbin/apply-dnsmasq-config
  - DNSWEAVER_ROUTER_SSH_HOST=192.168.1.1
  - DNSWEAVER_ROUTER_SSH_USER=root
  - DNSWEAVER_ROUTER_SSH_KEY_FILE=/ssh/router_key
  - DNSWEAVER_ROUTER_SSH_KNOWN_HOSTS_FILE=/ssh/known_hosts
```

See [SSH Remote Management](#ssh-remote-management) for complete configuration details including authentication and secrets.

### Volume mounts

Use a local directory or bind mount when all writers run on one host. For a router on a separate host, use SSH so that locking and activation happen on the router. A network share with writers on different hosts falls outside the [locking requirements](#requirements).

## Troubleshooting

### Records Not Updating

Check the configured managed file. The examples below use the default filename for an unset instance ID.

```bash
cat /etc/dnsmasq.d/dnsweaver-default.conf
```

For SSH mode, check on the **remote host**:

```bash
ssh root@192.168.1.1 "cat /tmp/dnsmasq.d/dnsweaver-default.conf"
```

### Reload Not Working

If the file has the correct entry but a direct query still returns the old answer, follow [Reloading dnsmasq](#reloading-dnsmasq). Check the activation command on the system that actually runs it. Local mode executes a program and its arguments directly. Shell expansion and pipelines require a separate operator-supplied script.

### Permission Denied

Ensure dnsweaver can write to the config directory:

```bash
docker exec -u dnsweaver dnsweaver touch /etc/dnsmasq.d/test.conf
```

For SSH mode, ensure the SSH user has write access to `CONFIG_DIR` on the remote host.

### SSH Connection Refused

Verify SSH connectivity from the dnsweaver container:

- Check that `SSH_HOST` and `SSH_PORT` are correct
- Ensure the SSH service is running on the remote host
- Verify firewall rules allow the connection
- Check logs for authentication errors (wrong key, wrong user)

### SSH Authentication Failed

- **Key file:** Verify the key file is mounted correctly and readable (`chmod 600`)
- **Password:** Confirm the remote host allows password authentication

### Host Key Verification Failed

By default dnsweaver verifies the remote host key against `SSH_KNOWN_HOSTS_FILE`.
A startup error here means one of the following:

- **No `known_hosts` file provided.** Strict checking is on by default. Provide
  `SSH_KNOWN_HOSTS_FILE`, or set `SSH_STRICT_HOST_KEY_CHECKING=false` to opt out
  (insecure).
- **Host key not found in the file.** Add it with
  `ssh-keyscan -t ed25519 <host> >> known_hosts` after confirming the fingerprint
  out-of-band.
- **Host key mismatch.** The remote key changed (rotation, reinstall) or the
  connection is being intercepted. Confirm the new key is legitimate, then update
  the `known_hosts` entry.

### SSH Timeout

If SSH connections are timing out, verify that the remote host is reachable and the SSH service is running. Check firewall rules and network connectivity.
