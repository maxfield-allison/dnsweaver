# Secrets Management

dnsweaver supports file-backed provider credentials across Docker and Kubernetes. Settings with `_FILE` support can read values from Docker secrets, Kubernetes secret volume mounts or other mounted files. The supported credential settings are listed below; `_FILE` is not a general override for every environment variable.

## How It Works

The `_FILE` suffix pattern works identically on Docker and Kubernetes — dnsweaver reads the file contents at startup and uses them as the variable value.

For settings that support `_FILE`, a configured file takes precedence over the direct environment value and YAML configuration. If that file cannot be read, configuration loading fails; dnsweaver does not reuse an older credential or fall back to the direct value. An empty file is an explicit empty value and is subject to the setting's normal validation.

Instead of passing a secret directly:

```yaml
environment:
  - DNSWEAVER_INTERNAL_DNS_TOKEN=my-secret-token  # ❌ Exposed in environment
```

Use the `_FILE` suffix to read from a secrets file:

```yaml
environment:
  - DNSWEAVER_INTERNAL_DNS_TOKEN_FILE=/run/secrets/dns_token  # ✅ Secure
secrets:
  - dns_token
```

## Docker Compose Example

```yaml
services:
  dnsweaver:
    image: maxamill/dnsweaver:v3
    environment:
      - DNSWEAVER_INSTANCES=internal-dns,cloudflare

      # Technitium with secret
      - DNSWEAVER_INTERNAL_DNS_TYPE=technitium
      - DNSWEAVER_INTERNAL_DNS_URL=http://dns:5380
      - DNSWEAVER_INTERNAL_DNS_TOKEN_FILE=/run/secrets/technitium_token
      - DNSWEAVER_INTERNAL_DNS_ZONE=home.example.com
      - DNSWEAVER_INTERNAL_DNS_RECORD_TYPE=A
      - DNSWEAVER_INTERNAL_DNS_TARGET=192.0.2.100
      - DNSWEAVER_INTERNAL_DNS_DOMAINS=*.home.example.com

      # Cloudflare with secret
      - DNSWEAVER_CLOUDFLARE_TYPE=cloudflare
      - DNSWEAVER_CLOUDFLARE_TOKEN_FILE=/run/secrets/cloudflare_token
      - DNSWEAVER_CLOUDFLARE_ZONE=example.com
      - DNSWEAVER_CLOUDFLARE_RECORD_TYPE=CNAME
      - DNSWEAVER_CLOUDFLARE_TARGET=proxy.example.com
      - DNSWEAVER_CLOUDFLARE_DOMAINS=*.example.com
      # Without this, the internal names are published in Cloudflare too
      - DNSWEAVER_CLOUDFLARE_EXCLUDE_DOMAINS=home.example.com,*.home.example.com
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    secrets:
      - technitium_token
      - cloudflare_token

secrets:
  technitium_token:
    file: ./secrets/technitium_token
  cloudflare_token:
    file: ./secrets/cloudflare_token
```

## Docker Swarm Example

In Swarm mode, create secrets with `docker secret create`:

```bash
# Create secrets
echo "your-technitium-token" | docker secret create technitium_token -
echo "your-cloudflare-token" | docker secret create cloudflare_token -
```

Then reference them in your stack file as shown above, with `external: true` in place of each `file:` line.

## Supported Variables

The following provider credential settings support the `_FILE` suffix:

### Provider Credentials

| Variable | File Suffix |
|----------|-------------|
| `DNSWEAVER_{NAME}_TOKEN` | `DNSWEAVER_{NAME}_TOKEN_FILE` |
| `DNSWEAVER_{NAME}_PASSWORD` | `DNSWEAVER_{NAME}_PASSWORD_FILE` |
| `DNSWEAVER_{NAME}_AUTH_TOKEN` | `DNSWEAVER_{NAME}_AUTH_TOKEN_FILE` |
| `DNSWEAVER_{NAME}_API_KEY` | `DNSWEAVER_{NAME}_API_KEY_FILE` |
| `DNSWEAVER_{NAME}_API_SECRET` | `DNSWEAVER_{NAME}_API_SECRET_FILE` |
| `DNSWEAVER_{NAME}_TSIG_SECRET` | `DNSWEAVER_{NAME}_TSIG_SECRET_FILE` |
| `DNSWEAVER_{NAME}_DNSUPDATE_TSIG_SECRET` | `DNSWEAVER_{NAME}_DNSUPDATE_TSIG_SECRET_FILE` |
| `DNSWEAVER_{NAME}_APPLICATION_KEY` | `DNSWEAVER_{NAME}_APPLICATION_KEY_FILE` |
| `DNSWEAVER_{NAME}_APPLICATION_SECRET` | `DNSWEAVER_{NAME}_APPLICATION_SECRET_FILE` |
| `DNSWEAVER_{NAME}_CONSUMER_KEY` | `DNSWEAVER_{NAME}_CONSUMER_KEY_FILE` |

The Proxmox source also accepts `DNSWEAVER_PROXMOX_TOKEN_SECRET_FILE`.

### SSH Authentication

Providers that support SSH remote management (e.g., [dnsmasq](../providers/dnsmasq.md#ssh-remote-management)) use these variables:

| Variable | File Suffix | Description |
|----------|-------------|-------------|
| `DNSWEAVER_{NAME}_SSH_KEY_FILE` | Use the mounted path directly | Path to SSH private key |
| `DNSWEAVER_{NAME}_SSH_PASSWORD` | `DNSWEAVER_{NAME}_SSH_PASSWORD_FILE` | SSH password |
| `DNSWEAVER_{NAME}_SSH_KNOWN_HOSTS_FILE` | Use the mounted path directly | Path to OpenSSH `known_hosts` file |

### SSH Key via Docker Secret

To pass an SSH private key as a Docker secret:

```yaml
services:
  dnsweaver:
    environment:
      # The mounted secret contains the private key itself
      - DNSWEAVER_ROUTER_SSH_KEY_FILE=/run/secrets/router_ssh_key
    secrets:
      - router_ssh_key

secrets:
  router_ssh_key:
    file: ./ssh_keys/router_id_ed25519
```

`SSH_KEY_FILE`, `SSH_KNOWN_HOSTS_FILE` and `TLS_CA_FILE` take paths directly. Adding another `_FILE` suffix has no effect.

## Secret File Format

Secret files should contain only the secret value, with optional trailing newline:

```
my-secret-token-value
```

!!! warning
    Do not include variable names, quotes, or other formatting in secret files. Just the raw value.

## Kubernetes Secrets

On Kubernetes, you have two approaches for injecting secrets:

### Option 1: Environment Variable from Secret (Recommended)

Reference Kubernetes Secrets directly as environment variables:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: dnsweaver
spec:
  template:
    spec:
      containers:
        - name: dnsweaver
          env:
            - name: DNSWEAVER_INTERNAL_DNS_TOKEN
              valueFrom:
                secretKeyRef:
                  name: dnsweaver-credentials
                  key: technitium-token
            - name: DNSWEAVER_CLOUDFLARE_TOKEN
              valueFrom:
                secretKeyRef:
                  name: dnsweaver-credentials
                  key: cloudflare-token
```

Create the Secret:

```bash
kubectl create secret generic dnsweaver-credentials \
  --namespace dnsweaver \
  --from-literal=technitium-token=your-technitium-token \
  --from-literal=cloudflare-token=your-cloudflare-token
```

### Option 2: Volume Mount with `_FILE` Suffix

Mount Secrets as files and use the `_FILE` suffix:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: dnsweaver
spec:
  template:
    spec:
      containers:
        - name: dnsweaver
          env:
            - name: DNSWEAVER_INTERNAL_DNS_TOKEN_FILE
              value: /etc/dnsweaver/secrets/technitium-token
          volumeMounts:
            - name: credentials
              mountPath: /etc/dnsweaver/secrets
              readOnly: true
      volumes:
        - name: credentials
          secret:
            secretName: dnsweaver-credentials
```

### External Secret Operators

dnsweaver works with any Kubernetes secrets operator that produces standard Secrets, including:

- [External Secrets Operator](https://external-secrets.io/) (Vault, AWS SSM, etc.)
- [Sealed Secrets](https://sealed-secrets.netlify.app/)
- [Infisical Secrets Operator](https://infisical.com/)

Simply reference the generated Secret name in your dnsweaver configuration.

!!! tip "Helm chart secrets"
    The 4.0 Helm chart can load keys from a Secret in the release namespace with `existingSecret`. See [how to name the keys and reference the Secret](../deployment/kubernetes.md#use-an-existing-secret-with-the-40-chart). For 3.7.1, use the [`extraEnv` example](../deployment/kubernetes.md#helm).
