---
title: Traefik File Source
description: dnsweaver reads Traefik dynamic configuration files to discover hostnames and manage DNS records for non-Docker workloads.
---

# Traefik File Provider

dnsweaver can read Traefik configuration files to discover hostnames, enabling DNS management for non-Docker workloads.

## Use Cases

- Kubernetes workloads with Traefik ingress config files
- Static routes in Traefik file provider
- Non-Docker services with Traefik routing
- External services routed through Traefik

## Configuration

Enable the `traefik` source and mount the dynamic configuration directory.
This example disables Docker and Kubernetes discovery for a file-only setup.
Configure at least one [DNS provider instance](../configuration/multi-instance.md).

```yaml
environment:
  - DNSWEAVER_PLATFORM=none
  - DNSWEAVER_SOURCES=traefik

  # File source settings
  - DNSWEAVER_SOURCE_TRAEFIK_FILE_PATHS=/config/traefik
  - DNSWEAVER_SOURCE_TRAEFIK_FILE_PATTERN=*.yml,*.yaml,*.toml
  - DNSWEAVER_SOURCE_TRAEFIK_POLL_INTERVAL=60s
volumes:
  - /path/to/traefik/config:/config/traefik:ro
```

## Configuration Reference

| Variable | Default | Description |
|----------|---------|-------------|
| `DNSWEAVER_SOURCE_TRAEFIK_FILE_PATHS` | *(none)* | Comma-separated paths to watch |
| `DNSWEAVER_SOURCE_TRAEFIK_FILE_PATTERN` | `*.yml,*.yaml,*.toml` | Comma-separated file globs. Startup and `--validate` reject malformed globs when file discovery is enabled. |
| `DNSWEAVER_SOURCE_TRAEFIK_POLL_INTERVAL` | `60s` | How often to re-scan files. Use a duration of at least `1s`. |

## Supported File Formats

### YAML

```yaml
# /config/traefik/apps.yml
http:
  routers:
    my-app:
      rule: Host(`app.example.com`)
      service: my-app
      entryPoints:
        - web
```

### TOML

```toml
# /config/traefik/apps.toml
[http.routers.my-app]
  rule = "Host(`app.example.com`)"
  service = "my-app"
  entryPoints = ["web"]
```

## Hostname Extraction

dnsweaver parses Traefik router rules to extract hostnames:

| Rule | Extracted Hostnames |
|------|---------------------|
| `Host(\`app.example.com\`)` | `app.example.com` |
| `Host(\`a.example.com\`) \|\| Host(\`b.example.com\`)` | `a.example.com`, `b.example.com` |
| `Host(\`app.example.com\`) && PathPrefix(\`/api\`)` | `app.example.com` |
| `HostRegexp(\`{subdomain:[a-z]+}.example.com\`)` | *(not extracted - too dynamic)* |

## File Watching

dnsweaver polls the configured paths for changes. Set
`DNSWEAVER_SOURCE_TRAEFIK_POLL_INTERVAL` to change the polling interval.
The file watcher uses the shortest interval when multiple sources have
file discovery enabled.

## Directory Structure

If Traefik stores dynamic files such as `apps.yml` and `services.yml` in
a `dynamic/` subdirectory, point dnsweaver at that subdirectory.

```yaml
- DNSWEAVER_SOURCE_TRAEFIK_FILE_PATHS=/config/traefik/dynamic
```

## Multiple Paths

Watch multiple directories:

```yaml
- DNSWEAVER_SOURCE_TRAEFIK_FILE_PATHS=/config/traefik,/config/external-routes
```

## Combining with Docker Source

Keep `DNSWEAVER_SOURCES=traefik` and the file paths from the example
above. Set `DNSWEAVER_PLATFORM=docker` and configure access to Docker
to discover both Traefik labels on Docker workloads and routes in
Traefik dynamic configuration files.

## Troubleshooting

A missing path or a file that does not parse fails discovery. dnsweaver keeps existing records until discovery succeeds again.

### Files Not Found

Check path accessibility:

```bash
docker exec dnsweaver ls -la /config/traefik
```

### Changes Not Detected

Check the configured paths and polling interval. Enable debug logs to see file scans.

```yaml
- DNSWEAVER_LOG_LEVEL=debug  # See file scan logs
```

### YAML Parse Errors

Validate your Traefik config:

```bash
cat /path/to/config.yml | python3 -c "import yaml, sys; yaml.safe_load(sys.stdin)"
```
