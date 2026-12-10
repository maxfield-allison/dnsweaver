# Caddy Admin API

dnsweaver can read hostnames from a running Caddy server through its
[admin API](https://caddyserver.com/docs/api). This works with both
`Caddyfile` and JSON configurations. For
[caddy-docker-proxy](https://github.com/lucaslorentz/caddy-docker-proxy)
labels, use the [Caddy Labels](caddy.md) source instead.

## Enabling Caddy Admin API

Add `caddy-api` to `DNSWEAVER_SOURCES` and point dnsweaver at the admin API:

```yaml
environment:
  - DNSWEAVER_SOURCES=caddy-api
  - DNSWEAVER_CADDY_API_URL=http://caddy:2019
```

`DNSWEAVER_CADDY_API_URL` is required. This source doesn't need the Docker
socket, so `DNSWEAVER_PLATFORM=none` is fine if it's your only source.

## What Gets Discovered

On every reconcile, dnsweaver reads `GET /config/` and collects every `host`
matcher, including those nested in `handle` blocks:

```caddyfile
app.example.com, www.example.com {
    reverse_proxy app:80
}

*.example.com {
    @git host git.example.com
    handle @git {
        reverse_proxy gitea:3000
    }
}
```

This yields `app.example.com`, `www.example.com`, and `git.example.com`.
Wildcards, placeholders (`{env.SITE}`), IP addresses, and address-only sites
(`:8080`) are skipped.

## Exposing the Admin API

Caddy's admin API listens on `localhost:2019` by default. To reach it from
the dnsweaver container, put both on a shared Docker network and bind the
admin API to all interfaces:

```caddyfile
{
    admin :2019 {
        origins caddy:2019 localhost:2019 :2019
    }
}
```

The `:2019` origin keeps `caddy reload` working inside the Caddy container.

!!! warning "Keep the admin API private"
    The admin API is unauthenticated and can rewrite Caddy's config.
    Don't publish port 2019, and attach only dnsweaver to the shared network.

## Unix Socket

Caddy can serve its admin API on a Unix socket instead of a TCP port, which
keeps `:2019` closed. Set `DNSWEAVER_CADDY_API_URL` to the socket path,
written as `unix:///path` or in Caddy's own form, `unix//path`:

```caddyfile
{
    admin unix//run/caddy/admin.sock|0660
}
```

```yaml
environment:
  - DNSWEAVER_PLATFORM=none
  - DNSWEAVER_SOURCES=caddy-api
  - DNSWEAVER_CADDY_API_URL=unix:///run/caddy/admin.sock
volumes:
  - caddy_run:/run/caddy
```

Mount the directory that holds the socket, not the socket file itself, so a
Caddy restart that recreates the socket stays visible to dnsweaver.

Paste Caddy's own address as it is: dnsweaver ignores a `|0660` mode suffix,
because only the process that creates the socket uses it.

### Socket permissions

Caddy creates the socket with mode `0200` by default, which no other user can
open. Add a mode as shown above (`|0660`), then give dnsweaver's user the
socket's group. The dnsweaver container drops to uid and gid 1000 (`su-exec` in
its entrypoint), and a socket owned by another user and group is closed to it
unless the mode allows others or dnsweaver joins that group.

The official Caddy image runs as root, so a socket it creates belongs to
`root:root` (GID 0), and dnsweaver deliberately does not join the root group.
Give Caddy a group of its own instead. A numeric `user` sets Caddy's primary
group, which becomes the socket's group, while Caddy keeps root's access to its
data directories:

```yaml
services:
  caddy:
    image: caddy:2
    user: "0:2019"          # new sockets belong to GID 2019
    volumes:
      - caddy_run:/run/caddy

  dnsweaver:
    image: ghcr.io/maxfield-allison/dnsweaver:v3
    user: "1000:1000"       # an explicit non-root user keeps its supplied groups
    group_add:
      - "2019"              # the socket's group
    environment:
      - DNSWEAVER_PLATFORM=none
      - DNSWEAVER_SOURCES=caddy-api
      - DNSWEAVER_CADDY_API_URL=unix:///run/caddy/admin.sock
    volumes:
      - caddy_run:/run/caddy
```

Pick any GID that nothing else on the host uses, and keep it out of `0`.
Check the result with `docker compose exec caddy stat -c '%u:%g %a' /run/caddy/admin.sock`,
which should print `0:2019 660`.

If you would rather keep the default root start, drop `user` and `group_add`
from the dnsweaver service and set `DNSWEAVER_DOCKER_GID=2019`. The setting is
named for the Docker socket, but the entrypoint adds whatever GID it is given as
a supplementary group of the unprivileged user. See
[Socket Permissions](docker.md#socket-permissions-the-non-root-user) for the
same two routes applied to the Docker socket.

Caddy's admin host check does not apply to a socket, so no `origins` setting is
needed.

## Caveats

- **One Caddy instance.** `DNSWEAVER_CADDY_API_URL` takes a single admin URL.
- **No client certificates.** `http`, `https` and Unix-socket endpoints work;
  client certificates for remote admin aren't supported yet.
- **No live watch.** Changes are picked up on the next reconcile, within
  `DNSWEAVER_RECONCILE_INTERVAL` (default `60s`).
- **Unreachable API is not an empty config.** If the admin API errors, the
  reconcile is marked incomplete and no records are deleted.
- **Changing `admin` needs a restart.** `caddy reload` checks the *running*
  config's `origins`, so recreate the container the first time.
- **Hostnames only.** Each hostname gets the matching provider's default
  record type (typically `A`).
