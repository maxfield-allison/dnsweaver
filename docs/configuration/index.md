---
title: Configuration
description: Configure dnsweaver discovery sources, provider instances and reconciliation settings
icon: material/cog
---

# Configuration

dnsweaver is configured through environment variables, which suits Docker, Kubernetes, Proxmox VE, and Incus deployments equally. On Kubernetes, environment variables can be set via ConfigMaps, Helm values, or directly in Deployment manifests. This section covers all configuration options.

## Configuration Methods

<div class="grid cards" markdown>

-   :material-application-variable:{ .lg .middle } **Environment Variables**

    ---

    The primary configuration method. All settings are controlled via `DNSWEAVER_*` environment variables.

    [:octicons-arrow-right-24: Environment Reference](environment.md)

-   :material-domain:{ .lg .middle } **Domain Matching**

    ---

    Configure which hostnames route to which DNS providers using glob patterns.

    [:octicons-arrow-right-24: Domain Patterns](domains.md)

-   :material-key:{ .lg .middle } **Secrets Management**

    ---

    Secure API tokens and credentials using Docker secrets, Kubernetes Secrets, or file-based configuration.

    [:octicons-arrow-right-24: Secrets Management](secrets.md)

-   :material-shield-sync:{ .lg .middle } **Operational Modes**

    ---

    Control how aggressively dnsweaver manages records with managed, authoritative, and additive modes.

    [:octicons-arrow-right-24: Operational Modes](modes.md)

-   :material-dns:{ .lg .middle } **Multi-Instance**

    ---

    Manage multiple DNS providers simultaneously with split-horizon, zone separation, and webhook patterns.

    [:octicons-arrow-right-24: Multi-Instance Guide](multi-instance.md)

</div>

## Quick Reference

The most important environment variables to configure:

| Variable | Description | Required |
| :------- | :---------- | :------: |
| `DNSWEAVER_INSTANCES` | Comma-separated list of provider instance names | With environment variables; a YAML file lists its own `providers` |
| `DNSWEAVER_<INSTANCE>_TYPE` | Provider type (`technitium`, `cloudflare`, etc.) | :material-check: |
| `DNSWEAVER_<INSTANCE>_DOMAINS` | Domain patterns this instance handles (or `DOMAINS_REGEX`) | :material-check: |
| `DNSWEAVER_<INSTANCE>_TARGET` | Target IP or hostname for DNS records (or `TARGET_MODE`) | :material-check: |
| `DNSWEAVER_<INSTANCE>_ZONE` | DNS zone name | Provider-specific |

!!! tip "Provider-specific variables"
    Each provider type has additional required and optional variables. See the [Providers](../providers/index.md) section for details.

## Configuration Validation

dnsweaver validates configuration at startup. If a required setting such as `TYPE`, `TARGET` or `DOMAINS` is missing, or a value is invalid, it logs an error and exits.

A provider with an unknown type or a missing provider setting, such as a token, normally keeps retrying in the background while the others run. See [What happens if a DNS provider is unavailable?](../faq.md#what-happens-if-a-dns-provider-is-unavailable). Run `dnsweaver --validate` to find these errors first. It checks every provider's settings, exits with an error if one could never start, and doesn't contact any provider.
