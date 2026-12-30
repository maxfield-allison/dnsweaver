---
title: Webhook DNS Provider
description: Implement the HTTP interface dnsweaver uses to list, create, update, and delete records through a webhook.
---

# Webhook Provider

The webhook provider lets dnsweaver reconcile records through an HTTP adapter. The adapter must return a complete inventory and apply changes to the DNS system it represents. The same contract applies to an adapter in front of an automation platform.

## Basic Configuration

```yaml
environment:
  - DNSWEAVER_INSTANCES=custom
  - DNSWEAVER_CUSTOM_TYPE=webhook
  - DNSWEAVER_CUSTOM_URL=https://dns-api.example.com/records
  - DNSWEAVER_CUSTOM_AUTH_HEADER=Authorization
  - DNSWEAVER_CUSTOM_AUTH_TOKEN_FILE=/run/secrets/dns_api_authorization
  - DNSWEAVER_CUSTOM_RECORD_TYPE=A
  - DNSWEAVER_CUSTOM_TARGET=192.0.2.100
  - DNSWEAVER_CUSTOM_DOMAINS=*.example.com
```

For this configuration, store the complete header value `Bearer <token>` in the mounted secret file. dnsweaver appends the operation path to the base URL. For example, it checks health with `GET https://dns-api.example.com/records/ping`. Use a base URL without a query string or fragment.

| Variable suffix | Default | Purpose |
|-----------------|---------|---------|
| `TYPE` | Required | Set to `webhook`. |
| `URL` | Required | Base URL to which dnsweaver appends the operation path. |
| `AUTH_HEADER` | Unset | Header name, such as `Authorization` or `X-API-Key`. Setting it requires a value. |
| `AUTH_TOKEN` | Unset | Complete value for the configured header. |
| `AUTH_TOKEN_FILE` | Unset | File containing the complete header value. |
| `RECORD_TYPE` | `A` | Instance default: `A`, `AAAA`, or `CNAME`. |
| `TARGET` | Required, unless `TARGET_MODE` is set | Configured record value. |
| `DOMAINS` | Required, or `DOMAINS_REGEX` | Glob patterns to match. |
| `EXCLUDE_DOMAINS` | Unset | Glob patterns to exclude. |
| `RETRIES` | `3` | Additional attempts after the first request. Set to `0` for one attempt. |
| `RETRY_DELAY` | `1s` | Initial delay between attempts. It doubles after each retry. |
| `PROBE_NAME` | `_dnsweaver-probe.invalid` | Hostname the [protocol 2](#protocol-2-proving-which-records-dnsweaver-inserted) startup probe writes. Change it if your receiver only accepts names inside its zone. |
| `TIMEOUT` | `30s` | HTTP request timeout. The standard provider registry uses the shared HTTP client default and currently does not apply a per-instance override here. |

A value that cannot be read, such as `RETRY_DELAY=5` without a unit, is replaced by the default and logged as a warning.

See [Secrets Management](../configuration/secrets.md) for mounted files and permissions.

### Authentication

dnsweaver sends the configured header name with the supplied value on every operation. For bearer authentication, set `AUTH_HEADER=Authorization` and include the `Bearer ` prefix in the value. For an API key, set `AUTH_HEADER=X-API-Key` and supply the raw key. The standard instance configuration uses `AUTH_TOKEN_FILE` if both value settings are supplied and trims surrounding whitespace from the file. With `AUTH_HEADER` unset, dnsweaver sends no authentication header, even if a token is configured. Omit both settings for an unauthenticated receiver.

## HTTP Contract

| Request | Body | Successful response |
|---------|------|---------------------|
| `GET /ping` | Empty | `200 OK` |
| `GET /list` | Empty | `200 OK` with a JSON array of records |
| `POST /create` | `hostname`, `type`, `value`, `ttl`, optional `srv` | `200 OK`, `201 Created`, or `204 No Content` |
| `PUT /update` | `hostname`, `type`, `old_value`, `new_value`, `ttl`, optional `old_srv` and `srv` | `200 OK` or `204 No Content` |
| `DELETE /delete` | `hostname`, `type`, `value`, optional `srv` | `200 OK`, `204 No Content`, or `404 Not Found` when the exact member is already absent |

Requests use `Content-Type: application/json` and `Accept: application/json`. Return only the status for successful writes and health checks. dnsweaver reads their responses but does not interpret their bodies. For unsuccessful list and write requests, an optional JSON body such as `{"error":"record does not exist"}` supplies the error text. Otherwise, dnsweaver reports the HTTP status. Keep errors free of credentials and every response within the 10 MiB body limit. Before dnsweaver reports error text from a receiver, it removes its configured credential values and any control characters, and cuts long text short.

`202 Accepted` is an error to dnsweaver, even if queued work applies later. Return a supported success status only after the operation has been applied and a subsequent list can see the result. A webhook receiver that queues work needs to confirm completion before acknowledging success.

In protocol 1, return `201 Created` only when the request inserted a previously absent member. Return `204 No Content` when that member already exists, including when the request is a retry. `200 OK` remains valid for older receivers. dnsweaver 4.0 requires a [qualified protocol 2 receiver](#protocol-2-proving-which-records-dnsweaver-inserted) before it sends creates for new workload records. A protocol 1 `201` supplies no ownership proof.

A missing update route is an update error. The webhook advertises native updates, so `404` and `405` from `PUT /update` do not trigger a delete-and-create fallback.

Implement and test the delete route explicitly. A missing `/delete` route also returns `404`, which dnsweaver treats as a successful deletion.

### Request and Inventory Examples

Send the desired address to `POST /create`.

```json
{"hostname":"app.example.com","type":"A","value":"192.0.2.100","ttl":300}
```

Send both values to `PUT /update` to change that exact address.

```json
{"hostname":"app.example.com","type":"A","old_value":"192.0.2.100","new_value":"192.0.2.101","ttl":300}
```

The `GET /list` response includes the updated member.

```json
[
  {"hostname":"app.example.com","type":"A","value":"192.0.2.101","ttl":300}
]
```

Send the member's current value to `DELETE /delete`.

```json
{"hostname":"app.example.com","type":"A","value":"192.0.2.101"}
```

Every list entry requires a hostname, an uppercase type (`A`, `AAAA`, `CNAME`, `SRV` or `TXT`), and a string value. An empty string is valid for TXT. Include the stored TTL in seconds so dnsweaver can compare the current and desired records. TTL and the string `id` are optional on list entries. Mutations identify records by their member data because they carry no ID.

Return one complete JSON array of the supported records, using `[]` for a genuinely empty inventory. A single unsupported type, such as `MX`, makes dnsweaver reject the entire response from `GET /list` or `GET /owned`. Valid entries from that response are discarded as well. dnsweaver also rejects `null`, other invalid entries, and malformed JSON. Return an error if the backend is unavailable or the inventory is incomplete. The list protocol has no pagination or completeness marker, so the receiver must verify that a well-formed array includes the full inventory.

For an SRV record, use the target hostname as the value and include an `srv` object with numeric `priority`, `weight`, and `port` on create, list, and delete. An update includes the existing tuple in `old_srv` and the replacement tuple in `srv`.

```json
{
  "hostname": "_service._tcp.example.com",
  "type": "SRV",
  "old_value": "backend.example.com",
  "new_value": "backend.example.com",
  "ttl": 300,
  "old_srv": {"priority": 10, "weight": 20, "port": 443},
  "srv": {"priority": 10, "weight": 20, "port": 8443}
}
```

### Retries and Repeated Requests

dnsweaver retries network and response-read failures and HTTP statuses `429`, `502`, `503`, and `504`. With the defaults it makes up to four attempts, with waits of one, two, and four seconds. It uses its configured delay and does not use `Retry-After`. A plain `500` or `409` is returned as an error.

Every mutation can arrive again with the same payload, including when the first attempt was applied but its response was lost. In protocol 1, a repeated create should leave the existing member intact and return `204`. If the first `201` was lost, the retry succeeds without insertion evidence. A repeated update should succeed if the requested replacement is already in place. Delete only the member identified by hostname, type, value, and SRV tuple where applicable. Repeating a delete should leave other members of the RRset intact. A protocol 1 request carries no idempotency key. [Protocol 2](#protocol-2-proving-which-records-dnsweaver-inserted) adds one.

### Ownership TXT Records

Ownership tracking is enabled by default, and the webhook provider advertises TXT ownership support. The adapter must store, list, update, and delete dnsweaver's ownership TXT records as well as the ordinary DNS records it serves when tracking is enabled. Preserve ownership names and values in the inventory so a restarted dnsweaver process can read them.

A webhook with no zone enumeration retains the per-member TXT behavior. See [Ownership Storage](../configuration/ownership.md) and [Operational Modes](../configuration/modes.md).

### Queued WAF Domain Changes

Sophos WAF domain synchronization is unsupported. An adapter can expose a WAF rule's domains as synthetic A records and still fail this provider's contract.

- Under protocol 2, `201 Created` claims that this request inserted a member. Returning it while a domain change is queued can establish false ownership if the job later fails or finds a domain already present.
- A stale `GET /list` response can look complete to dnsweaver. If the receiver cannot confirm that the inventory reflects the applied state, it must return an error.
- Ownership TXT records must never become WAF policy domains. A receiver would need durable, separate storage for ownership records and must preserve manually configured domains through retries and deletes. Disabling TXT tracking leaves the completion and inventory requirements in place.

## Protocol 2: proving which records dnsweaver inserted

**Upgrade the receiver before moving to 4.0.** Protocol 2 tells dnsweaver which records it inserted. Protocol 1 keeps the 3.x request format but cannot confirm an insertion. When dnsweaver selects protocol 1, it logs a warning naming the provider and holds new data records. The receiver can still get writes for ownership TXT markers.

If a VM changes its address, DNS can still point to the old one. If the VM disappears from discovery, dnsweaver keeps its address and any ownership TXT record specific to that address, even with orphan cleanup enabled. That way the name still works if the VM comes back at the same address. If another machine gets that address, the name can point to the wrong machine.

Use the same base URL for every instance that writes to one receiver. dnsweaver ignores differences in ASCII hostname case and an explicit default port. It can't tell that two different hostnames reach the same receiver. If two provider instances in the same dnsweaver process use the same URL but negotiate different protocols, dnsweaver pauses workload writes for both. Separate processes can't detect this mismatch. A pending change to the ownership layout also pauses writes under protocol 1. Either pause can delay a pending reload or refresh on dnsmasq, Pi-hole in file mode, AdGuard Home, OPNsense or pfSense, even for a different domain. Check the warning for the affected providers. Keep the existing ownership layout until you upgrade.

Test the upgraded receiver with the [conformance command](#check-a-receiver), then restart dnsweaver. Confirm that the expected names resolve to their current addresses.

In dry-run mode, dnsweaver reads the receiver’s capabilities and inventory but skips the write probe. Start normally to qualify the receiver for new records. The separate conformance command writes test records. It exits before contacting the receiver when you set `DNSWEAVER_DRY_RUN=true` or `DNSWEAVER_VALIDATE_ONLY=true`.

dnsweaver can't see inside a receiver. A receiver qualifies by declaring the contract below and passing a startup probe. The probe checks that the receiver behaves as it says. The contract is the receiver's promise about the rest, such as correct behavior when many writers arrive at once. [Run the conformance command](#check-a-receiver) to test that too.

### Review records with hostname-only ownership

An older TXT marker may name a hostname without identifying individual records. With ownership tracking enabled, dnsweaver requires proof for each existing A, AAAA, CNAME and SRV record at a name with one of these markers. A matching workload, explicit adoption or authoritative mode cannot supply that proof. dnsweaver leaves records without proof in place and warns with the record type, hostname and target. The warning flags an invalid hostname or target and omits its value. For SRV records, it also includes the priority, weight and port when available. A protocol 2 receiver can prove new insertions, but records from 3.x may still have no entry in `GET /owned`.

dnsweaver keeps its hostname-only marker while ambiguous records remain, including across restarts. With protocol 2, normal orphan cleanup can still remove a record at the same name when dnsweaver can prove it owns that record. A replacement that needs proof can hold cleanup of the old record.

Check the A, AAAA, CNAME and SRV answers and their ownership TXT records when upgrading from 3.x or before turning ownership tracking back on. After starting dnsweaver, review the warnings and check the DNS answers again. Old addresses, aliases and service records can still answer. If another machine gets the old address, the name can send traffic there. Compare each retained record with your workload inventory and check who added it. Remove it by hand only after you confirm that it is stale and that no workload or other writer still needs it.

Turning tracking off leaves the old TXT marker in place and relaxes the ownership check for deletions. If a previous conversion left both a hostname-only marker and a marker for the old record, a change can leave an old address or SRV record answering alongside its replacement. Look for `webhook address retained after a partial ownership conversion` or `webhook SRV record retained after a partial ownership conversion`. These warnings identify the retained record, including the priority, weight and port for SRV records when available. They flag invalid hostnames or targets and omit their values. Turning tracking back on can't prove ownership from the hostname-only marker.

### Handshake

At startup, after `GET /ping` succeeds, dnsweaver sends `GET /capabilities`. A protocol 2 receiver answers `200 OK`:

```json
{"protocol":2,"capabilities":["insertion-provenance"]}
```

`insertion-provenance` is the receiver's promise that it follows everything on this page. These answers mean protocol 1: `400`, `404`, `405` or `501`, a body that is not this JSON, or a different protocol number. Any other status, and a network error, is no answer. dnsweaver doesn't guess then, and the instance stays pending until the receiver answers.

Once dnsweaver selects protocol 1 or qualifies protocol 2, it keeps that choice for the lifetime of the provider. A failed initialization triggers another handshake during a background retry. Restart dnsweaver after upgrading a protocol 1 receiver.

### Headers

dnsweaver sends these to a receiver that passed the probe:

| Header | On | Meaning |
|--------|----|---------|
| `X-Dnsweaver-Instance` | `POST /create`, `PUT /update`, `DELETE /delete`, `GET /owned` | The dnsweaver instance ID (`DNSWEAVER_INSTANCE_ID`, or `default`). File each record under it. |
| `Idempotency-Key` | `POST /create`, `PUT /update`, `DELETE /delete` | Identifies one write. A retry of the same write sends the same key. |

dnsweaver builds the key from the instance, operation, and member identity, including the
old and new identities for an update. The key stays the same across request retries,
reconciliation cycles, and restarts. It excludes TTL, so an update that changes only TTL
can reuse the key of an earlier update. Apply updates against the current record and
check the requested TTL before treating an update as already applied. For creates,
bind the key to the member only while that member exists.

### Requests from dnsweaver 3.x

dnsweaver 3.x sends neither header. Keep accepting its requests: you upgrade the receiver while 3.x is still running, and a rollback from 4.0 returns to 3.x. If the receiver refuses them, 3.x can't create, change, or delete records.

Handle a request with neither header by the protocol 1 rules above, with these additions:

- File a record that such a request creates without an owner, and leave it out of every `GET /owned`. When 4.0 asks to create the same record, answer `409`.
- Let an update or delete without headers act on any record. The receiver can't tell which 3.x instance sent it. dnsweaver's ownership TXT records protect other instances' records, as they do in 3.x. An update keeps the record's owner.
- Let 4.0 update or delete a record that has no owner. This is how it changes and removes what 3.x created.
- Answer `400` when only one of the two headers is present, or when a header is present but empty.

Treat records that were in your store before the upgrade the same way: they have no owner.

#### What requests without headers expose

Separation between instances applies to requests that carry the headers. Anyone who holds the receiver's credential and omits both headers can change or delete any record, including one that a 4.0 instance owns. On a receiver with no authentication, anyone who can reach it can do the same.

#### When to refuse them

When every writer runs 4.0 and you plan no rollback, answer `400` to `POST /create`, `PUT /update` and `DELETE /delete` requests that carry neither header. Keep answering `GET /ping`, `GET /capabilities` and `GET /list` without them, because 4.0 sends neither header on those.

Check these points first:

- Every 4.0 instance must have logged `webhook receiver passed the protocol 2 startup probe` since it last started. From then on it sends both headers on every write.
- An instance that logged `webhook receiver uses protocol 1` sends neither header on any write until you restart it, even if the receiver supports protocol 2 by then. A proxy that answers `404` for `GET /capabilities` is enough to cause this. Fix the cause and restart the instance.
- The `protocol-1-writes` [conformance check](#check-a-receiver) then fails, and the command exits `1`.
- Before any rollback to 3.x, accept requests without headers again.

This stops 3.x and other writers that send no headers. It does not stop someone who holds the credential from sending another instance's ID, so keep the credential private.

### Create

`POST /create` keeps its body. For a request with both headers, the answer says who inserted the record:

| Status | Meaning | dnsweaver treats it as |
|--------|---------|------------------------|
| `201 Created` | This request inserted the record. It did not exist. | Inserted |
| `200 OK` | The same instance repeats the key that inserted this record. | The earlier request inserted it. |
| `409 Conflict` | The record exists. This includes a new key from the same instance. | This create grants no ownership. The record and its existing owner stay as they are. |

Never change an existing record on a create, not even its TTL. Use `201` for a true insert and for nothing else. Don't answer a create with `204`: dnsweaver reads it like `409`. A create whose reply is lost then settles without anyone's help: the retry carries the same key and gets `200`. If no attempt gets an answer, the receiver may hold a record that dnsweaver never marked. With ownership tracking on, Docker auto mode keeps such a record, logs `automatic Docker discovery cannot verify prior ownership`, and does not remove it when the workload goes. To give the record its ownership TXT record:

1. Restore the connection to the receiver first.
2. Check that [`GET /owned`](#owned-records), sent with this instance's [`X-Dnsweaver-Instance` header](#headers), lists exactly this record, and that the workload still requests it.
3. Remove the record at a time when a short interruption is acceptable. dnsweaver creates it again.
4. Check that the record is back and has its ownership TXT record.

### Update and delete

`PUT /update` and `DELETE /delete` keep their bodies and status codes, with two additions. A request with an instance header for a record that another instance owns answers `409 Conflict` and changes nothing. An update keeps the record's owner. Repeat both safely, as in protocol 1.

### Owned records

`GET /owned` returns the same JSON array as `GET /list`, limited to the records the instance in `X-Dnsweaver-Instance` created and still holds. After a restart, dnsweaver reads this list to learn which records it may remove. A record you create by hand, or one that another instance created, must not appear in it.

dnsweaver declares *row* provenance for a protocol 2 receiver, for `A`, `AAAA`, `CNAME`, `SRV`, and `TXT`: the receiver files each record under its owner when it creates it, and a create never changes an existing record.

### Startup probe

Before dnsweaver writes anything, it runs a probe on a reserved name, `_dnsweaver-probe.invalid` unless you set `PROBE_NAME`. The `.invalid` name can never resolve, so a receiver that publishes it to real DNS leaks nothing. A receiver that only accepts names inside its zone needs `PROBE_NAME` set to a name it accepts. The probe writes one `A` record:

1. Remove a record that an earlier crashed probe left.
2. Create it with a new key. The receiver must answer `201`.
3. Create it again with the same key. The receiver must answer `200`.
4. Create it with another new key. The receiver must answer `409`.
5. Read `GET /owned`. The record must be in it.
6. Delete it. The record must be gone from `GET /owned` and `GET /list`.

Workloads cannot use this name, in upper or lower case.

Each probe request is attempted once, regardless of `RETRIES`. If a step fails, look in the logs for the failed step and the receiver’s response. The provider stays pending and dnsweaver holds workload writes. Background retries can write to the reserved probe name again. A timeout or server error during the handshake also leaves the provider pending.

`GET /ready` returns cached overall status. When a pending provider is the only problem it can return HTTP 200 with `{"status":"degraded"}`. Reading it does not trigger a retry or identify the failed step.

### Check a receiver

`dnsweaver webhook conformance` runs the probe steps, then three more checks, and prints pass or fail for each:

```bash
dnsweaver webhook conformance --url https://dns-api.example.com/records \
  --auth-header Authorization --auth-token-file /run/secrets/dns_api_authorization
```

| Check | Passes when |
|-------|-------------|
| `handshake` | `GET /capabilities` declares protocol 2 with `insertion-provenance`. |
| `create`, `replay`, `conflict`, `owned-list`, `delete` | The probe steps above pass. |
| `owner-isolation` | One instance's record isn't in another's `GET /owned`, and the other instance can't delete it. |
| `concurrent-writers` | Several writers create one record at once with different keys. Exactly one gets `201` and the rest get `409`. |
| `protocol-1-writes` | Requests without the two headers, as 3.x sends, can create, update and delete records, and `GET /list` shows each change. No `GET /owned` lists a record created that way. 4.0 can delete it, 3.x can delete it, and 3.x can update and delete a record that 4.0 created. The owner of a 4.0 record stays on it when 3.x updates it. |

If the handshake fails, dnsweaver skips the other checks. A failed step skips the steps that depend on it. The command exits `0` when every check passes, `1` when one fails or is skipped, and `2` for a usage error.

It takes `--auth-header` and `--auth-token-file` as the provider settings do, or `DNSWEAVER_WEBHOOK_AUTH_TOKEN` in the environment so the value stays out of the process list. It also takes `--instance-id`, `--probe-name`, `--writers` (default 8), `--timeout`, `--tls-ca-file` and `--tls-skip-verify`. It writes the probe name and three names derived from it, then deletes them. If `protocol-1-writes` cannot remove a record it wrote, the failure names the record, type and value. Point it at a test receiver, or one that keeps these names out of published DNS.

A pass shows a receiver that behaves under these checks. It doesn't prove the receiver is correct under every interleaving of requests, which only the receiver's own design can do.

## Loopback Receiver Example

The [reference receiver](https://github.com/maxfield-allison/dnsweaver/blob/v4.0.0-rc.1/examples/webhook/receiver.go) implements all five routes using only the Go standard library. It stores records in memory, so stopping the receiver clears the inventory. It demonstrates exact-member operations and authenticated requests without contacting a DNS service. `NewHandler` serves protocol 1. `NewHandlerV2` adds the handshake, idempotency keys and `GET /owned`, still accepts writes from 3.x, and holds its store under one lock so that concurrent writers get one `201`.

To run it and check it with the conformance command:

```bash
go run ./examples/webhook/cmd/receiver -listen 127.0.0.1:8080
dnsweaver webhook conformance --url http://127.0.0.1:8080
```

Add `-protocol1` to serve only protocol 1 and see the conformance command fail the handshake.

From the repository root, run the contract test:

```bash
go test ./providers/webhook -run '^TestWebhookGuideExample$' -v
```

The test mounts the reference receiver at `/records` on loopback and exercises it with the real provider. A passing test verifies health, an empty inventory, new and repeated creates for ordinary and SRV records, native update, exact-member delete, and TXT ownership readback through a fresh provider. The example is a starting point for an adapter backed by durable DNS storage.

## TLS Configuration

Webhook endpoints frequently live on internal services with private CAs or mTLS requirements. Replace `CUSTOM` with your instance name in these settings.

| Env key | Purpose |
|---------|---------|
| `DNSWEAVER_CUSTOM_TLS_CA_FILE` | Trust a private CA bundle (PEM). |
| `DNSWEAVER_CUSTOM_TLS_CERT_FILE` / `DNSWEAVER_CUSTOM_TLS_KEY_FILE` | Present a client certificate (mTLS). |
| `DNSWEAVER_CUSTOM_TLS_SERVER_NAME` | Override SNI and the hostname used for verification. |
| `DNSWEAVER_CUSTOM_TLS_SKIP_VERIFY` | Disable certificate and hostname verification for development. |
| `DNSWEAVER_CUSTOM_TLS_MIN_VERSION` | Set the minimum version to `1.2` (default) or `1.3`. |

Use `TLS_SKIP_VERIFY` in new configurations. The legacy `INSECURE_SKIP_VERIFY` alias emits a deprecation warning.

The container runs as UID/GID 1000. Ensure this user can read mounted TLS files. See [TLS Certificate File Permissions](../configuration/environment.md#tls-certificate-file-permissions).

## Troubleshooting

- **Connection refused or unexpected health status** — Check that the receiver is reachable at the configured base path followed by `/ping` and returns `200`.
- **401 or 403** — Compare the configured header name and value with the receiver's expectations. For bearer authentication, check that the value includes the prefix and a separating space.
- **Inventory appears empty** — Inspect the response from `GET /list`. Check that it is a complete array, uses uppercase types, and includes the TXT records required for ownership.
