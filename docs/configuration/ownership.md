# Ownership storage and active writers

On providers with TXT records, dnsweaver stores ownership in the DNS zone, and that needs no local volume or separate database. UniFi and OVHcloud also need a persistent `STATE_DIR` before dnsweaver adds new workload records there. They still read existing TXT markers without it. dnsmasq, Pi-hole file mode and AdGuard Home keep ownership in their managed file, which must survive a restart. `legacy` per-member TXT markers remain the default. Before setting `DNSWEAVER_OWNERSHIP_STORAGE=compact`, check the [migration and rollback requirements](#migration-and-rollback). The provider must support TXT records and zone discovery.

```yaml
instance_id: docker-host-a
reconciler:
  ownership_tracking: true
  ownership_storage: compact
```

The environment variable overrides `reconciler.ownership_storage`. `--validate` prints the configured mode. Startup logs report which providers use it. Webhooks without zone enumeration retain their existing behavior. Providers without TXT support retain their documented ownership limitations.

Cloudflare can also keep ownership in [record comments](../providers/cloudflare.md#keeping-ownership-in-record-comments), with no TXT records. An instance set up that way ignores the storage mode and does not write in a zone that still holds compact claims.

The [Route 53 provider](../providers/route53.md) supports only `legacy` ownership storage. Do not enable compact storage or a compact writer in its hosted zone; its inventory preflight cannot prevent another principal from adding compact state during a change.

## Taking over untagged markers

When you set an instance ID for the first time, you can temporarily enable
`DNSWEAVER_CLAIM_UNTAGGED_RECORDS` (YAML `claim_untagged_records`) to keep control of answers the
process still wants. A complete full reconciliation confirms the tagged marker before removing
the untagged marker, in both legacy and compact storage. CNAME answers are eligible under the same
rules as address records. RFC 2136 checks the TXT marker at its exact name. The transfer changes
only TXT ownership. Later workload changes use the provider's usual reconciliation rules.

In Docker `auto` mode a marker moves only if it records the current Docker host, or records that
the answer did not come from Docker. The
[takeover steps](../upgrading/4.0.md#setting-an-instance-id-for-the-first-time) explain what
happens to markers from 3.x.

For webhooks, a hostname-only marker can't prove who added an existing A, AAAA, CNAME or SRV
record. [Review these records](../providers/webhook.md#review-records-with-hostname-only-ownership)
before relying on ownership tracking after an upgrade or after tracking has been off.

If several processes shared a zone without IDs, the markers cannot tell you which process wrote
them. Enable the setting for one process at a time, check the results and turn it off.

## Record overhead

Compact storage packs exact ownership claims and metadata into compressed, immutable TXT pages. Each owner has a manifest describing its current pages. Pages contain at most 3,500 encoded bytes, so the number of records depends on the claims and their metadata. The migration test packs 80 ordinary A-record claims into one page plus one manifest, compared with 80 legacy markers. A larger snapshot uses additional pages.

Cloudflare uses a conservative 2,000-byte bound for new pages and manifests. Live tests found that some larger encoded values were rejected even when repetitive TXT values of the same size were accepted. Other providers use the format's 3,500-byte bound unless their adapter supplies a lower limit. Readers retain the full v1 format bound for existing snapshots. A manifest that cannot fit its provider's bound stops publication before any writes.

One claim still needs a page and a manifest, so small owners can use more TXT records than legacy storage. These counts measure DNS record overhead. Publication and readback add API calls; fewer stored records does not establish faster reconciliation or fewer requests.

Provider APIs use `_dnsweaver-state.<owner-hash>.<zone>` for manifests and `_dw-p.<owner-hash>.<page-hash>.<zone>` for pages. RFC 2136 queries the known name `_dnsweaver-state.<zone>` and then its referenced pages. Its compact writes use TCP and do not update the shared hostname catalog. Existing catalog records remain available for legacy discovery.

Publication stages and verifies new pages before publishing the manifest. The old state stays readable until that succeeds. Allow quota headroom for the new pages and one new manifest during migration and subsequent updates. A full zone cannot safely migrate by deleting unverified ownership first. Failed writes preserve legacy markers and report the error.

Cleanup removes obsolete pages and their manifests. A failed cleanup leaves enough history to retry after restart. Pages staged before an interrupted publication may remain: automatically deleting them could interrupt another writer. Include these records when checking provider quotas.

## Active/active operation

Assign a stable `DNSWEAVER_INSTANCE_ID` to each independent source scope. For example, a Docker host and a Kubernetes watcher can use different IDs while managing the same zone. Replacing a process keeps its ID. Provider instance names do not determine TXT ownership. New pfSense and OPNsense host overrides carry both the provider name and the instance ID. Legacy overrides carry only the provider name. Keep the writers' scopes separate, and follow the [firewall upgrade steps](../upgrading/4.0.md#firewall-pi-hole-api-unifi-and-ovhcloud-rows-are-marked-with-the-instance) if they share a provider name. If a process has run without an ID, read [the steps for keeping TXT ownership](../upgrading/4.0.md#setting-an-instance-id-for-the-first-time) before adding one.

Distinct owners publish separate page sets. Their claims remain present while a process is offline or its source is unavailable. Incomplete discovery suppresses removals. Identical, unchanged members may have multiple owners: withdrawing one claim retains the answer, and the last claimant can remove it. Changes to shared members are rejected. Agree on their TTL and provider options before sharing them. Legacy hostname claims remain conservative and cannot grant a new shared claim.

After withdrawing a shared claim, dnsweaver checks whether another owner still claims the answer. If none does, dnsweaver restores its claim so the normal deletion checks can run. If those checks detect a conflict, deletion can wait for a later reconciliation. If dnsweaver cannot check the remaining claims or restore its own, it reports that the answer may be left without an owner.

This does not provide distributed fencing for two processes using the same owner ID. Conflicting manifest histories stop reconciliation, but a provider request already in flight cannot be revoked by a re-read. Give concurrently active processes separate IDs and source scopes. An ID shared by replicas with different or incomplete source views can authorize removal of the other replica's resources.

Provider atomicity also matters when owners write different members of the same DNS RRset. RFC 2136 and the PowerDNS adapter use DNS UPDATE for exact member changes. APIs that replace whole RRsets cannot safely support simultaneous changes to that RRset using readback alone. Separate owners avoid this race for ownership storage. Shared data RRsets still require provider-specific coordination. An observed foreign claim blocks conflicting mutations, but DNS-only storage cannot promise fencing across every provider API.

## Migration and rollback

Keep the existing storage mode when testing [automatic Docker discovery](../upgrading/4.0.md#returning-to-3x-after-a-40-trial). In 4.0, mixed discovery holds writes for a provider with a pending storage conversion in either direction. A return to 3.7.x can also hold writes if conversion would move a protected Docker claim, even when another owner shares the answer. If the log asks you to restore the previous storage mode, restore the saved setting and repeat the dry run. Check the answers and ownership markers before resuming writes. Leave protected claims in place.

For a zone starting in legacy mode, upgrade all writers with `ownership_storage: legacy` first. Older binaries cannot read compact pages. After every writer understands the format, enable compact storage only for owners that can migrate. Migration copies only the current owner's markers, verifies the committed pages, then deletes those exact legacy markers. It preserves foreign claims and unrelated user TXT. Dry-run and disabled ownership tracking never migrate.

If the older binary cannot read compact pages, verify that every compact owner can migrate before planning a downgrade. If any conversion is on hold, keep the compatible writer and its storage mode. Otherwise, first select `legacy` on the new binary. It restores and verifies every legacy marker before committing an empty compact snapshot and cleaning obsolete pages. RFC 2136 also restores and verifies the old hostname catalog before completing rollback. Reverse migration needs quota headroom too. Complete this for every compact owner before running an older writer in that zone. Keep the empty manifest. It preserves ownership history. Changing the instance ID is a transfer of ownership and requires a separate migration.

The legacy RFC 2136 catalog replaces shared chunks. Serialize reverse migration and keep other catalog writers paused during conversion and verification. This restriction concerns ownership conversion; DNS answers remain served throughout it.

For a snapshot with `N` legacy markers and `P` new pages, initial migration can temporarily need `P + 1` free record slots. An update needs its newly staged pages and one manifest while old records remain. Rollback can need `N` absent legacy markers, any absent legacy catalog records, and one retirement manifest in addition to the compact records. Other writers and failed cleanup consume that same quota. Check the actual zone quota in both directions before opting in.

Reserve rollback capacity if downgrading to an older binary must remain possible. Spending the freed space on new answers can make the legacy representation exceed the zone quota entirely. In that case, reversal requires a higher quota, fewer managed records, or another provider. Keeping the new binary in compact mode preserves access to the state while that capacity is arranged.

For example, the 200-record quota test starts with 80 answers, 80 legacy markers, and 38 unrelated TXT records: 198 total. Two free slots allow migration, after which 120 remain. Reversal temporarily needs 201 records to publish the empty manifest safely. A 200-record limit leaves the compact claims intact and reports an error. Successful reversal retains 199 records, including the empty manifest. Space for migration alone does not guarantee space for rollback.

### Before converting a legacy zone to compact storage

1. Export the complete zone, including ownership TXT, and record each writer's version, instance ID, source scope, and storage setting.
2. Upgrade every writer in `legacy` mode. Confirm normal reconciliation and complete provider listings before changing storage.
3. Check temporary migration and rollback capacity. Enable compact for one owner and confirm valid state, claim counts, and removal of that owner's legacy markers.
4. Restart that owner and verify recovery from DNS. In a disposable test zone, reverse it to `legacy` and verify a fresh old reader can recover before wider rollout.

Use a consistent provider access method for writers sharing a zone. RFC 2136 discovers the common anchor only; it cannot enumerate owner-specific manifests published through another provider API. Mixing those access methods in one zone is not qualified. A raw zone backup is evidence for recovery, but restoring an old whole-zone export can overwrite other active owners' newer changes. Pause affected writers and reconcile those changes before a manual restore.

Missing pages, invalid checksums, unsupported versions and competing histories make the ownership snapshot unavailable. Reconciliation preserves DNS data and reports the error. Repair the zone from its retained records or backup. Deleting manifests to silence the error discards ownership evidence. A DNS answer created just before ownership publication fails may need explicit adoption to repair its claim.

If dnsweaver confirms an answer write but cannot save its ownership record, it can remember the write and try to repair ownership in a later full cycle. It checks that the answer still matches and that no other claim conflicts with it. Two owners can share the same answer. When the write returns a record ID, dnsweaver can use that ID in place of the TTL check. Changing only the TTL may leave the repair pending. Failed repairs remain errors and block changes at that name. Restarting clears the pending repair, but saved UniFi and OVHcloud IDs still prove ownership. If an answer has no remaining proof of ownership, review it or adopt it explicitly. Staged pages alone never grant ownership.

If a provider has no record IDs and does not answer a delete or a change of record type, a DNS
answer can remain without an ownership record. After a restart dnsweaver can leave that answer for
you to inspect. Compare the answer with the intended record and check who manages it before you
adopt or remove it.

## Observability

The existing metrics endpoint exposes `dnsweaver_ownership_storage_mode{provider,mode}`, `dnsweaver_ownership_state_valid{provider}`, `dnsweaver_ownership_entries{provider}` and `dnsweaver_ownership_state_records{provider}`. The record gauge includes visible predecessor manifests and legacy markers. Zone-enumerating APIs also count staged pages. RFC 2136 can count only discoverable records. Debug logs report each committed revision, claim count and page count. Cleanup failures appear as warnings.

PostgreSQL and Valkey adapters remain follow-up work. They are optional and must establish transaction, lease-loss and provider-write guarantees before being described as stricter coordination. The DNS-backed default does not require either service. See the [wire format](../contributing/ownership-format.md) for the shared ownership and recovery contract.
