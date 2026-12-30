---
title: Amazon Route 53 Provider
description: Configure guarded DNS answer and ownership changes in one hosted zone.
---

# Amazon Route 53

Route 53 support is new in 4.0. Its tests run against a fake Route 53 API, and it has not been tried against a live AWS account. Try it in a disposable hosted zone first.

The provider uses Route 53 change batches to change a DNS answer and its `_dnsweaver` TXT ownership claim together. It never uses `UPSERT` to claim an existing answer. A change batch is accepted or rejected as a unit; an accepted change can still be propagating. If the submission or acknowledgement is uncertain, dnsweaver waits for a fresh inventory instead of retrying the write as proof of ownership.

## Required configuration

```dotenv
DNSWEAVER_INSTANCES=public
DNSWEAVER_INSTANCE_ID=stable-writer-01
DNSWEAVER_OWNERSHIP_TRACKING=true
DNSWEAVER_OWNERSHIP_STORAGE=legacy
DNSWEAVER_PUBLIC_TYPE=route53
DNSWEAVER_PUBLIC_ZONE=example.com
DNSWEAVER_PUBLIC_ZONE_ID=ZEXAMPLE123
DNSWEAVER_PUBLIC_DOMAINS=*.example.com
DNSWEAVER_PUBLIC_RECORD_TYPE=A
DNSWEAVER_PUBLIC_TARGET=192.0.2.10
DNSWEAVER_PUBLIC_MODE=managed
DNSWEAVER_PUBLIC_ADOPT_EXISTING=false
```

Use the real hosted zone ID returned by AWS, including its `Z` prefix. The provider checks that ID against the configured DNS zone name before listing or changing records. It does not choose a zone by name. Keep `INSTANCE_ID` stable across restarts and give independent writers different IDs. The same hosted zone ID is treated as one physical destination even when several dnsweaver provider instances refer to it.

In mixed Docker compatibility mode, an unhinted name that matches multiple configured instance names is held even when those names point to the same hosted zone. Select one instance for that name before expecting a paired write.

The provider accepts simple A, AAAA and CNAME answers in managed mode with per-member legacy TXT claims. It does not adopt an answer without its exact claim. Compact ownership storage, authoritative and additive modes, alias records, routing policies and health-check records are not supported. An unsupported RRset of the selected type or a CNAME conflict at the name being changed holds that change; RRsets of other types are left untouched. A zone with compact ownership state is held before writes.

**All principals that can write this zone must be kept on the legacy layout for the life of this provider.** The startup inventory can detect an existing compact marker, but a compact writer can add one at another name after that scan and before a Route 53 change batch. The batch cannot reject that unrelated marker. Use a dedicated legacy-only zone and enforce the writer boundary through IAM and operating access for every principal with write rights, including previous dnsweaver versions and manual automation. Restricting only this provider's own role does not close the race. Test this boundary in a disposable zone before you rely on it.

When an A or AAAA RRset already has other values, the provider retains those values and the RRset's existing TTL. A target or contributor change requires an exact observed old answer and claim. CNAME replacement requires the name to have one owned pair and no conflicting sibling. A failed listing, ambiguous claim or changed RRset holds the write for inspection.

## AWS identity and permissions

The provider uses the AWS SDK for Go v2 default credential chain. Configure its environment, shared profile or workload identity outside dnsweaver. The provider does not read a token or AWS key from its settings, and it does not enumerate hosted zones. Provider TLS settings are not supported; setting one is a configuration error, except `TLS_SKIP_VERIFY=false`, which changes nothing.

The identity needs `route53:GetHostedZone`, `route53:ListResourceRecordSets` and `route53:ChangeResourceRecordSets` for the one hosted-zone ARN, and `route53:GetChange` for change ARNs. Route 53 IAM conditions can restrict change names, record types and actions. A policy for this provider must permit the selected A/AAAA/CNAME name and its `_dnsweaver` TXT name, with `CREATE` and `DELETE` actions. It need not permit `UPSERT` or `ListHostedZones`. Review the exact policy and every other writer with access to the disposable zone before use.

AWS documents [transactional change batches](https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html), [hosted-zone verification](https://docs.aws.amazon.com/Route53/latest/APIReference/API_GetHostedZone.html), and [Route 53 IAM resource types](https://docs.aws.amazon.com/service-authorization/latest/reference/list_route53.html). These API documents do not replace a trial with your account, zone and identity.

## Migration and rollback

Save the existing writer configuration and complete zone inventory before switching writers. Stop the old writer before starting this provider. 3.x releases have no Route 53 provider, so switching back does not automatically transfer or remove its TXT claims. Keep the old writer stopped until the exact prior records and foreign siblings are verified. Remove only records you have confirmed dnsweaver owns, using a fresh complete inventory. If a change acknowledgement or ownership state is uncertain, stop and inspect it rather than applying a baseline snapshot over another writer's changes.

There is no general rollback procedure to 3.x for this provider. Rehearse your cutover and rollback in a disposable zone, including another writer, a manually added value, a lost acknowledgement and a restart.
