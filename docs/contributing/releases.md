# Release procedure

A merged commit, a passing source pipeline, qualified images, a published release and a deployment are separate checkpoints. Do not describe a release as qualified until both architecture jobs have produced the required evidence for its exact source commit.

## Candidate qualification

GitLab builds each candidate once per architecture. The builder and runtime image digests are recorded in `ci/release-inputs.json`; `go.mod` and `go.sum` lock Go dependencies. Release builds also verify the complete installed Alpine package name/version sets against that file. Repository drift fails the build until the lock is reviewed and refreshed. Packages are fetched from the configured repositories, so offline reproducibility is not guaranteed. The resulting image digest and SBOM identify what was actually built. No public job rebuilds it.

The runtime stage bypasses the build cache so package upgrades run for each build, without passing a CI identifier into image history. Each build retains the original manifest and config as private evidence, verifies their digests and candidate labels, and rejects known staging metadata in the config. Assembly and publication recheck those original bytes against qualification. The public provenance records the config digest and metadata check; it does not include the private files. This check covers known markers and does not replace manual disclosure review.

Each native amd64 and arm64 runner checks the embedded version, container healthcheck, YAML/environment port precedence, default loopback listener, explicit network opt-in and aggregate degraded readiness with a provider unavailable at startup. It also verifies the application's actual UID/GID, supplementary groups, graceful shutdown and startup as an explicit non-root user with a read-only root filesystem. Trivy scans each exact digest. HIGH/CRITICAL findings with available fixes block qualification except for the reviewed `.trivyignore` entries; this is not a claim of zero vulnerabilities. The separate Go vulnerability gate retains its own narrower reachability and expiry policy.

The runner reads `dnsweaver upgrade producers` from the image and records its version, warning producer list and reviewed-import producer. Assembly compares both reports with the version and the exact list in `ci/release-inputs.json`. Before qualifying a 4.0 or later tag, verify the delivered warning version and set its exact release tag, including the leading `v`, in the binary's build binding and the release inputs. Private builds can qualify with an empty list and hold warning-generated evidence.

Only after both architectures pass does `release:assemble` create an index containing those two digests. It updates the staging registry's `sha-<short-commit>` convenience alias and advances `edge` only for the default branch. These development aliases may move after a rebuild; qualification always uses the immutable digest. Its artifacts contain the private promotion plan and scan reports, plus these public files:

- `provenance.json`: source commit, index and architecture digests, base inputs, runtime checks, scan evidence hashes and SBOM hashes.
- `sbom-amd64.cdx.json` and `sbom-arm64.cdx.json`: CycloneDX inventories with private staging names and optional repository tags removed. Leftover staging tags block qualification; image digests, package versions and license information are retained.
- `dnsweaver-<version>-linux-amd64.tar.gz` and `dnsweaver-<version>-linux-arm64.tar.gz`: native Linux archives containing the binary from each qualified image and the license. For a tag, `<version>` includes the leading `v`.
- `SHA256SUMS`: checksums for all five files above.

The provenance is an unsigned declared build record. It is not a signature or a SLSA attestation. Signing is a separate policy decision; the pipeline does not imply identity verification that it does not perform. Preserve the private CI artifacts before their 30-day expiry if qualification or publication will be delayed.

## Job admission

| Pipeline input | Source checks | Both image builds and qualification | Public promotion |
|---|---|---|---|
| Main, a supported feature/fix branch or merge request changing Go, Docker, release scripts or input locks | Required | Required | Absent |
| Documentation-only change | Not selected by GitLab source rules | Absent | Absent |
| Stable `vX.Y.Z` tag | Required | Required | Blocking manual job |
| `vX.Y.Z-rc.N` or `vX.Y.Z-beta.N` prerelease tag | Required | Required | Blocking manual job; moves only the `rc` alias, never `latest` |
| Other tag, including any other suffix such as `vX.Y.Z-foo` | Checks may be admitted; semantic-version validation rejects image qualification | Cannot publish | Unavailable. A tag with a leading zero can show the manual job, but qualification blocks it. |

GitHub PR checks also run the nonpublishing release fixtures. GitLab's configuration lint is a separate syntax/dependency check; actual candidate job results establish execution.

## Cut a release

For a major release candidate, follow [Release candidates](#release-candidates) for the branch and changelog in steps 1 and 2. Leave the draft PR open. Check the GitHub CI results before tagging the commit on the release branch. The mirror sends the tag to GitLab, where both architecture jobs qualify it.

1. Merge the source changes and verify the exact commit on both forges. Investigate failed jobs; a successful mirror only proves the Git push succeeded.
2. Prepare a version/changelog PR with migration instructions. Preview the pending `changes/` fragments with `uv run --no-project --with towncrier==26.9.0 towncrier build --draft --version X.Y.Z`, then build the reviewed entry with the same command without `--draft` and with `--yes`. Review the generated `CHANGELOG.md`, update version references and review the public release notes. From 3.7.0 on, a minor or major release's entry must open with a Highlights section, and a major release's entry must also have Migration notes; see "Changelog entries" below. Merge and qualify that exact source. The Go version comes from the release tag; preparing notes does not create a release.
3. With maintainer approval, create the public `vX.Y.Z` tag or a `vX.Y.Z-rc.N` or `vX.Y.Z-beta.N` prerelease tag. No other tag shape is a release. The existing mirror starts the GitLab tag pipeline. Tag images report that version; branch candidates report `sha-<commit>`.
4. Verify both architecture results, scans, the assembled index and public evidence. Review the actual manifests and configs, including history, environment and labels, as well as public asset contents for staging names or other private material. Source CI alone does not satisfy this step.
5. With publication approval, run the blocking manual `github:release` job. It requires the existing public tag to resolve to the qualified commit. It copies the qualified index and images to the public version tags, creates or resumes a matching draft, verifies uploaded asset digests and publishes the release. Stable releases then advance eligible public and staging container `vX.Y`, `vX` and `latest` tags according to the container alias contract below. GitHub's latest-release pointer follows the same global stable-version ordering as container `latest`. For a prerelease, only `rc` is eligible to move, subject to the checks in the alias contract below. The Helm chart is published by a separate job that starts after this one succeeds; see "Helm chart" below.
6. Pull the public version by digest from each registry, verify its platforms and version, download and check the release evidence, and read back all intended aliases. Publication does not deploy the service. Then check [Homebrew and the other listings](#homebrew-and-other-listings). The optional Docker Hub description sync is a separate manual job after review of its copy.

CI needs registry write credentials for private staging, a GitHub token with release and GHCR publication access, and Docker Hub publication credentials. Credentials are supplied as protected CI variables. Do not put tokens in commands, artifacts, notes or Git remotes. The Docker auth directory is excluded from image context and removed by the CI cleanup step.

## Changelog entries

Each user-visible change adds a fragment `changes/+<slug>.<type>.md`; towncrier assembles the entry. Besides the Keep a Changelog types (`added`, `changed`, `deprecated`, `removed`, `fixed`, `security`), two types open an entry as prose, in this order:

| Fragment type | Section | Written as |
|---|---|---|
| `highlights` | Highlights | One short fragment per release, in plain words: what the release does for the person running it. |
| `migration` | Migration notes | One fragment per change that needs user action, written in the same merge request as the change. Say what to check and what to do. |

`ci/changelog-template.md` renders those two types as paragraphs, not bullets, and leaves every other type as it was.

`release:assemble` and `github:release` run `check_release_notes` in `scripts/release.py` against the tag's entry and refuse the release when it does not meet the following rules. The rules apply from 3.7.0 on, to every version whose patch number is 0 (each minor and major release, and each of their release candidates). Patch releases are exempt.

- The entry opens with a non-empty `### Highlights` section, with no text before it.
- A major release (`X.0.0`) has a non-empty `### Migration notes` section straight after Highlights. A minor release may leave Migration notes out when nothing needs user action. If it has one, the section is not empty.
- The generated sections (Added, Changed and the rest) follow.

For a hand edit of an entry, keep the `###` headings exactly as above.

## Release candidates

A release candidate (`vX.Y.Z-rc.N`) is a build for people who want to test the next version before it ships. A beta (`vX.Y.Z-beta.N`) works the same way. The release script accepts `vX.Y.Z`, `vX.Y.Z-beta.N` and `vX.Y.Z-rc.N` only, with `N` starting at 1; any other tag fails qualification and publishes nothing.

An RC is qualified and published by the same jobs as a stable release, with these differences:

- The GitHub release is marked as a prerelease and never becomes the latest release.
- The images publish under the exact `vX.Y.Z-rc.N` tag. The moving `rc` alias advances only when the candidate qualifies under the alias contract below. `latest`, `vX.Y` and `vX` track stable releases.
- The Helm chart uses the release tag without its `v` and requires `artifacthub.io/prerelease: "true"` in `Chart.yaml`. Pass the matching chart version to Helm, for example `--version 4.0.0-rc.2` for `v4.0.0-rc.2`.
- The manual Docker Hub description sync is available on stable tags and when either description file changes on the default branch. Prerelease tags omit the job.

To try an RC, pull the exact tag (`ghcr.io/maxfield-allison/dnsweaver:v4.0.0-rc.2`) or install the matching chart with `--version 4.0.0-rc.2`. The `rc` alias can point to a beta, release candidate or stable release.

**Branch for RCs of a major release.** The documentation site and the README people see first are built from `main`. Keep `main` on the current stable release while candidates for the next major are out: commit the candidate to a `release/X.0` branch, open a draft pull request from it to `main` so the CI checks run, and tag the commit on that branch. Fixes for the next candidate go to the same branch. Merge it to `main` when `X.0.0` ships. A candidate's documentation is in the repository at its tag.

**Changelog for RCs.** Each RC has its own `## [X.Y.Z-rc.N]` entry, because the release job reads the entry for the exact tag. Build it with the fragments kept, so the next candidate and the final release can use them again:

```sh
uv run --no-project --with towncrier==26.9.0 towncrier build --version X.Y.Z-rc.N --keep
```

Each RC entry lists everything since the last stable release. For the final release, delete the `## [X.Y.Z-rc.N]` entries from `CHANGELOG.md`, then run the normal build without `--keep`. That writes the one `## [X.Y.Z]` entry, with all the Highlights and Migration notes, and removes the fragments. RC entries do not stay in the changelog.

## Helm chart

The `github:chart` job publishes the chart in `deploy/helm/dnsweaver` to `oci://ghcr.io/maxfield-allison/charts/dnsweaver`, so `helm install dnsweaver oci://ghcr.io/maxfield-allison/charts/dnsweaver --version X.Y.Z` works. `release:assemble` checks the chart version, `appVersion`, prerelease flag, image tags and release-notes references before public image promotion. After the manual `github:release` job succeeds, `github:chart` starts on its own, logs in to GHCR and publishes with `python3 scripts/release.py publish-chart`. It shares the `public-release` resource group and installs Helm and ORAS at the versions pinned, with SHA-256 checksums, in `scripts/install-chart-tools.sh`. OCI chart publishing starts with v3.7.1; earlier releases have no published chart and install from a clone.

Release preparation updates `Chart.yaml` along with the changelog: `version` is the tag without its `v`, `appVersion` is the tag, and the Artifact Hub annotations (`artifacthub.io/prerelease`, `images`, `changes` and the release-notes links) describe the new tag. `release:assemble` and `github:chart` compare these with the tag, so a mismatch, including a stale tag left in the annotations, fails `release:assemble` before the pipeline promotes the public images or publishes the GitHub release. The check reads each `image:` line of the `artifacthub.io/images` annotation without its trailing YAML comment or its quotes, so a stale tag followed by a comment is still caught. An `image:` line it cannot read, such as an empty or comment-only value, a value with a space, or an image written in a flow mapping, fails the release instead of being skipped; write each image as `image: <reference>` on its own line. A prerelease tag publishes a prerelease chart version and needs `artifacthub.io/prerelease` set to `"true"`. The `changes` annotation must link to the release notes for the tag in at least one entry; the check cannot compare its text with the changelog, so review it by hand.

Publication treats a chart version as immutable. The job packages the chart, then reads the registry before writing. A version already published with the same chart archive digest is not pushed again, and the job still refreshes the `artifacthub.io` tag and records `release/chart.json`. A version published with a different digest fails during planning, before the job writes anything to the registry, so it does not refresh the tag. The registry read fails closed. The job treats the version as absent only when skopeo's whole reply is one line that is a missing-resource error: "manifest unknown" or "name unknown" (also written `MANIFEST_UNKNOWN` or `NAME_UNKNOWN`), with at most the registry's standard detail for that code. Skopeo's own wrapping is accepted around it, namely a log prefix, `Error parsing image name "docker://<reference>"` and `reading manifest <tag> in <repository>`, but the reply does not have to name the chart reference. Any other reply, including one with a denial, a timeout or another clause, stops the job with a fixed message that does not repeat the registry's text. A chart lookup must establish that the version is absent before the job pushes it. The chart is pushed after the images and release, so it never references an image that is not yet public.

Packaging is reproducible, which lets a rerun on a fresh runner produce the same digest. Helm records each file's modification time in the archive, and a fresh checkout stamps every file with the checkout time. The job therefore copies the chart to a temporary directory, sets every file and directory time in the copy to the tag commit's time and packages the copy. With that and the pinned Helm version, two packagings of the same commit produce byte-identical archives. If the pinned Helm changes, confirm that two packagings of the same source from different checkouts match before relying on reruns.

The job then pushes `deploy/helm/artifacthub-repo.yml` with ORAS to the `artifacthub.io` tag of the chart repository so Artifact Hub can verify ownership. That tag is overwritten each release. `release/chart.json` records the source commit, version, chart reference, chart archive digest, chart manifest digest, whether the chart was pushed or already published (or the job failed), and the Artifact Hub metadata digest. It is separate from `release/publication.json`, which covers the images and the GitHub release.

**First publication.** The first push creates the GHCR package `charts/dnsweaver` as private. Make it public once, in the package settings on GitHub, so anonymous `helm install` works and Artifact Hub can list it; check its visibility after the first run.

**Rerun guidance.** `github:chart` is safe to rerun at any point: an identical published chart is not pushed again and the Artifact Hub tag is refreshed. If it fails, read the log first. A different-digest failure means the same chart version was published from different content; do not delete or overwrite it, cut a new patch release instead. If the lookup fails, check registry availability and connectivity, the package name and the job's read access before rerunning. The images and release stay published in every case.

## Homebrew and other listings

Homebrew builds dnsweaver from the source archive of a public Git tag. Its bot looks for a new tag several times a day and proposes the update without any step on our side. That makes the tag the release for Homebrew users: a tag whose images fail to publish can still reach them, and v3.7.0 did.

Before creating a public tag:

- Build [the formula](https://github.com/Homebrew/homebrew-core/blob/HEAD/Formula/d/dnsweaver.rb) from the candidate source and run its test. The test expects `dnsweaver --version` to print the version, and `dnsweaver --validate` to fail with "no providers configured" when no provider is set. A change to either needs a change to the formula.
- Finish every check that can run on the commit, so that a pushed tag is unlikely to fail.

Within a day after a stable release, compare each listing with the newest release:

| Listing | How it updates | What to check |
|---|---|---|
| [Homebrew](https://formulae.brew.sh/formula/dnsweaver) | Its bot follows the public tags | The formula shows the new version. If the update failed, a maintainer answers on Homebrew's pull request. |
| Artifact Hub | It reads the published Helm chart | The new chart version and its release notes are listed. |
| Unraid Community Applications | The feed lists the DNSweaver template, whose Repository field uses `maxamill/dnsweaver:latest` | Read back the current template and verify that its image tag resolves to the expected stable digest. |

Add a row for AUR if a package is published. Add rows for other listings as they appear.

## Container alias contract

Consumers may pin immutable `vX.Y.Z` images, a minor stream such as `v3.4`, a major stream such as `v3`, or `latest`. Promotion owns these pointers on GHCR, Docker Hub and the staging registry; changing this policy requires maintainer review. Every pointer copies the same qualified index by digest, without rebuilding.

Stable versions use strict SemVer integer components without leading zeroes. Published, non-draft, non-prerelease GitHub releases establish the ordered set of stable versions. A candidate updates `vX.Y` only when it is the greatest version in that minor stream, `vX` only when greatest in that major stream, and container/GitHub `latest` only when greatest overall. Equal versions permit retries. For example, publishing `v3.3.5` after `v3.4.0` can advance `v3.3` but cannot rewind `v3` or `latest`. Prereleases never change `vX.Y`, `vX`, `latest` or GitHub's latest-release pointer. Unprefixed major/minor aliases are not published.

The `rc` alias can advance for the highest version by SemVer, counting the candidate and non-draft GitHub releases tagged `vX.Y.Z`, `vX.Y.Z-beta.N` or `vX.Y.Z-rc.N`. For example, `v4.0.0-beta.2` sorts below `v4.0.0-rc.1`, which sorts below `v4.0.0`. Once `v4.0.0-rc.1` is published, `v3.7.1` is ineligible to move `rc`.

For an eligible candidate, promotion checks `rc` in each registry. If the alias exists, the job reads the OCI version metadata from the image at the alias's current digest. Only a strictly newer SemVer can move that registry's alias. An equal or older candidate leaves it in place. If the job cannot establish the version behind an existing alias, promotion stops before any public writes. If the registry confirms the alias is absent, the job can create it. The journal records the previous digest for each intended move, or `null` for a new alias. A new alias can remain at the candidate if a later promotion step fails.

Before public writes, promotion inspects every immutable version destination and rejects any conflicting digest or failed inspection, including on a later registry. The final immutable copy checks again to catch a destination changing after inspection. The private publication journal records each eligible full registry alias and its previous digest independently in `previous_aliases`; JSON `null` means a confirmed missing manifest, never a failed read. Authorization, transport and unexpected inspection failures stop publication. When `latest` is eligible, existing container `latest` pointers and GitHub's latest-release ID remain required rollback targets; initial bootstrap is a separate operator action. Journal phases are `prepared`, `release-published`, `complete`, and `latest-update-failed` (the existing failure-phase name is retained for compatibility). Failure records `rollback_failures` and `retained_new_aliases` as full references. Promotion attempts to restore preexisting pointers after an ambiguous failed write and records any failed rollback. Each compensation records ordinary failures, including malformed protocol read-back, and continues restoring the other pointers; the original promotion error is preserved. A first-time alias cannot be removed safely by digest because it shares immutable version content: after a failed promotion it may remain pointing at the published candidate, and the journal names every such attempted alias for read-back. Retry the same qualified candidate and inspect the journal before recovery.

## Failure, retry and rollback

Publication is serialized by the `public-release` resource group. Keep that serialization when performing operator recovery. Never overwrite a conflicting version tag or move a public Git tag to make a failed pipeline pass.

An existing version tag is accepted only when its digest matches the qualified candidate. Existing release notes, prerelease status and assets must also match. A draft with partially uploaded matching evidence can be resumed; a conflicting asset or a published release missing evidence stops the job.

Before any public write, publication records every eligible container alias's previous digest (or confirmed absence for a first-time major, minor or `rc` alias) and, when eligible, GitHub's previous latest-release ID in `release/publication.json`. A missing required `latest` rollback target stops publication. Public version tags can remain after a draft/upload failure, but mutable aliases have not moved. Retry the same candidate and evidence rather than rebuilding or deleting tags.

If advancing a mutable alias or GitHub latest fails, the job attempts to restore every potentially changed preexisting registry pointer and the GitHub pointer, then records any failed compensations and any attempted first-time aliases retained at the candidate. These separate services cannot provide an atomic transaction: interrupted processes or failed rollback calls require operator recovery. Preserve the journal, inspect every recorded pointer, restore the recorded previous digests/ID if needed, and read them back before retrying. The immutable version tags and published release remain available for diagnosis. A rerun after rebuilding different image bytes must fail on those existing tags.

Run the nonpublishing failure fixtures with:

```sh
python3 -m unittest discover -s scripts -p test_release.py -v
```

They exercise mismatched source/digests, interrupted uploads, conflicting tags/assets, major/minor channel ordering, the `rc` alias across prereleases and stable releases, tag validation, the Highlights and Migration notes check, first-time aliases, partial alias updates, rollback and retry. Fixtures are not proof of registry permissions or successful production publication; the post-publication read-back remains required.
