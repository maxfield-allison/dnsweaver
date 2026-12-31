"""Exercise promotion failures without credentials, a daemon or public writes."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import subprocess
import tarfile
import unittest
from unittest.mock import patch
import urllib.error

import release as r

SOURCE = "a" * 40
NEW = "sha256:" + "b" * 64
OLD = "sha256:" + "c" * 64
REPOS = ["ghcr.io/example/dnsweaver", "docker.io/example/dnsweaver"]


def metadata_fixture(arch="amd64", history=None, version="v3.0.0"):
    config = {
        "architecture": arch,
        "os": "linux",
        "config": {
            "Labels": {
                "org.opencontainers.image.revision": SOURCE,
                "org.opencontainers.image.version": version,
                "org.opencontainers.image.source": "https://github.com/maxfield-allison/dnsweaver",
            }
        },
        "history": history or [{"created_by": "RUN apk upgrade --no-cache # buildkit"}],
    }
    config_bytes = json.dumps(config).encode()
    manifest_bytes = json.dumps(
        {
            "schemaVersion": 2,
            "config": {
                "digest": r.digest(config_bytes),
                "size": len(config_bytes),
            },
        }
    ).encode()
    image = {
        "source": SOURCE,
        "version": version,
        "arch": arch,
        "digest": r.digest(manifest_bytes),
        "image": "staging.invalid/example/dnsweaver@" + r.digest(manifest_bytes),
    }
    return manifest_bytes, config_bytes, image


class FakeRegistry:
    def __init__(self, plan):
        self.values = {plan["image"]: NEW}
        for repo in REPOS:
            self.values[repo + ":latest"] = OLD
            self.values[repo + "@" + OLD] = OLD
        self.writes = []
        self.fail = None
        self.versions = {}

    def resolve(self, ref):
        return self.values[ref]

    def optional_resolve(self, ref, *, strict=False):
        return self.values.get(ref)

    def image_version(self, ref):
        if ref not in self.versions:
            raise ValueError("image version metadata is missing")
        return self.versions[ref]

    def copy(self, source, destination):
        self.values[destination] = self.resolve(source)
        self.writes.append(destination)
        # Model an ambiguous failure AFTER the registry accepted the write.
        if self.fail == destination:
            self.fail = None
            raise RuntimeError("interrupted response")

    def immutable_copy(self, source, destination):
        repository, version = destination.rsplit(":", 1)
        self.versions[repository + "@" + self.resolve(source)] = version
        if destination in self.values:
            if self.values[destination] != self.resolve(source):
                raise ValueError("conflicting immutable tag")
            return
        self.copy(source, destination)


class FakeGitHub:
    def __init__(self):
        self.source = SOURCE
        self.latest_id = 1
        self.versions = ["v2.9.0"]
        self.fail = None
        self.release = {"id": 2, "draft": True}

    def tag_commit(self, version):
        return self.source

    def prepare(self, plan, notes, assets):
        if self.fail == "upload":
            raise RuntimeError("upload failed")
        return self.release

    def publish(self, release):
        if self.fail == "publish":
            raise RuntimeError("publish failed")
        release["draft"] = False

    def published_versions(self):
        return self.versions

    def latest(self):
        return self.latest_id

    def set_latest(self, release_id):
        self.latest_id = release_id
        if self.fail == "latest":
            self.fail = None
            raise RuntimeError("latest response failed")


class RegistryImageVersionTests(unittest.TestCase):
    def test_index_annotation_supplies_version(self):
        registry = r.Registry()
        raw = json.dumps({"manifests": [], "annotations": {r.OCI_VERSION: "4.0.0"}}).encode()
        with patch.object(registry, "raw", return_value=raw), patch.object(registry, "config") as config:
            self.assertEqual(registry.image_version(REPOS[0] + "@" + r.digest(raw)), "4.0.0")
        config.assert_not_called()

    def test_image_index_reads_digest_bound_configs_and_rejects_disagreement(self):
        registry = r.Registry()
        repo = REPOS[0] + "@"
        for arm_version in ("v4.0.0-rc.10", "v4.0.0-rc.9"):
            with self.subTest(arm_version=arm_version):
                configs = {}
                manifests = {}
                for arch, version in zip(r.ARCHES, ("v4.0.0-rc.10", arm_version), strict=True):
                    config = json.dumps({"architecture": arch, "config": {"Labels": {r.OCI_VERSION: version}}}).encode()
                    raw = json.dumps({"config": {"digest": r.digest(config)}}).encode()
                    configs[repo + r.digest(raw)] = config
                    manifests[repo + r.digest(raw)] = raw
                index = json.dumps({"manifests": [{"digest": ref.split("@")[1]} for ref in manifests]}).encode()
                ref = repo + r.digest(index)
                manifests[ref] = index
                with (
                    patch.object(registry, "raw", side_effect=manifests.__getitem__),
                    patch.object(registry, "config", side_effect=configs.__getitem__),
                ):
                    if arm_version == "v4.0.0-rc.10":
                        self.assertEqual(registry.image_version(ref), "v4.0.0-rc.10")
                    else:
                        with self.assertRaisesRegex(ValueError, "no consistent version"):
                            registry.image_version(ref)

    def test_ambiguous_missing_manifest_error_is_not_absence_for_rc(self):
        result = subprocess.CompletedProcess([], 1, "", "manifest unknown or access denied")
        with patch.object(r, "run", return_value=result), self.assertRaisesRegex(RuntimeError, "rc promotion refused"):
            r.rc_alias_digest(r.Registry(), REPOS[0], "v4.0.0")


class PromotionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.journal = Path(self.tmp.name) / "publication.json"
        self.plan = {"source": SOURCE, "version": "v3.0.0", "image": "staging.invalid/dnsweaver@" + NEW, "digest": NEW}
        self.registry = FakeRegistry(self.plan)
        self.github = FakeGitHub()

    def promote(self):
        r.promote(self.plan, REPOS, self.github, self.registry, "notes", [], self.journal)

    def assert_latest(self, wanted):
        for repo in REPOS:
            self.assertEqual(self.registry.resolve(repo + ":latest"), wanted)

    def test_success_and_retry(self):
        self.promote()
        self.assert_latest(NEW)
        self.assertEqual(self.github.latest(), 2)
        writes = list(self.registry.writes)
        self.promote()
        self.assertEqual(self.registry.writes, writes + [p + ":" + alias for p in REPOS for alias in ("v3.0", "v3", "latest")])
        self.assertEqual(r.read_json(self.journal)["phase"], "complete")

    def test_tag_mismatch_has_no_writes(self):
        self.github.source = "d" * 40
        with self.assertRaises(ValueError):
            self.promote()
        self.assertFalse(self.registry.writes)

    def test_conflicting_version_never_overwritten(self):
        destination = REPOS[0] + ":v3.0.0"
        self.registry.values[destination] = OLD
        with self.assertRaises(ValueError):
            self.promote()
        self.assert_latest(OLD)
        self.assertEqual(self.registry.values[destination], OLD)
        self.assertTrue(self.github.release["draft"])

    def test_upload_or_publication_failure_leaves_latest(self):
        for failure in ("upload", "publish"):
            with self.subTest(failure=failure):
                self.github.fail = failure
                with self.assertRaises(RuntimeError):
                    self.promote()
                self.assert_latest(OLD)
                self.assertEqual(self.github.latest(), 1)
        self.github.fail = None
        self.promote()
        self.assert_latest(NEW)

    def test_latest_partial_write_rolls_back_both_registries(self):
        self.registry.fail = REPOS[1] + ":latest"
        with self.assertRaises(RuntimeError):
            self.promote()
        self.assert_latest(OLD)
        self.assertEqual(self.github.latest(), 1)
        self.assertEqual(r.read_json(self.journal)["rollback_failures"], [])
        self.promote()
        self.assert_latest(NEW)

    def test_github_latest_failure_rolls_back_every_surface(self):
        self.github.fail = "latest"
        with self.assertRaises(RuntimeError):
            self.promote()
        self.assert_latest(OLD)
        self.assertEqual(self.github.latest(), 1)

    def test_prerelease_never_changes_latest(self):
        self.plan["version"] = "v3.0.0-rc.1"
        self.promote()
        self.assert_latest(OLD)
        self.assertEqual(self.github.latest(), 1)

    def test_missing_rollback_target_fails_before_public_writes(self):
        del self.registry.values[REPOS[1] + ":latest"]
        with self.assertRaises(KeyError):
            self.promote()
        self.assertFalse(self.registry.writes)

    def test_digest_mismatch_fails_before_public_writes(self):
        self.registry.values[self.plan["image"]] = OLD
        with self.assertRaises(ValueError):
            self.promote()
        self.assertFalse(self.registry.writes)

    def test_stable_creates_major_and_minor_aliases_from_qualified_digest(self):
        self.promote()
        for repo in REPOS:
            for alias in ("v3.0.0", "v3.0", "v3", "latest"):
                self.assertEqual(self.registry.resolve(repo + ":" + alias), NEW)
            self.assertNotIn(repo + ":3", self.registry.values)
        state = r.read_json(self.journal)
        self.assertIsNone(state["previous_aliases"][REPOS[0] + ":v3"])
        self.assertEqual(state["previous_aliases"][REPOS[0] + ":latest"], OLD)

    def test_new_patch_advances_existing_major_and_minor_aliases(self):
        self.plan["version"] = "v3.4.1"
        self.github.versions = ["v3.4.0"]
        for repo in REPOS:
            self.registry.values[repo + ":v3"] = OLD
            self.registry.values[repo + ":v3.4"] = OLD
        self.promote()
        for repo in REPOS:
            for alias in ("v3.4.1", "v3.4", "v3", "latest"):
                self.assertEqual(self.registry.resolve(repo + ":" + alias), NEW)
        self.assertEqual(self.github.latest(), 2)

    def test_existing_aliases_restore_their_independent_digests(self):
        other = "sha256:" + "e" * 64
        for repo in REPOS:
            self.registry.values[repo + ":v3"] = OLD
            self.registry.values[repo + ":v3.0"] = other
            self.registry.values[repo + ":rc"] = other
            self.registry.values[repo + "@" + other] = other
            self.registry.versions[repo + "@" + other] = "v2.9.0"
        self.registry.fail = REPOS[1] + ":latest"
        with self.assertRaises(RuntimeError):
            self.promote()
        for repo in REPOS:
            self.assertEqual(self.registry.resolve(repo + ":v3"), OLD)
            self.assertEqual(self.registry.resolve(repo + ":v3.0"), other)
            self.assertEqual(self.registry.resolve(repo + ":rc"), other)
        self.assertEqual(r.read_json(self.journal)["retained_new_aliases"], [])

    def test_partial_first_alias_write_is_retained_and_reported(self):
        self.registry.fail = REPOS[0] + ":v3"
        with self.assertRaises(RuntimeError):
            self.promote()
        state = r.read_json(self.journal)
        self.assertEqual(state["retained_new_aliases"], [REPOS[0] + ":v3", REPOS[0] + ":v3.0"])
        self.assertEqual(state["rollback_failures"], [])
        self.assertEqual(self.registry.resolve(REPOS[0] + ":v3"), NEW)
        self.assert_latest(OLD)
        self.promote()
        self.assert_latest(NEW)

    def test_alias_read_error_stops_before_any_public_write(self):
        with (
            patch.object(self.registry, "optional_resolve", side_effect=RuntimeError("unauthorized")),
            self.assertRaisesRegex(RuntimeError, "unauthorized"),
        ):
            self.promote()
        self.assertEqual(self.registry.writes, [])
        self.assertTrue(self.github.release["draft"])

    def test_backport_advances_only_its_minor_stream(self):
        self.plan["version"] = "v3.3.5"
        self.github.versions = ["v3.3.4", "v3.4.0"]
        for repo in REPOS:
            self.registry.values[repo + ":v3"] = OLD
            self.registry.values[repo + ":v3.3"] = OLD
        self.promote()
        for repo in REPOS:
            self.assertEqual(self.registry.resolve(repo + ":v3.3"), NEW)
            self.assertEqual(self.registry.resolve(repo + ":v3"), OLD)
        self.assert_latest(OLD)
        self.assertEqual(self.github.latest(), 1)

    def test_older_major_can_advance_its_own_stream(self):
        self.plan["version"] = "v2.10.0"
        self.github.versions = ["v2.9.9", "v3.4.0"]
        self.promote()
        for repo in REPOS:
            self.assertEqual(self.registry.resolve(repo + ":v2.10"), NEW)
            self.assertEqual(self.registry.resolve(repo + ":v2"), NEW)
        self.assert_latest(OLD)
        self.assertEqual(self.github.latest(), 1)

    def test_older_patch_cannot_rewind_any_stream(self):
        self.plan["version"] = "v3.0.0"
        self.github.versions = ["v3.0.1"]
        self.promote()
        self.assertEqual(self.registry.writes, [repo + ":v3.0.0" for repo in REPOS])
        self.assert_latest(OLD)

    def alias_writes(self, version, published):
        """Promote `version` and return the mutable aliases written on the first registry."""
        self.plan["version"] = version
        self.github.versions = published
        self.registry.writes.clear()
        self.promote()
        prefix = REPOS[0] + ":"
        return [w[len(prefix):] for w in self.registry.writes if w.startswith(prefix) and w != prefix + version]

    def test_prerelease_moves_only_the_rc_alias(self):
        self.assertEqual(self.alias_writes("v3.1.0-rc.1", ["v3.0.0"]), ["rc"])
        for repo in REPOS:
            self.assertEqual(self.registry.resolve(repo + ":rc"), NEW)
        self.assert_latest(OLD)
        self.assertEqual(self.github.latest(), 1)
        self.assertEqual(r.read_json(self.journal)["previous_aliases"], {repo + ":rc": None for repo in REPOS})

    def test_rc_one_of_a_new_major_moves_rc_but_no_stream(self):
        self.assertEqual(self.alias_writes("v4.0.0-rc.1", ["v3.7.0"]), ["rc"])
        for repo in REPOS:
            self.assertNotIn(repo + ":v4", self.registry.values)
            self.assertNotIn(repo + ":v4.0", self.registry.values)
        self.assert_latest(OLD)

    def test_rc_two_moves_rc_past_rc_one(self):
        for repo in REPOS:
            self.registry.values[repo + ":rc"] = OLD
            self.registry.versions[repo + "@" + OLD] = "v4.0.0-rc.1"
        self.assertEqual(self.alias_writes("v4.0.0-rc.2", ["v3.7.0", "v4.0.0-rc.1"]), ["rc"])
        for repo in REPOS:
            self.assertEqual(self.registry.resolve(repo + ":rc"), NEW)

    def test_stable_after_rcs_moves_streams_latest_and_rc(self):
        self.assertEqual(self.alias_writes("v4.0.0", ["v3.7.0", "v4.0.0-rc.1", "v4.0.0-rc.2"]), ["v4.0", "v4", "latest", "rc"])
        self.assertEqual(self.github.latest(), 2)

    def test_stable_patch_beside_a_newer_rc_moves_latest_but_not_rc(self):
        for repo in REPOS:
            self.registry.values[repo + ":rc"] = OLD
        self.assertEqual(self.alias_writes("v3.7.1", ["v3.7.0", "v4.0.0-rc.2"]), ["v3.7", "v3", "latest"])
        for repo in REPOS:
            self.assertEqual(self.registry.resolve(repo + ":rc"), OLD)

    def test_stable_patch_of_an_older_line_leaves_rc_and_latest(self):
        for repo in REPOS:
            self.registry.values[repo + ":rc"] = OLD
        self.assertEqual(self.alias_writes("v3.7.1", ["v3.7.0", "v4.0.0"]), ["v3.7", "v3"])
        for repo in REPOS:
            self.assertEqual(self.registry.resolve(repo + ":rc"), OLD)
        self.assert_latest(OLD)
        self.assertEqual(self.github.latest(), 1)

    def test_older_rc_retry_does_not_rewind_rc(self):
        self.assertEqual(self.alias_writes("v4.0.0-rc.1", ["v3.7.0", "v4.0.0-rc.2"]), [])

    def test_rc_uses_each_registrys_version_when_github_history_is_missing(self):
        for repo, version in zip(REPOS, ("4.0.0", "v4.0.0-beta.9"), strict=True):
            self.registry.values[repo + ":rc"] = OLD
            self.registry.versions[repo + "@" + OLD] = version
        self.assertEqual(self.alias_writes("v4.0.0-rc.1", ["v3.7.0"]), [])
        self.assertEqual(self.registry.resolve(REPOS[0] + ":rc"), OLD)
        self.assertEqual(self.registry.resolve(REPOS[1] + ":rc"), NEW)

    def test_missing_rc_version_fails_before_writes(self):
        self.plan["version"] = "v4.0.0-rc.1"
        self.registry.values[REPOS[1] + ":rc"] = OLD
        with self.assertRaisesRegex(RuntimeError, "cannot establish.*rc"):
            self.promote()
        self.assertEqual(self.registry.writes, [])
        self.assertTrue(self.github.release["draft"])

    def test_rc_read_failure_stops_before_public_writes(self):
        self.plan["version"] = "v4.0.0-rc.1"
        with (
            patch.object(self.github, "published_versions", side_effect=RuntimeError("github unavailable")),
            self.assertRaisesRegex(RuntimeError, "github unavailable"),
        ):
            self.promote()
        self.assertEqual(self.registry.writes, [])

    def test_staging_receives_the_same_aliases_and_digest(self):
        staging = "staging.invalid/example/dnsweaver"
        self.registry.values[staging + ":latest"] = OLD
        self.registry.values[staging + "@" + OLD] = OLD
        r.promote(self.plan, REPOS + [staging], self.github, self.registry, "notes", [], self.journal)
        for alias in ("v3.0.0", "v3.0", "v3", "latest", "rc"):
            self.assertEqual(self.registry.resolve(staging + ":" + alias), NEW)

    def test_late_alias_read_error_also_stops_before_writes(self):
        with (
            patch.object(self.registry, "optional_resolve", side_effect=[None, None, OLD, OLD, RuntimeError("network unavailable")]),
            self.assertRaisesRegex(RuntimeError, "cannot establish.*rc") as raised,
        ):
            self.promote()
        self.assertEqual(str(raised.exception.__cause__), "network unavailable")
        self.assertEqual(self.registry.writes, [])
        self.assertTrue(self.github.release["draft"])

    def test_failed_compensation_is_recorded_without_skipping_other_aliases(self):
        for repo in REPOS:
            for alias in ("v3.0", "v3"):
                self.registry.values[repo + ":" + alias] = OLD
        original = self.registry.copy

        def fail_restore(source, destination):
            if source.endswith("@" + OLD) and destination == REPOS[0] + ":v3":
                raise RuntimeError("rollback unavailable")
            return original(source, destination)

        self.github.fail = "latest"
        with (
            patch.object(self.registry, "copy", side_effect=fail_restore),
            self.assertRaisesRegex(RuntimeError, "latest response failed"),
        ):
            self.promote()
        self.assertEqual(r.read_json(self.journal)["rollback_failures"], [REPOS[0] + ":v3"])
        self.assertEqual(self.registry.resolve(REPOS[0] + ":v3"), NEW)
        self.assertEqual(self.registry.resolve(REPOS[0] + ":v3.0"), OLD)
        self.assertEqual(self.registry.resolve(REPOS[1] + ":v3"), OLD)
        self.assert_latest(OLD)

    def test_malformed_github_rollback_records_failure_and_restores_registries(self):
        for repo in REPOS:
            for alias in ("v3.0", "v3"):
                self.registry.values[repo + ":" + alias] = OLD
        original_error = RuntimeError("ambiguous GitHub latest update")

        def malformed_latest(release_id):
            self.github.latest_id = release_id
            if release_id == 2:
                raise original_error
            raise KeyError("id")

        with (
            patch.object(self.github, "set_latest", side_effect=malformed_latest),
            self.assertRaises(RuntimeError) as failure,
        ):
            self.promote()
        self.assertIs(failure.exception, original_error)
        state = r.read_json(self.journal)
        self.assertEqual(state["phase"], "latest-update-failed")
        self.assertEqual(state["rollback_failures"], ["github-latest"])
        for repo in REPOS:
            for alias in ("v3.0", "v3", "latest"):
                self.assertEqual(self.registry.resolve(repo + ":" + alias), OLD)

    def test_malformed_registry_rollback_records_failure_and_continues(self):
        for repo in REPOS:
            for alias in ("v3.0", "v3"):
                self.registry.values[repo + ":" + alias] = OLD
        original_copy = self.registry.copy
        original_error = RuntimeError("ambiguous GitHub latest update")

        def fail_latest(release_id):
            self.github.latest_id = release_id
            if release_id == 2:
                raise original_error

        def malformed_copy(source, destination):
            original_copy(source, destination)
            if source.endswith("@" + OLD) and destination == REPOS[1] + ":latest":
                raise TypeError("invalid registry read-back")

        with (
            patch.object(self.github, "set_latest", side_effect=fail_latest),
            patch.object(self.registry, "copy", side_effect=malformed_copy),
            self.assertRaises(RuntimeError) as failure,
        ):
            self.promote()
        self.assertIs(failure.exception, original_error)
        state = r.read_json(self.journal)
        self.assertEqual(state["phase"], "latest-update-failed")
        self.assertEqual(state["rollback_failures"], [REPOS[1] + ":latest"])
        for repo in REPOS:
            for alias in ("v3.0", "v3", "latest"):
                self.assertEqual(self.registry.resolve(repo + ":" + alias), OLD)
        self.assertEqual(self.github.latest(), 1)

    def test_later_conflicting_immutable_destination_prevents_every_write(self):
        self.registry.values[REPOS[1] + ":v3.0.0"] = OLD
        with self.assertRaises(ValueError):
            self.promote()
        self.assertEqual(self.registry.writes, [])
        self.assertNotIn(REPOS[0] + ":v3.0.0", self.registry.values)
        self.assertTrue(self.github.release["draft"])

    def test_later_immutable_inspection_error_prevents_every_write(self):
        original_resolve = self.registry.optional_resolve

        def unavailable_version(ref):
            if ref == REPOS[1] + ":v3.0.0":
                raise RuntimeError("registry inspection unavailable")
            return original_resolve(ref)

        with (
            patch.object(self.registry, "optional_resolve", side_effect=unavailable_version),
            self.assertRaisesRegex(RuntimeError, "registry inspection unavailable"),
        ):
            self.promote()
        self.assertEqual(self.registry.writes, [])
        self.assertNotIn(REPOS[0] + ":v3.0.0", self.registry.values)
        self.assertTrue(self.github.release["draft"])

    def test_semver_order_compares_integers_and_rejects_leading_zeroes(self):
        self.assertEqual(r.release_aliases("v3.10.0", ["v3.9.9"]), ["v3.10", "v3", "latest", "rc"])
        with self.assertRaises(ValueError):
            r.release_aliases("v03.1.0", [])

    def test_alias_table(self):
        cases = [
            ("rc.1 of a new major", "v4.0.0-rc.1", ["v3.7.0"], ["rc"]),
            ("rc.2", "v4.0.0-rc.2", ["v3.7.0", "v4.0.0-rc.1"], ["rc"]),
            ("rc.1 after rc.2", "v4.0.0-rc.1", ["v3.7.0", "v4.0.0-rc.2"], []),
            ("stable after rcs", "v4.0.0", ["v3.7.0", "v4.0.0-rc.1", "v4.0.0-rc.2"], ["v4.0", "v4", "latest", "rc"]),
            ("stable patch while only a newer rc exists", "v3.7.1", ["v3.7.0", "v4.0.0-rc.2"], ["v3.7", "v3", "latest"]),
            ("stable patch of an older line after the new major", "v3.7.1", ["v3.7.0", "v4.0.0"], ["v3.7", "v3"]),
            ("stable that is newest with no rc", "v3.7.0", ["v3.6.1"], ["v3.7", "v3", "latest", "rc"]),
            ("stable older than a newer rc", "v3.8.0", ["v3.7.0", "v3.9.0-rc.1"], ["v3.8", "v3", "latest"]),
            ("beta below an rc", "v4.0.0-beta.2", ["v4.0.0-rc.1"], []),
            ("rc above a beta", "v4.0.0-rc.1", ["v4.0.0-beta.2"], ["rc"]),
            ("rc.10 above rc.9", "v4.0.0-rc.10", ["v4.0.0-rc.9"], ["rc"]),
            ("a retry of the newest version", "v4.0.0-rc.2", ["v4.0.0-rc.2"], ["rc"]),
            ("first release ever", "v0.1.0-rc.1", [], ["rc"]),
        ]
        for label, version, published, wanted in cases:
            with self.subTest(label):
                self.assertEqual(r.release_aliases(version, published), wanted)

    def test_rc_never_moves_back_from_a_final_release_flagged_as_a_prerelease(self):
        # GitHub marks the published v4.0.0 as a prerelease afterwards; a retry of
        # v4.0.0-rc.1 must still see it and leave rc alone.
        published = [r.PublishedVersion("v3.7.0", False), r.PublishedVersion("v4.0.0", True)]
        self.assertEqual(r.release_aliases("v4.0.0-rc.1", published), [])

    def test_a_flagged_final_release_stays_out_of_the_stable_streams(self):
        published = [r.PublishedVersion("v3.7.0", False), r.PublishedVersion("v4.0.0", True)]
        self.assertEqual(r.release_aliases("v3.7.1", published), ["v3.7", "v3", "latest"])

    def test_github_enumeration_feeds_the_flagged_final_release_to_the_rc_decision(self):
        client = r.GitHub("example/dnsweaver", "fake-test-token")
        batch = [{"tag_name": "v4.0.0", "draft": False, "prerelease": True},
                 {"tag_name": "v3.7.0", "draft": False, "prerelease": False}]
        with patch.object(client, "request", return_value=batch):
            published = client.published_versions()
        self.assertEqual(r.release_aliases("v4.0.0-rc.1", published), [])

    def test_invalid_published_version_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "published version is invalid"):
            r.release_aliases("v3.0.0", ["v3.0.0-foo"])


class VersionTagTests(unittest.TestCase):
    def test_only_stable_beta_and_rc_tags_are_release_identities(self):
        valid = ["v3.7.0", "v0.1.0", "v10.20.30", "v4.0.0-rc.1", "v4.0.0-beta.1", "v4.0.0-rc.12"]
        invalid = ["4.0.0", "v4.0", "v4.0.0-foo", "v4.0.0-rc", "v4.0.0-rc.0", "v4.0.0-rc.01", "v4.0.0-rc.1.2",
                   "v4.0.0-alpha.1", "v4.0.0-RC.1", "v4.0.0-rc1", "v4.0.0-", "v04.0.0", "v4.0.0+build", "v4.0.0-rc.1-extra"]
        for tag in valid:
            with self.subTest(tag=tag):
                self.assertIsNotNone(r.VERSION.fullmatch(tag))
        for tag in invalid:
            with self.subTest(tag=tag):
                self.assertIsNone(r.VERSION.fullmatch(tag))

    def test_a_tag_with_another_suffix_is_refused_before_qualification(self):
        with patch.dict(os.environ, {"CI_COMMIT_TAG": "v4.0.0-foo", "CI_COMMIT_SHA": SOURCE}), \
                patch.object(r, "run", side_effect=lambda *args: subprocess.CompletedProcess(args, 0, SOURCE + "\n" if "rev-parse" in args else "", "")):
            with self.assertRaisesRegex(ValueError, "semantic version"):
                r.source_identity()


def entry(*sections, preamble=""):
    """Build a changelog entry body from (title, body) pairs."""
    return preamble + "".join(f"\n### {title}\n\n{body}\n" for title, body in sections)


HIGHLIGHTS = ("Highlights", "What this release does, in plain words.")
MIGRATION = ("Migration notes", "Check these settings before you upgrade.")
ADDED = ("Added", "- A thing.")


class ReleaseNotesTests(unittest.TestCase):
    def accepts(self, version, *sections, **kwargs):
        r.check_release_notes(version, entry(*sections, **kwargs))

    def refuses(self, version, message, *sections, **kwargs):
        with self.assertRaisesRegex(ValueError, message):
            r.check_release_notes(version, entry(*sections, **kwargs))

    def test_minor_needs_highlights_and_may_omit_migration_notes(self):
        self.accepts("v3.8.0", HIGHLIGHTS, ADDED)
        self.accepts("v3.8.0", HIGHLIGHTS, MIGRATION, ADDED)
        self.refuses("v3.8.0", "Highlights", ADDED)
        self.refuses("v3.8.0", "Highlights", ("Highlights", ""), ADDED)

    def test_major_needs_highlights_then_migration_notes(self):
        self.accepts("v4.0.0", HIGHLIGHTS, MIGRATION, ADDED)
        self.refuses("v4.0.0", "needs a Migration notes", HIGHLIGHTS, ADDED)
        self.refuses("v4.0.0", "empty Migration notes", HIGHLIGHTS, ("Migration notes", ""), ADDED)
        self.refuses("v4.0.0", "Highlights", MIGRATION, ADDED)

    def test_migration_notes_must_follow_highlights(self):
        self.refuses("v3.8.0", "straight after Highlights", HIGHLIGHTS, ADDED, MIGRATION)
        self.refuses("v3.8.0", "Highlights", MIGRATION, HIGHLIGHTS, ADDED)

    def test_a_minor_may_not_leave_migration_notes_empty(self):
        self.refuses("v3.8.0", "empty Migration notes", HIGHLIGHTS, ("Migration notes", " "), ADDED)

    def test_release_candidates_follow_the_rule_of_their_version(self):
        self.accepts("v3.7.0-rc.1", HIGHLIGHTS, ADDED)
        self.refuses("v3.7.0-rc.1", "Highlights", ADDED)
        self.accepts("v4.0.0-rc.2", HIGHLIGHTS, MIGRATION, ADDED)
        self.refuses("v4.0.0-rc.2", "needs a Migration notes", HIGHLIGHTS, ADDED)

    def test_patch_releases_and_releases_before_the_format_are_exempt(self):
        self.accepts("v3.7.1", ("Fixed", "- A fix."))
        self.accepts("v3.7.1-rc.1", ("Fixed", "- A fix."))
        self.accepts("v3.6.0", ADDED)
        self.accepts("v2.0.0", ADDED)

    def test_text_before_the_first_section_is_refused(self):
        self.refuses("v3.8.0", "before its first section", HIGHLIGHTS, ADDED, preamble="\nA hand-written paragraph.\n")

    def test_deeper_headings_inside_a_section_are_not_sections(self):
        body = "Intro.\n\n#### Detail\n\nMore."
        self.accepts("v3.8.0", ("Highlights", body), ADDED)

    def test_a_release_without_sections_is_refused(self):
        self.refuses("v3.8.0", "non-empty Highlights", preamble="\n")

    def test_changelog_entry_selects_the_exact_heading(self):
        text = "## [4.0.0-rc.1] - 2026-01-01\n\nrc one\n\n## [4.0.0] - 2026-02-01\n\nfinal\n\n## [3.9.0] - 2025-12-01\n\nold\n"
        self.assertEqual(r.changelog_entry("v4.0.0", text).strip(), "final")
        self.assertEqual(r.changelog_entry("v4.0.0-rc.1", text).strip(), "rc one")
        with self.assertRaisesRegex(ValueError, "no versioned changelog entry"):
            r.changelog_entry("v4.0.0-rc.2", text)

    def test_assemble_refuses_a_minor_without_highlights_before_any_build_step(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "CHANGELOG.md").write_text("## [3.8.0] - 2026-12-10\n\n### Added\n\n- A thing.\n")
            with (
                patch.dict(os.environ, {"CI_COMMIT_TAG": "v3.8.0"}),
                patch.object(r, "ROOT", root),
                patch.object(r, "source_identity", return_value=(SOURCE, "v3.8.0")),
                patch.object(r, "check_release_chart"),
                patch.object(r, "qualification") as qualification,
                patch.object(r, "run") as run,
                self.assertRaisesRegex(ValueError, "Highlights"),
            ):
                r.assemble()
        qualification.assert_not_called()
        run.assert_not_called()

    def test_publish_refuses_a_major_without_migration_notes_before_promotion(self):
        with tempfile.TemporaryDirectory() as directory:
            root, out = Path(directory), Path(directory) / "release"
            out.mkdir()
            (root / "CHANGELOG.md").write_text("## [4.0.0] - 2026-12-10\n" + entry(HIGHLIGHTS, ADDED))
            r.write_json(out / "plan.json", {"source": SOURCE, "version": "v4.0.0", "image": "staging.invalid/dnsweaver@" + NEW, "digest": NEW})
            (out / "SHA256SUMS").write_text("sums")
            r.write_json(out / "provenance.json", {})
            environment = {"RELEASE_PUBLISH": "yes", "GITHUB_REPO": "example/dnsweaver", "DOCKERHUB_USERNAME": "example",
                           "CI_REGISTRY_IMAGE": "staging.invalid/dnsweaver", "GITHUB_TOKEN": "x"}
            with (
                patch.dict(os.environ, environment),
                patch.object(r, "ROOT", root), patch.object(r, "OUT", out),
                patch.object(r, "source_identity", return_value=(SOURCE, "v4.0.0")),
                patch.object(r, "qualification", return_value=[]),
                patch.object(r, "provenance", return_value={}),
                patch.object(r, "release_assets", return_value=[]),
                patch.object(r, "checksums", return_value="sums"),
                patch.object(r, "promote") as promote,
                self.assertRaisesRegex(ValueError, "needs a Migration notes"),
            ):
                r.publish()
        promote.assert_not_called()


class RegistryAliasTests(unittest.TestCase):
    def test_missing_manifest_is_distinct_from_auth_and_network_errors(self):
        for message in ("manifest unknown", "MANIFEST_UNKNOWN", "name unknown"):
            with self.subTest(message=message), patch.object(r, "run", return_value=subprocess.CompletedProcess([], 1, "", message)):
                self.assertIsNone(r.Registry().optional_resolve("example.invalid/image:v3"))
        for message in ("unauthorized", "connection refused", "403 Forbidden", "404 Not Found"):
            with (
                self.subTest(message=message),
                patch.object(r, "run", return_value=subprocess.CompletedProcess([], 1, "", message)),
                self.assertRaises(RuntimeError),
            ):
                r.Registry().optional_resolve("example.invalid/image:v3")

    def test_existing_manifest_returns_its_actual_digest(self):
        with patch.object(r, "run", return_value=subprocess.CompletedProcess([], 0, "manifest bytes", "")):
            self.assertEqual(r.Registry().optional_resolve("example.invalid/image:v3"), r.digest(b"manifest bytes"))


class SBOMScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.private_repo = "staging.invalid/example/dnsweaver"
        self.image = {
            "source": SOURCE,
            "version": "v3.0.0",
            "arch": "amd64",
            "image": self.private_repo + "@" + NEW,
            "digest": NEW,
        }
        r.write_json(self.directory / "amd64/image.json", self.image)
        self.document = {
            "bomFormat": "CycloneDX",
            "metadata": {
                "component": {
                    "properties": [
                        {
                            "name": "aquasecurity:trivy:RepoTag",
                            "value": self.private_repo
                            + ":candidate-"
                            + SOURCE
                            + "-123-amd64",
                        },
                        {
                            "name": "aquasecurity:trivy:Reference",
                            "value": self.image["image"],
                        },
                    ],
                    "purl": "pkg:oci/dnsweaver@"
                    + NEW
                    + "?repository_url=staging.invalid%2Fexample%2Fdnsweaver",
                }
            },
            "components": [
                {
                    "name": "package",
                    "version": "1.0",
                    "licenses": [{"license": {"id": "MIT"}}],
                    "properties": [
                        {
                            "name": "aquasecurity:trivy:RepoTag",
                            "value": "candidate-" + SOURCE + "-123-amd64",
                        },
                        {"name": "package:architecture", "value": "amd64"},
                    ],
                }
            ],
        }

    def scan(self):
        def scanner(*args, **kwargs):
            if args[:3] == ("trivy", "image", "--scanners"):
                r.write_json(
                    self.directory / "amd64/scan.private.json",
                    {"CreatedAt": "2026-01-01T00:00:00Z"},
                )
            elif args[:4] == ("trivy", "image", "--format", "cyclonedx"):
                r.write_json(
                    self.directory / "amd64/sbom-amd64.cdx.json", self.document
                )
            elif args != ("trivy", "--version"):
                raise AssertionError("unexpected scanner operation")
            return subprocess.CompletedProcess(args, 0, "Version: fixture\n", "")

        with (
            patch.object(r, "OUT", self.directory),
            patch.object(r, "run", side_effect=scanner),
        ):
            r.scan("amd64")
        return r.read_json(self.directory / "amd64/sbom-amd64.cdx.json")

    def test_staging_tags_are_excluded_without_losing_package_evidence(self):
        original = copy.deepcopy(self.document)
        actual = self.scan()
        public_repo = "ghcr.io/maxfield-allison/dnsweaver"
        self.assertEqual(
            actual["metadata"]["component"]["properties"],
            [
                {
                    "name": "aquasecurity:trivy:Reference",
                    "value": public_repo + "@" + NEW,
                }
            ],
        )
        self.assertEqual(
            actual["metadata"]["component"]["purl"],
            "pkg:oci/dnsweaver@"
            + NEW
            + "?repository_url=ghcr.io%2Fmaxfield-allison%2Fdnsweaver",
        )
        self.assertEqual(
            actual["components"],
            [
                {
                    "name": "package",
                    "version": "1.0",
                    "licenses": [{"license": {"id": "MIT"}}],
                    "properties": [{"name": "package:architecture", "value": "amd64"}],
                }
            ],
        )
        self.assertEqual(self.document, original)
        self.assertEqual(r.read_json(self.directory / "amd64/image.json"), self.image)
        qualified = r.read_json(self.directory / "amd64/qualified.json")
        self.assertEqual(
            qualified["sbom"]["sha256"],
            r.digest((self.directory / "amd64/sbom-amd64.cdx.json").read_bytes()),
        )

    def test_optional_repository_tags_can_be_absent(self):
        self.document = {
            "bomFormat": "CycloneDX",
            "components": [{"name": "package", "version": "1.0"}],
        }
        self.assertEqual(self.scan(), self.document)

    def test_unexpected_staging_tag_location_fails_closed(self):
        self.document["metadata"]["unexpected"] = "candidate-" + SOURCE + "-123-amd64"
        with self.assertRaises(ValueError):
            self.scan()
        self.assertFalse((self.directory / "amd64/qualified.json").exists())

    def test_scan_does_not_normalize_duplicate_image_receipt_keys(self):
        path = self.directory / "amd64/image.json"
        path.write_text('{"version": "incorrect",' + path.read_text()[1:])
        with (
            patch.object(r, "OUT", self.directory),
            patch.object(r, "run") as run,
            self.assertRaisesRegex(ValueError, "duplicate JSON object keys"),
        ):
            r.scan("amd64")
        run.assert_not_called()
        self.assertFalse((self.directory / "amd64/qualified.json").exists())


class ImageMetadataTests(unittest.TestCase):
    def test_known_staging_metadata_in_config_is_rejected(self):
        for command in (
            "ARG CACHE_BUST=123",
            "RUN |1 CACHE_BUST=123 apk upgrade",
            "LABEL build=CI_PIPELINE_ID",
            "LABEL registry=staging.invalid",
            "LABEL ref=candidate-" + SOURCE + "-123-amd64",
        ):
            with self.subTest(command=command):
                manifest, config, image = metadata_fixture(
                    history=[{"created_by": command}]
                )
                with self.assertRaisesRegex(ValueError, "private staging metadata"):
                    r.image_metadata(manifest, config, image)

    def test_config_bytes_and_candidate_identity_are_bound(self):
        manifest, config, image = metadata_fixture()
        for manifest_bytes, config_bytes, identity in (
            (manifest + b"\n", config, image),
            (manifest, config + b"\n", image),
            (manifest, config, {**image, "arch": "arm64"}),
            (manifest, config, {**image, "source": "d" * 40}),
            (manifest, config, {**image, "version": "v2.8.2"}),
        ):
            with self.subTest(identity=identity), self.assertRaises(ValueError):
                r.image_metadata(manifest_bytes, config_bytes, identity)
        self.assertEqual(
            r.image_metadata(manifest, config, image),
            {"status": "passed", "config_digest": r.digest(config)},
        )

    def build(self, directory, history=None):
        manifest, config, image = metadata_fixture(history=history)
        calls = []

        def builder(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("docker", "info"):
                output = "amd64\n"
            elif args[:3] == ("git", "show", "-s"):
                output = "2026-01-01T00:00:00Z\n"
            elif args[:3] == ("docker", "buildx", "build"):
                r.write_json(
                    directory / "amd64/build.json",
                    {"containerimage.digest": image["digest"]},
                )
                output = ""
            else:
                raise AssertionError("unexpected build operation")
            return subprocess.CompletedProcess(args, 0, output, "")

        with (
            patch.object(r, "OUT", directory),
            patch.object(r, "source_identity", return_value=(SOURCE, "v3.0.0")),
            patch.dict(
                os.environ,
                {
                    "CI_REGISTRY_IMAGE": "staging.invalid/example/dnsweaver",
                    "CI_PIPELINE_ID": "123",
                },
            ),
            patch.object(r, "run", side_effect=builder),
            patch.object(r, "Registry") as registry,
            patch.object(r, "runtime_checks", return_value={}) as runtime,
            patch.object(r, "package_linux", return_value={"file": "archive.tar.gz", "sha256": NEW}) as package,
        ):
            registry.return_value.resolve.return_value = image["digest"]
            registry.return_value.raw.return_value = manifest
            registry.return_value.config.return_value = config
            if history:
                with self.assertRaisesRegex(ValueError, "private staging metadata"):
                    r.build("amd64")
                runtime.assert_not_called()
                package.assert_not_called()
            else:
                r.build("amd64")
                package.assert_called_once_with(image["image"], "amd64", "v3.0.0", directory / "amd64")
        return calls

    def test_build_refreshes_runtime_without_exporting_ci_argument(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            calls = self.build(directory)
            command = next(c for c in calls if c[:3] == ("docker", "buildx", "build"))
            self.assertIn("--no-cache-filter", command)
            self.assertEqual(command[command.index("--no-cache-filter") + 1], "runtime")
            build_args = [
                command[i + 1]
                for i, value in enumerate(command)
                if value == "--build-arg"
            ]
            self.assertFalse(
                any(
                    "CACHE_BUST" in value or "123" == value.split("=", 1)[-1]
                    for value in build_args
                )
            )
            image = r.read_json(directory / "amd64/image.json")
            self.assertEqual(image["metadata"]["status"], "passed")
            self.assertEqual(image["native_archive"], {"file": "archive.tar.gz", "sha256": NEW})
            self.assertTrue((directory / "amd64/config.private.json").exists())

    def test_leaking_build_never_writes_qualified_image_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.build(directory, [{"created_by": "ARG CACHE_BUST=123"}])
            self.assertFalse((directory / "amd64/image.json").exists())


class LinuxArchiveTests(unittest.TestCase):
    def test_archive_contains_reproducible_linux_binary_and_license(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            binary = directory / "dnsweaver"
            binary.write_bytes(b"\x7fELF\x02\x01\x01" + b"\0" * 11 + b"\x3e\x00")
            first = directory / "first.tar.gz"
            second = directory / "second.tar.gz"
            r.write_linux_archive(binary, first, "amd64")
            r.write_linux_archive(binary, second, "amd64")
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with tarfile.open(first) as archive:
                self.assertEqual(archive.getnames(), ["dnsweaver", "LICENSE"])
                self.assertEqual(archive.getmember("dnsweaver").mode, 0o755)
                self.assertEqual(archive.extractfile("dnsweaver").read(), binary.read_bytes())
                self.assertEqual(archive.extractfile("LICENSE").read(), (r.ROOT / "LICENSE").read_bytes())
            with self.assertRaisesRegex(ValueError, "Linux binary architecture"):
                r.write_linux_archive(binary, directory / "arm64.tar.gz", "arm64")


class QualificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "source"
        self.root.mkdir()
        self.directory = Path(self.tmp.name) / "release"
        self.directory.mkdir()
        self.inputs = {**r.read_json(r.ROOT / "ci/release-inputs.json"), "warning_producers": []}
        shutil.copyfile(r.ROOT / ".trivyignore", self.root / ".trivyignore")
        self.enterContext(patch.object(r, "ROOT", self.root))
        self.records = {}
        self.write_records("v3.0.0")

    def write_records(self, version: str) -> None:
        """Set up both native receipts and their associated artifacts."""
        r.write_json(self.root / "ci/release-inputs.json", self.inputs)
        for arch in r.ARCHES:
            folder = self.directory / arch
            folder.mkdir(exist_ok=True)
            (folder / f"sbom-{arch}.cdx.json").write_text('{}\n')
            (folder / "scan.private.json").write_text('{}\n')
            manifest, config, identity = metadata_fixture(arch, version=version)
            (folder / "manifest.private.json").write_bytes(manifest)
            (folder / "config.private.json").write_bytes(config)
            native_name = r.linux_archive_name(version, arch)
            (folder / native_name).write_bytes(arch.encode())
            record = {**identity,
                "metadata": r.image_metadata(manifest, config, identity),
                "inputs": self.inputs,
                "runtime": {"architecture": arch, "version": version, "health": "passed", "pending_provider_readiness": "passed", "loopback_and_network_opt_in": "passed", "user_override": "passed",
                            "upgrade_producers": {"version": version, "warning_producers": self.inputs["warning_producers"],
                                                  "reviewed_import_producer": "reviewed-import/v1"}},
                "scan": {"status": "passed", "ignore_sha256": r.digest((r.ROOT / ".trivyignore").read_bytes()), "report_sha256": r.digest(b'{}\n')},
                "sbom": {"file": f"sbom-{arch}.cdx.json", "sha256": r.digest(b'{}\n')},
                "native_archive": {"file": native_name, "sha256": r.digest(arch.encode())}}
            self.records[arch] = record
            r.write_json(folder / "qualified.json", record)

    def check(self):
        return r.qualification(self.directory, SOURCE, "v3.0.0")

    def test_complete_candidate(self):
        records = self.check()
        self.assertEqual(len(records), 2)
        with patch.object(r, "OUT", self.directory):
            assets = r.release_assets(records)
        self.assertEqual([p.name for p in assets[-2:]], [
            "dnsweaver-v3.0.0-linux-amd64.tar.gz", "dnsweaver-v3.0.0-linux-arm64.tar.gz",
        ])
        public = r.provenance(records, SOURCE, "v3.0.0", NEW)
        self.assertEqual(public["architectures"][1]["native_archive"]["sha256"], r.digest(b"arm64"))

    def test_user_override_runtime_check_is_required(self):
        self.records["amd64"]["runtime"].pop("user_override")
        r.write_json(self.directory / "amd64/qualified.json", self.records["amd64"])
        with self.assertRaisesRegex(ValueError, "candidate checks did not pass"):
            self.check()

    def test_unbound_private_candidate_can_qualify(self):
        version = "sha-" + SOURCE[:12]
        self.write_records(version)
        self.assertEqual(len(r.qualification(self.directory, SOURCE, version)), 2)

    def test_unbound_four_and_later_tags_cannot_qualify(self):
        for version in ("v4.0.0-beta.1", "v4.0.0-rc.1", "v4.0.0", "v5.0.0"):
            with self.subTest(version=version):
                self.write_records(version)
                with self.assertRaisesRegex(ValueError, "require a warning producer binding"):
                    r.qualification(self.directory, SOURCE, version)

    def test_tag_cannot_qualify_with_a_private_warning_binding(self):
        self.inputs["warning_producers"] = ["sha-0123456789ab"]
        self.write_records("v4.0.0")
        with self.assertRaisesRegex(ValueError, "require a warning producer binding to release tags"):
            r.qualification(self.directory, SOURCE, "v4.0.0")

    def test_tag_with_matching_warning_binding_can_qualify(self):
        self.inputs["warning_producers"] = ["v3.7.99"]
        self.write_records("v4.0.0-rc.1")
        self.assertEqual(len(r.qualification(self.directory, SOURCE, "v4.0.0-rc.1")), 2)

    def test_one_architecture_cannot_qualify_without_a_matching_producer_receipt(self):
        for receipt in (None, {"version": "v3.0.0", "warning_producers": ["v2.9.99"],
                               "reviewed_import_producer": "reviewed-import/v1"}):
            with self.subTest(receipt=receipt):
                record = copy.deepcopy(self.records["arm64"])
                if receipt is None:
                    record["runtime"].pop("upgrade_producers")
                else:
                    record["runtime"]["upgrade_producers"] = receipt
                r.write_json(self.directory / "arm64/qualified.json", record)
                with self.assertRaisesRegex(ValueError, "runtime upgrade producers do not match"):
                    self.check()

    def test_duplicate_producer_inputs_cannot_qualify(self):
        path = self.root / "ci/release-inputs.json"
        data = path.read_text()
        path.write_text('{"warning_producers": ["v3.7.98"],' + data[1:])
        with self.assertRaisesRegex(ValueError, "duplicate JSON object keys"):
            self.check()

    def test_duplicate_nested_producer_receipt_cannot_qualify(self):
        path = self.directory / "arm64/qualified.json"
        data = path.read_text().replace(
            '"upgrade_producers": {', '"upgrade_producers": {"warning_producers": ["v3.7.98"],', 1,
        )
        path.write_text(data)
        with self.assertRaisesRegex(ValueError, "duplicate JSON object keys"):
            self.check()

    def test_tampered_identity_runtime_inputs_policy_and_path(self):
        changes = [("source", "d" * 40), ("version", "v2.8.2"), ("arch", "amd64"),
            ("digest", "not-a-digest"), ("image", "staging.invalid/dnsweaver:mutable"),
            ("runtime", {**self.records["arm64"]["runtime"], "health": "failed"}),
            ("runtime", {**self.records["arm64"]["runtime"], "architecture": "amd64"}),
            ("inputs", {**self.records["arm64"]["inputs"], "builder": "golang:latest"}),
            ("scan", {**self.records["arm64"]["scan"], "ignore_sha256": OLD}),
            ("metadata", {"status": "passed", "config_digest": OLD}),
            ("sbom", {"file": "../amd64/sbom-amd64.cdx.json", "sha256": r.digest(b'{}\n')})]
        for key, value in changes:
            with self.subTest(key=key, value=value):
                record = copy.deepcopy(self.records["arm64"])
                record[key] = value
                r.write_json(self.directory / "arm64/qualified.json", record)
                with self.assertRaises(ValueError):
                    self.check()

    def test_artifact_tampering(self):
        for filename in ("sbom-arm64.cdx.json", "scan.private.json", "manifest.private.json", "config.private.json",
                         "dnsweaver-v3.0.0-linux-arm64.tar.gz"):
            with self.subTest(filename=filename):
                path = self.directory / "arm64" / filename
                original = path.read_bytes()
                path.write_text("tampered")
                with self.assertRaises(ValueError):
                    self.check()
                path.write_bytes(original)


class SourceIdentityTests(unittest.TestCase):
    def test_dirty_or_untracked_build_input_is_rejected(self):
        for status in (" M Dockerfile", "?? injected.go"):
            with self.subTest(status=status):
                results = [subprocess.CompletedProcess([], 0, SOURCE + "\n", ""),
                           subprocess.CompletedProcess([], 0, status + "\n", "")]
                with patch.dict(os.environ, {"CI_COMMIT_SHA": SOURCE, "CI_COMMIT_TAG": ""}):
                    with patch.object(r, "run", side_effect=results):
                        with self.assertRaises(ValueError):
                            r.source_identity()

    def test_clean_source_reports_the_bound_branch_version(self):
        results = [subprocess.CompletedProcess([], 0, SOURCE + "\n", ""),
                   subprocess.CompletedProcess([], 0, "", "")]
        with patch.dict(os.environ, {"CI_COMMIT_SHA": SOURCE, "CI_COMMIT_TAG": ""}):
            with patch.object(r, "run", side_effect=results):
                self.assertEqual(r.source_identity(), (SOURCE, "sha-" + SOURCE[:12]))


class RuntimeOwnershipTests(unittest.TestCase):
    def test_failed_create_never_removes_an_existing_container(self):
        calls = []

        def fake_run(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("docker", "create"):
                raise RuntimeError("container name already exists")
            output = ""
            if args[:3] == ("docker", "image", "inspect"):
                output = "amd64\n"
            elif args[-1] == "--version":
                output = "dnsweaver v3.0.0 (built test)\n"
            elif args[-2:] == ("upgrade", "producers"):
                output = '{"version":"v3.0.0","warning_producers":[],"reviewed_import_producer":"reviewed-import/v1"}'
            return subprocess.CompletedProcess(args, 0, output, "")

        with patch.object(r, "run", side_effect=fake_run):
            with self.assertRaisesRegex(RuntimeError, "container name already exists"):
                r.runtime_checks("test@" + NEW, "amd64", "v3.0.0", {
                    "version": "v3.0.0", "warning_producers": [], "reviewed_import_producer": "reviewed-import/v1",
                })
        self.assertFalse(any(c[:2] == ("docker", "rm") for c in calls))

    def test_producer_probe_requires_exact_version_list_and_import_identity(self):
        expected = r.expected_upgrade_producers({"warning_producers": ["v3.7.99"]}, "v4.0.0")
        self.assertEqual(expected, {
            "version": "v4.0.0", "warning_producers": ["v3.7.99"], "reviewed_import_producer": "reviewed-import/v1",
        })
        for diagnostic in (
            json.dumps({**expected, "version": "v4.0.1"}),
            json.dumps({**expected, "warning_producers": []}),
            json.dumps({**expected, "warning_producers": ["v3.7.98"]}),
            json.dumps({**expected, "reviewed_import_producer": None}),
            "producers unavailable",
        ):
            with self.subTest(diagnostic=diagnostic):
                results = [
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 0, "amd64\n", ""),
                    subprocess.CompletedProcess([], 0, "dnsweaver v4.0.0 (built test)\n", ""),
                    subprocess.CompletedProcess([], 0, diagnostic, ""),
                ]
                with patch.object(r, "run", side_effect=results) as run:
                    with self.assertRaisesRegex(ValueError, "upgrade producers (do not match|diagnostic is not JSON)"):
                        r.runtime_checks("test@" + NEW, "amd64", "v4.0.0", expected)
                run.assert_called_with("docker", "run", "--rm", "--network", "none", "test@" + NEW, "upgrade", "producers")

    def test_producer_probe_rejects_duplicate_keys_before_health_checks(self):
        expected = {
            "version": "v4.0.0", "warning_producers": ["v3.7.99"], "reviewed_import_producer": "reviewed-import/v1",
        }
        diagnostic = '{"warning_producers":["v3.7.98"],' + json.dumps(expected)[1:]
        results = [
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "amd64\n", ""),
            subprocess.CompletedProcess([], 0, "dnsweaver v4.0.0 (built test)\n", ""),
            subprocess.CompletedProcess([], 0, diagnostic, ""),
        ]
        with patch.object(r, "run", side_effect=results) as run:
            with self.assertRaisesRegex(ValueError, "duplicate JSON object keys"):
                r.runtime_checks("test@" + NEW, "amd64", "v4.0.0", expected)
        run.assert_called_with("docker", "run", "--rm", "--network", "none", "test@" + NEW, "upgrade", "producers")

    def test_missing_or_invalid_producer_list_is_refused(self):
        for inputs in (
            {},
            {"warning_producers": None},
            {"warning_producers": "v3.7.99"},
            {"warning_producers": [True]},
            {"warning_producers": ["v3.7.99", "v3.7.99"]},
            {"warning_producers": ["v3.7.99\n"]},
            {"warning_producers": ["reviewed-import/v1"]},
        ):
            with self.subTest(inputs=inputs):
                with self.assertRaisesRegex(ValueError, "must declare an exact warning producer list"):
                    r.expected_upgrade_producers(inputs, "sha-" + SOURCE[:12])


    def test_shell_checks_do_not_clean_up_failed_create(self):
        for script in ("test-image-healthcheck.sh", "test-image-user.sh"):
            with self.subTest(script=script), tempfile.TemporaryDirectory() as directory:
                folder = Path(directory)
                docker = folder / "docker"
                log = folder / "calls.log"
                docker.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$TEST_DOCKER_LOG"\nexit 1\n')
                docker.chmod(0o755)
                environment = {**os.environ, "PATH": str(folder) + os.pathsep + os.environ["PATH"], "TEST_DOCKER_LOG": str(log)}
                result = subprocess.run(["sh", str(r.ROOT / "scripts" / script), "fixture"],
                                        env=environment, capture_output=True, text=True, check=False)
                self.assertNotEqual(result.returncode, 0)
                calls = log.read_text().splitlines()
                self.assertEqual(len(calls), 1)
                self.assertTrue(calls[0].startswith("create "))


class GitHubAPITests(unittest.TestCase):
    def setUp(self):
        self.client = r.GitHub("example/dnsweaver", "fake-test-token")
        self.plan = {"version": "v3.0.0", "source": SOURCE}
        self.draft = {"id": 2, "tag_name": "v3.0.0", "body": "notes", "draft": True,
                      "prerelease": False, "upload_url": "https://uploads.github.com/repos/example/dnsweaver/releases/2/assets{?name}"}

    def test_published_versions_paginate_and_exclude_drafts_and_unknown_tags(self):
        stable = {"tag_name": "v3.4.0", "draft": False, "prerelease": False}
        preview = {**stable, "tag_name": "v4.0.0-rc.1", "prerelease": True}
        draft = {**stable, "tag_name": "v5.0.0", "draft": True}
        invalid = {**stable, "tag_name": "v03.4.0"}
        odd_suffix = {**preview, "tag_name": "v4.0.0-foo"}
        stable_flagged_preview = {**stable, "tag_name": "v3.5.0", "prerelease": True}
        with patch.object(self.client, "request", side_effect=[[preview] * 100, [stable, draft, invalid, odd_suffix, stable_flagged_preview]]) as request:
            self.assertEqual(
                self.client.published_versions(),
                [r.PublishedVersion("v4.0.0-rc.1", True)] * 100
                + [r.PublishedVersion("v3.4.0", False), r.PublishedVersion("v3.5.0", True)],
            )
        self.assertEqual([call.args[0] for call in request.call_args_list], ["/releases?per_page=100&page=1", "/releases?per_page=100&page=2"])

    def test_release_enumeration_cap_fails_instead_of_truncating_history(self):
        preview = {"tag_name": "v4.0.0-rc.1", "draft": False, "prerelease": True}
        with (
            patch.object(self.client, "request", return_value=[preview] * 100) as request,
            self.assertRaisesRegex(ValueError, "exceeded 100 pages"),
        ):
            self.client.published_versions()
        self.assertEqual(request.call_count, 100)

    def test_release_enumeration_errors_are_not_an_empty_history(self):
        error = urllib.error.HTTPError("https://api.github.com", 403, "forbidden", {}, None)
        with (
            patch.object(self.client, "request", side_effect=error),
            self.assertRaises(urllib.error.HTTPError),
        ):
            self.client.published_versions()

    def test_retry_finds_existing_draft(self):
        missing = urllib.error.HTTPError("https://api.github.com", 404, "not found", {}, None)
        with patch.object(self.client, "request", side_effect=[missing, [self.draft], []]) as request:
            self.assertEqual(self.client.prepare(self.plan, "notes", []), self.draft)
            self.assertTrue(all(call.args[1:] == () for call in request.call_args_list))

    def test_asset_upload_is_verified_and_existing_mismatch_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            asset = Path(directory) / "evidence.json"
            asset.write_text('{}')
            with patch.object(self.client, "request", side_effect=[self.draft, [], {"digest": r.digest(b'{}')}]) as request:
                self.client.prepare(self.plan, "notes", [asset])
                self.assertEqual(request.call_args_list[-1].args[1], "POST")
            with patch.object(self.client, "request", side_effect=[self.draft, [{"name": asset.name, "digest": OLD}]]):
                with self.assertRaises(ValueError):
                    self.client.prepare(self.plan, "notes", [asset])
            published = {**self.draft, "draft": False}
            with patch.object(self.client, "request", side_effect=[published, []]):
                with self.assertRaises(ValueError):
                    self.client.prepare(self.plan, "notes", [asset])

    def test_api_does_not_accept_arbitrary_hosts(self):
        with self.assertRaises(ValueError):
            self.client.request("https://example.invalid/collect")


VERSION = "v3.6.2"
CHART_REPOSITORY = "ghcr.io/example/charts/dnsweaver"
SOURCE_TIME = 1_700_000_000
AUTH_FILE = "/example/auth.json"


def chart_text(version="3.6.2", app="v3.6.2", tag="v3.6.2", prerelease="false", image_tag=None):
    return f"""apiVersion: v2
name: dnsweaver
version: {version}
appVersion: "{app}"
# Release preparation comment.
annotations:
  artifacthub.io/license: MIT
  artifacthub.io/prerelease: "{prerelease}"
  artifacthub.io/links: |
    - name: Release notes
      url: https://github.com/example/dnsweaver/releases/tag/{tag}
  artifacthub.io/images: |
    - name: dnsweaver
      image: docker.io/example/dnsweaver:{image_tag or tag}
    - name: dnsweaver-ghcr
      image: ghcr.io/example/dnsweaver:{image_tag or tag}
  artifacthub.io/changes: |
    - kind: fixed
      description: Example change.
    - kind: security
      description: Example advisory.
      links:
        - name: Release notes
          url: https://github.com/example/dnsweaver/releases/tag/{tag}
"""


class ChartMetadataTests(unittest.TestCase):
    def test_matching_chart_and_annotations_pass(self):
        r.check_chart(VERSION, chart_text())
        r.check_chart("v3.7.0-rc.1", chart_text("3.7.0-rc.1", "v3.7.0-rc.1", "v3.7.0-rc.1", "true"))

    def test_blank_line_after_a_plain_annotation_does_not_change_its_value(self):
        text = chart_text().replace('prerelease: "false"\n', 'prerelease: "false"\n\n')
        self.assertEqual(r.chart_annotations(text)["artifacthub.io/prerelease"], "false")
        r.check_chart(VERSION, text)

    def test_blank_lines_inside_a_block_annotation_are_kept(self):
        text = chart_text().replace("    - kind: security", "\n    - kind: security")
        self.assertIn("\n\n    - kind: security", r.chart_annotations(text)["artifacthub.io/changes"])
        r.check_chart(VERSION, text)

    def test_committed_chart_describes_its_own_release(self):
        text = (r.CHART_DIR / "Chart.yaml").read_text()
        app = r.chart_scalar(text, "appVersion")
        self.assertEqual(r.chart_scalar(text, "version"), app[1:])
        r.check_chart(app, text)

    def test_version_mismatches_fail_clearly(self):
        cases = {
            "Chart.yaml version must be 3.6.2": chart_text(version="3.6.1"),
            "Chart.yaml appVersion must be v3.6.2": chart_text(app="3.6.2"),
        }
        for message, text in cases.items():
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                r.check_chart(VERSION, text)

    def test_stale_artifact_hub_annotations_fail(self):
        cases = {
            "images must list only v3.6.2": chart_text(image_tag="v3.6.1"),
            "release notes": chart_text(tag="v3.6.1", image_tag="v3.6.2"),
            "prerelease must be false": chart_text(prerelease="true"),
        }
        for message, text in cases.items():
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                r.check_chart(VERSION, text)
        with self.assertRaisesRegex(ValueError, "prerelease must be true"):
            r.check_chart("v3.7.0-rc.1", chart_text("3.7.0-rc.1", "v3.7.0-rc.1", "v3.7.0-rc.1"))

    def test_missing_fields_and_annotations_fail(self):
        with self.assertRaisesRegex(ValueError, "no appVersion"):
            r.check_chart(VERSION, "version: 3.6.2\n")
        with self.assertRaisesRegex(ValueError, "prerelease must be false"):
            r.check_chart(VERSION, 'version: 3.6.2\nappVersion: "v3.6.2"\n')

    def test_stale_image_listed_with_image_as_its_first_key_fails(self):
        text = chart_text().replace(
            "    - name: dnsweaver-ghcr\n      image: ghcr.io/example/dnsweaver:v3.6.2",
            "    - image: ghcr.io/example/dnsweaver:v3.6.1\n      name: dnsweaver-ghcr")
        self.assertIn("- image: ghcr.io/example/dnsweaver:v3.6.1", text)
        with self.assertRaisesRegex(ValueError, "must list only v3.6.2 images"):
            r.check_chart(VERSION, text)

    def test_stale_image_followed_by_a_yaml_comment_fails(self):
        text = chart_text().replace(
            "image: ghcr.io/example/dnsweaver:v3.6.2",
            "image: ghcr.io/example/dnsweaver:v3.6.1  # mirror")
        self.assertIn("v3.6.1  # mirror", text)
        with self.assertRaisesRegex(ValueError, "must list only v3.6.2 images"):
            r.check_chart(VERSION, text)

    def test_current_images_followed_by_a_yaml_comment_pass(self):
        text = chart_text().replace(
            "image: ghcr.io/example/dnsweaver:v3.6.2",
            "image: ghcr.io/example/dnsweaver:v3.6.2 # mirror")
        text = text.replace(
            "image: docker.io/example/dnsweaver:v3.6.2",
            "image: docker.io/example/dnsweaver:v3.6.2\t#tab then comment")
        r.check_chart(VERSION, text)

    def test_quoted_images_are_read_without_their_quotes(self):
        current = chart_text().replace(
            "image: docker.io/example/dnsweaver:v3.6.2",
            'image: "docker.io/example/dnsweaver:v3.6.2"  # pinned')
        r.check_chart(VERSION, current)
        stale = chart_text().replace(
            "image: docker.io/example/dnsweaver:v3.6.2",
            "image: 'docker.io/example/dnsweaver:v3.6.1' # pinned")
        with self.assertRaisesRegex(ValueError, "must list only v3.6.2 images"):
            r.check_chart(VERSION, stale)

    def test_image_lines_the_check_cannot_read_fail_instead_of_being_skipped(self):
        cases = {
            "comment in place of a value": chart_text().replace(
                "image: ghcr.io/example/dnsweaver:v3.6.2", "image: # fill in at release"),
            "empty value": chart_text().replace(
                "image: ghcr.io/example/dnsweaver:v3.6.2", "image:"),
            "value with a space": chart_text().replace(
                "image: ghcr.io/example/dnsweaver:v3.6.2", "image: ghcr.io/example/dnsweaver v3.6.2"),
            "flow mapping": chart_text().replace(
                "    - name: dnsweaver-ghcr\n      image: ghcr.io/example/dnsweaver:v3.6.2",
                "    - {name: dnsweaver-ghcr, image: ghcr.io/example/dnsweaver:v3.6.1}"),
        }
        for label, text in cases.items():
            with self.subTest(label), self.assertRaisesRegex(ValueError, "cannot read"):
                r.check_chart(VERSION, text)

    def test_assemble_rejects_a_mismatched_chart_before_any_registry_write(self):
        with tempfile.TemporaryDirectory() as directory:
            chart = Path(directory)
            (chart / "Chart.yaml").write_text(chart_text(version="3.6.1"))
            with (
                patch.dict(os.environ, {"CI_COMMIT_TAG": VERSION}),
                patch.object(r, "CHART_DIR", chart),
                patch.object(r, "source_identity", return_value=(SOURCE, VERSION)),
                patch.object(r, "qualification") as qualification,
                patch.object(r, "run") as run,
            ):
                with self.assertRaisesRegex(ValueError, "Chart.yaml version must be 3.6.2"):
                    r.assemble()
        qualification.assert_not_called()
        run.assert_not_called()

    def test_manifest_without_exactly_one_chart_layer_is_rejected(self):
        chart = {"mediaType": r.HELM_CHART_LAYER, "digest": NEW}
        for manifest in ({"layers": []}, {"layers": [chart, chart]}, {"layers": [{"mediaType": "other", "digest": NEW}]}, []):
            with self.subTest(manifest=manifest), self.assertRaises(ValueError):
                r.chart_content_digest(json.dumps(manifest).encode())
        with self.assertRaises(ValueError):
            r.chart_content_digest(b"not json")


class FakeChartTools:
    """Stand in for helm, oras and skopeo against one chart repository."""

    def __init__(self):
        self.calls = []
        self.manifests = {}
        self.archive = None  # None: derive the archive from the packaged files and their times
        self.missing_archive = False
        self.packaged = {}
        self.fail = None
        self.read_error = None

    def chart_manifest(self, content):
        return json.dumps({"layers": [{"mediaType": r.HELM_CHART_LAYER, "digest": content}]})

    def __call__(self, *args, check=True, cwd=r.ROOT):
        self.calls.append((args, cwd))
        done = subprocess.CompletedProcess(args, 0, "", "")
        if args[:2] == ("git", "log"):
            return subprocess.CompletedProcess(args, 0, f"{SOURCE_TIME}\n", "")
        if args[:2] == ("helm", "package"):
            destination = Path(args[args.index("--destination") + 1])
            source = Path(args[2])
            # Like Helm, record each file's content and modification time.
            self.packaged = {str(path.relative_to(source)): (path.read_bytes().hex(), int(path.stat().st_mtime))
                             for path in sorted(source.rglob("*")) if path.is_file()}
            if not self.missing_archive:
                archive = self.archive if self.archive is not None else json.dumps(self.packaged).encode()
                (destination / f"dnsweaver-{VERSION[1:]}.tgz").write_bytes(archive)
        elif args[:2] == ("helm", "push"):
            if self.fail == "push":
                raise RuntimeError("helm push failed (exit 1)")
            self.manifests[f"{args[3][len('oci://'):]}/dnsweaver:{VERSION[1:]}"] = self.chart_manifest(
                r.digest(Path(args[2]).read_bytes()))
        elif args[:2] == ("oras", "push"):
            if self.fail == "oras":
                raise RuntimeError("oras push failed (exit 1)")
            self.manifests[args[2]] = json.dumps({"layers": [{"mediaType": r.ARTIFACTHUB_LAYER}], "serial": len(self.calls)})
        elif args[:3] == ("skopeo", "inspect", "--raw"):
            if self.read_error:
                return subprocess.CompletedProcess(args, 1, "", self.read_error)
            manifest = self.manifests.get(args[3].removeprefix("docker://"))
            if manifest is None:
                return subprocess.CompletedProcess(args, 1, "", "manifest unknown")
            return subprocess.CompletedProcess(args, 0, manifest, "")
        else:
            raise AssertionError(f"unexpected command {args}")
        return done

    def commands(self, tool, verb):
        return [call for call in self.calls if call[0][:2] == (tool, verb)]


subprocess_run = r.run  # the real runner, kept before any test patches r.run


class ChartPublicationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.evidence = self.directory / "chart.json"
        self.tools = FakeChartTools()
        patcher = patch.object(r, "run", self.tools)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.charts = r.Charts("example", r.Registry(), AUTH_FILE)

    def plan(self):
        return r.plan_chart(self.charts, VERSION, self.directory / "chart", SOURCE_TIME)

    @property
    def content(self):
        """The digest of the archive this source packages to."""
        return self.plan()["content_digest"]

    def publish(self):
        return r.publish_chart(self.charts, self.plan(), self.evidence, {"source": SOURCE, "version": VERSION})

    def test_success_packages_pushes_and_registers_with_artifact_hub(self):
        record = self.publish()
        package = self.tools.commands("helm", "package")[0][0]
        self.assertEqual(package[:2] + package[3:], ("helm", "package", "--destination", str(self.directory / "chart")))
        self.assertEqual(Path(package[2]).name, "dnsweaver")
        self.assertNotEqual(Path(package[2]), r.CHART_DIR)
        push = self.tools.commands("helm", "push")[0][0]
        self.assertEqual(push, ("helm", "push", str(self.directory / "chart" / "dnsweaver-3.6.2.tgz"),
                                "oci://ghcr.io/example/charts", "--registry-config", AUTH_FILE))
        oras, directory = self.tools.commands("oras", "push")[0]
        self.assertEqual(oras, ("oras", "push", CHART_REPOSITORY + ":artifacthub.io", "--registry-config", AUTH_FILE,
                                "--config", "/dev/null:application/vnd.cncf.artifacthub.config.v1+yaml",
                                "artifacthub-repo.yml:application/vnd.cncf.artifacthub.repository-metadata.layer.v1.yaml"))
        self.assertEqual(directory, r.ARTIFACTHUB_REPOSITORY.parent)
        self.assertEqual(record["status"], "pushed")
        self.assertEqual(record["content_digest"], r.digest((self.directory / "chart" / "dnsweaver-3.6.2.tgz").read_bytes()))
        self.assertEqual(record["reference"], CHART_REPOSITORY + ":3.6.2")
        self.assertEqual(r.read_json(self.evidence), record)
        self.assertEqual((record["source"], record["version"]), (SOURCE, VERSION))
        self.assertEqual(record["manifest_digest"], r.digest(self.tools.manifests[CHART_REPOSITORY + ":3.6.2"].encode()))
        self.assertEqual(record["artifacthub_metadata"]["digest"],
                         r.digest(self.tools.manifests[CHART_REPOSITORY + ":artifacthub.io"].encode()))

    def test_published_version_with_the_same_digest_is_skipped(self):
        self.tools.manifests[CHART_REPOSITORY + ":3.6.2"] = self.tools.chart_manifest(self.content)
        record = self.publish()
        self.assertEqual(self.tools.commands("helm", "push"), [])
        self.assertEqual(record["status"], "already-published")
        self.assertEqual(record["manifest_digest"], r.digest(self.tools.manifests[CHART_REPOSITORY + ":3.6.2"].encode()))
        self.assertEqual(len(self.tools.commands("oras", "push")), 1)

    def test_published_version_with_a_different_digest_fails_without_any_write(self):
        self.tools.manifests[CHART_REPOSITORY + ":3.6.2"] = self.tools.chart_manifest(OLD)
        with self.assertRaisesRegex(ValueError, "different content"):
            self.plan()
        self.assertEqual(self.tools.commands("helm", "push") + self.tools.commands("oras", "push"), [])

    def test_unreadable_registry_is_not_treated_as_a_missing_chart(self):
        for error in ("unauthorized", "connection refused"):
            self.tools.read_error = error
            with self.subTest(error=error), self.assertRaises(RuntimeError):
                self.plan()
        self.assertEqual(self.tools.commands("helm", "push"), [])

    def test_unrecognised_registry_answer_names_the_remedy_without_echoing_it(self):
        answer = "Requesting bearer token: received unexpected HTTP status: 403 Forbidden"
        self.tools.read_error = answer
        with self.assertRaises(RuntimeError) as caught:
            self.plan()
        message = str(caught.exception)
        self.assertNotIn("bearer token", message)
        self.assertNotIn("403", message)
        self.assertIn(CHART_REPOSITORY + ":3.6.2", message)
        self.assertIn("Check registry connectivity, the package name and credentials", message)
        self.assertEqual(self.tools.commands("helm", "push") + self.tools.commands("oras", "push"), [])

    def test_mixed_missing_and_denied_answer_is_not_a_missing_chart(self):
        for error in ("manifest unknown or access denied", "name unknown: requested access to the resource is denied",
                      "MANIFEST_UNKNOWN; unauthorized: authentication required", "manifest unknown (403 Forbidden)",
                      "Name Unknown: Unauthorised", "manifest unknown: invalid credentials",
                      "manifest unknown; insufficient_scope: authorization failed",
                      "manifest unknown; final attempt: connection timed out",
                      "manifest unknown\nconnection reset by peer",
                      'time=2026-12-06T00:00:00Z level=fatal msg="Error parsing image name \\"docker://ghcr.io/x/charts/dnsweaver:3.6.2\\": '
                      'reading manifest 3.6.2 in ghcr.io/x/charts/dnsweaver: manifest unknown: denied"',
                      "denied\nmanifest unknown",
                      "reading manifest: connection timed out: manifest unknown",
                      "   \n"):
            self.tools.read_error = error
            with self.subTest(error=error), self.assertRaisesRegex(RuntimeError, "Cannot establish whether"):
                self.plan()
        self.assertEqual(self.tools.commands("helm", "push") + self.tools.commands("oras", "push"), [])

    def test_denial_before_a_missing_phrase_is_not_a_missing_chart(self):
        for reply in (
            "denied: manifest unknown",
            "unauthorized: authentication required: manifest unknown",
            'time="2026-12-06T00:00:00Z" level=fatal msg="reading manifest 3.6.2 in ghcr.io/x/charts/dnsweaver: denied: name unknown"',
        ):
            with self.subTest(reply=reply):
                self.assertFalse(r.registry_reports_missing(reply))

    def test_empty_registry_reply_is_not_a_missing_chart(self):
        self.assertFalse(r.registry_reports_missing(""))

    def test_plain_missing_answers_allow_the_first_push(self):
        for error in ("manifest unknown", "MANIFEST_UNKNOWN", "name unknown", "manifest unknown\n",
                      "name unknown: repository name not known to registry",
                      "FATA[0001] Error parsing image name \"docker://ghcr.io/x/charts/dnsweaver:3.6.2\": "
                      "reading manifest 3.6.2 in ghcr.io/x/charts/dnsweaver: manifest unknown",
                      'time=2026-12-06T00:00:00Z level=fatal msg="Error parsing image name \\"docker://ghcr.io/x/charts/dnsweaver:3.6.2\\": '
                      'reading manifest 3.6.2 in ghcr.io/x/charts/dnsweaver: manifest unknown"'):
            self.tools.read_error = error
            with self.subTest(error=error):
                self.assertIsNone(self.plan()["manifest_digest"])

    def test_same_content_with_different_file_times_has_the_same_digest(self):
        chart = self.directory / "source"
        digests = []
        for clock in (1_600_000_000, 1_750_000_000):
            shutil.copytree(r.CHART_DIR, chart, dirs_exist_ok=True)
            for path in (chart, *chart.rglob("*")):
                os.utime(path, (clock, clock))
            with patch.object(r, "CHART_DIR", chart):
                digests.append(self.plan()["content_digest"])
        self.assertEqual(digests[0], digests[1])
        # The package input carries only the commit's time, never the checkout's.
        self.assertEqual({time for _, time in self.tools.packaged.values()}, {SOURCE_TIME})

    def test_a_changed_chart_file_changes_the_digest(self):
        before = self.plan()["content_digest"]
        chart = self.directory / "source"
        shutil.copytree(r.CHART_DIR, chart)
        (chart / "values.yaml").write_text((chart / "values.yaml").read_text() + "# changed\n")
        with patch.object(r, "CHART_DIR", chart):
            self.assertNotEqual(self.plan()["content_digest"], before)

    @unittest.skipUnless(shutil.which("helm"), "helm is not installed")
    def test_real_helm_packages_identical_content_to_identical_bytes(self):
        digests = []
        version = "v" + r.chart_scalar((r.CHART_DIR / "Chart.yaml").read_text(), "version")
        for clock in (1_600_000_000, 1_750_000_000):
            chart = self.directory / f"source-{clock}"
            shutil.copytree(r.CHART_DIR, chart)
            for path in (chart, *chart.rglob("*")):
                os.utime(path, (clock, clock))
            with patch.object(r, "CHART_DIR", chart), patch.object(r, "run", subprocess_run):
                archive = self.charts.package(version, self.directory / f"out-{clock}", SOURCE_TIME)
            digests.append(r.digest(archive.read_bytes()))
        self.assertEqual(digests[0], digests[1])

    def test_retry_after_an_interrupted_run_reuses_the_pushed_chart(self):
        self.tools.fail = "oras"
        with self.assertRaises(RuntimeError):
            self.publish()
        failed = r.read_json(self.evidence)
        self.assertEqual((failed["status"], failed["content_digest"]), ("failed", r.read_json(self.evidence)["content_digest"]))
        self.tools.fail = None
        record = self.publish()
        self.assertEqual(len(self.tools.commands("helm", "push")), 1)
        self.assertEqual(record["status"], "already-published")
        self.assertEqual(r.read_json(self.evidence)["status"], "already-published")

    def test_failed_push_is_recorded_and_never_reports_success(self):
        self.tools.fail = "push"
        with self.assertRaises(RuntimeError):
            self.publish()
        self.assertEqual(r.read_json(self.evidence)["status"], "failed")
        self.assertEqual(self.tools.commands("oras", "push"), [])

    def test_registry_content_that_differs_from_the_package_fails(self):
        original = self.tools.chart_manifest
        self.tools.chart_manifest = lambda content: original(OLD)
        with self.assertRaisesRegex(RuntimeError, "differs from the packaged chart"):
            self.publish()
        self.assertEqual(self.tools.commands("oras", "push"), [])

    def test_packaging_without_the_expected_archive_fails(self):
        self.tools.missing_archive = True
        with self.assertRaisesRegex(RuntimeError, "expected chart archive"):
            self.plan()


class ReleaseJobTests(unittest.TestCase):
    """The image promotion and the chart job are separate commands."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.out = self.root / "release"
        self.out.mkdir()
        self.environment = {"RELEASE_PUBLISH": "yes", "GITHUB_REPO": "example/dnsweaver", "DOCKERHUB_USERNAME": "example",
                            "CI_REGISTRY_IMAGE": "staging.invalid/dnsweaver", "GITHUB_TOKEN": "x", "REGISTRY_AUTH_FILE": AUTH_FILE}

    def test_image_publication_never_touches_the_chart(self):
        (self.root / "CHANGELOG.md").write_text("## [3.6.2] - 2026-12-10\n\n### Fixed\n\n- Example.\n")
        r.write_json(self.out / "plan.json", {"source": SOURCE, "version": VERSION, "image": "staging.invalid/dnsweaver@" + NEW, "digest": NEW})
        (self.out / "SHA256SUMS").write_text("sums")
        r.write_json(self.out / "provenance.json", {})
        records = [{"native_archive": {"file": "a.tar.gz"}}, {"native_archive": {"file": "b.tar.gz"}}]
        promoted = []
        with (
            patch.dict(os.environ, self.environment),
            patch.object(r, "ROOT", self.root), patch.object(r, "OUT", self.out),
            patch.object(r, "source_identity", return_value=(SOURCE, VERSION)),
            patch.object(r, "check_release_chart") as check,
            patch.object(r, "qualification", return_value=records),
            patch.object(r, "provenance", return_value={}),
            patch.object(r, "release_assets", return_value=[]),
            patch.object(r, "checksums", return_value="sums"),
            patch.object(r, "plan_chart") as plan_chart,
            patch.object(r, "publish_chart") as publish_chart,
            patch.object(r, "run", side_effect=AssertionError("publish must not run helm, oras or skopeo")),
            patch.object(r, "promote", side_effect=lambda *args: promoted.append(args)),
        ):
            r.publish()
        check.assert_not_called()
        plan_chart.assert_not_called()
        publish_chart.assert_not_called()
        self.assertEqual(len(promoted), 1)
        self.assertNotIn("Helm chart", promoted[0][4])
        self.assertEqual(promoted[0][6], self.out / "publication.json")

    def run_chart_job(self, tools, check_error=None):
        events = []

        def check(version):
            events.append(("check", version, len(tools.calls)))
            if check_error:
                raise check_error

        with (
            patch.dict(os.environ, self.environment),
            patch.object(r, "OUT", self.out),
            patch.object(r, "run", tools),
            patch.object(r, "source_identity", return_value=(SOURCE, VERSION)),
            patch.object(r, "check_release_chart", side_effect=check),
            contextlib.redirect_stdout(io.StringIO()) as summary,
        ):
            try:
                r.publish_release_chart()
            finally:
                self.events, self.summary = events, summary.getvalue()

    def test_chart_job_checks_then_plans_then_pushes_then_registers(self):
        tools = FakeChartTools()
        self.run_chart_job(tools)
        self.assertEqual(self.events, [("check", VERSION, 0)])
        steps = [(call[0][0], call[0][1]) for call in tools.calls]
        self.assertEqual(steps, [("git", "log"), ("helm", "package"), ("skopeo", "inspect"), ("helm", "push"),
                                 ("skopeo", "inspect"), ("oras", "push"), ("skopeo", "inspect")])
        evidence = r.read_json(self.out / "chart.json")
        self.assertEqual((evidence["status"], evidence["version"], evidence["source"]), ("pushed", VERSION, SOURCE))
        self.assertFalse((self.out / "publication.json").exists())
        self.assertIn(CHART_REPOSITORY + ":3.6.2 pushed", self.summary)
        self.assertIn(evidence["content_digest"], self.summary)

    def test_chart_job_rerun_skips_the_published_chart(self):
        tools = FakeChartTools()
        self.run_chart_job(tools)
        tools.calls.clear()
        self.run_chart_job(tools)
        self.assertEqual(tools.commands("helm", "push"), [])
        self.assertEqual(r.read_json(self.out / "chart.json")["status"], "already-published")

    def test_chart_job_mismatch_stops_before_any_command(self):
        tools = FakeChartTools()
        with self.assertRaisesRegex(ValueError, "version must be"):
            self.run_chart_job(tools, ValueError("Chart.yaml version must be 3.6.2"))
        self.assertEqual(tools.calls, [])

    def test_chart_job_conflict_or_unknown_answer_fails_with_evidence_and_no_write(self):
        for setup in ("conflict", "unknown"):
            with self.subTest(setup=setup):
                tools = FakeChartTools()
                if setup == "conflict":
                    tools.manifests[CHART_REPOSITORY + ":3.6.2"] = tools.chart_manifest(OLD)
                else:
                    tools.read_error = "Requesting bearer token: received unexpected HTTP status: 403 Forbidden"
                with self.assertRaises((ValueError, RuntimeError)):
                    self.run_chart_job(tools)
                self.assertEqual(tools.commands("helm", "push") + tools.commands("oras", "push"), [])
                self.assertEqual(r.read_json(self.out / "chart.json")["status"], "failed")

    def test_chart_job_requires_the_release_tag_and_opt_in(self):
        tools = FakeChartTools()
        with patch.dict(os.environ, {**self.environment, "RELEASE_PUBLISH": "no"}), self.assertRaises(ValueError):
            r.publish_release_chart()
        with (
            patch.dict(os.environ, self.environment),
            patch.object(r, "source_identity", return_value=(SOURCE, "sha-" + SOURCE[:12])),
            patch.object(r, "run", tools),
            self.assertRaisesRegex(ValueError, "release tag"),
        ):
            r.publish_release_chart()
        self.assertEqual(tools.calls, [])


if __name__ == "__main__":
    unittest.main()
