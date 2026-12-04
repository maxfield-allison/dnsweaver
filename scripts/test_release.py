"""Exercise promotion failures without credentials, a daemon or public writes."""
import copy
import json
import os
from pathlib import Path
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


def metadata_fixture(arch="amd64", history=None):
    config = {
        "architecture": arch,
        "os": "linux",
        "config": {
            "Labels": {
                "org.opencontainers.image.revision": SOURCE,
                "org.opencontainers.image.version": "v3.0.0",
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
        "version": "v3.0.0",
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

    def resolve(self, ref):
        return self.values[ref]

    def optional_resolve(self, ref):
        return self.values.get(ref)

    def copy(self, source, destination):
        self.values[destination] = self.resolve(source)
        self.writes.append(destination)
        # Model an ambiguous failure AFTER the registry accepted the write.
        if self.fail == destination:
            self.fail = None
            raise RuntimeError("interrupted response")

    def immutable_copy(self, source, destination):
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

    def published_stable_versions(self):
        return self.versions

    def latest(self):
        return self.latest_id

    def set_latest(self, release_id):
        self.latest_id = release_id
        if self.fail == "latest":
            self.fail = None
            raise RuntimeError("latest response failed")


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
            self.registry.values[repo + "@" + other] = other
        self.registry.fail = REPOS[1] + ":latest"
        with self.assertRaises(RuntimeError):
            self.promote()
        for repo in REPOS:
            self.assertEqual(self.registry.resolve(repo + ":v3"), OLD)
            self.assertEqual(self.registry.resolve(repo + ":v3.0"), other)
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

    def test_prerelease_does_not_inspect_or_write_mutable_aliases(self):
        self.plan["version"] = "v3.1.0-rc.1"
        with patch.object(self.github, "published_stable_versions", side_effect=AssertionError("unexpected stable read")):
            self.promote()
        self.assertEqual(self.registry.writes, [repo + ":v3.1.0-rc.1" for repo in REPOS])
        self.assertEqual(r.read_json(self.journal)["previous_aliases"], {})

    def test_staging_receives_the_same_aliases_and_digest(self):
        staging = "staging.invalid/example/dnsweaver"
        self.registry.values[staging + ":latest"] = OLD
        self.registry.values[staging + "@" + OLD] = OLD
        r.promote(self.plan, REPOS + [staging], self.github, self.registry, "notes", [], self.journal)
        for alias in ("v3.0.0", "v3.0", "v3", "latest"):
            self.assertEqual(self.registry.resolve(staging + ":" + alias), NEW)

    def test_late_alias_read_error_also_stops_before_writes(self):
        with (
            patch.object(self.registry, "optional_resolve", side_effect=[None, None, OLD, OLD, RuntimeError("network unavailable")]),
            self.assertRaisesRegex(RuntimeError, "network unavailable"),
        ):
            self.promote()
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
        self.assertEqual(r.release_aliases("v3.10.0", ["v3.9.9"]), ["v3.10", "v3", "latest"])
        with self.assertRaises(ValueError):
            r.release_aliases("v03.1.0", [])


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
        self.directory = Path(self.tmp.name)
        self.records = {}
        for arch in r.ARCHES:
            folder = self.directory / arch
            folder.mkdir()
            (folder / f"sbom-{arch}.cdx.json").write_text('{}\n')
            (folder / "scan.private.json").write_text('{}\n')
            manifest, config, identity = metadata_fixture(arch)
            (folder / "manifest.private.json").write_bytes(manifest)
            (folder / "config.private.json").write_bytes(config)
            native_name = r.linux_archive_name("v3.0.0", arch)
            (folder / native_name).write_bytes(arch.encode())
            record = {**identity,
                "metadata": r.image_metadata(manifest, config, identity),
                "inputs": r.read_json(r.ROOT / "ci/release-inputs.json"),
                "runtime": {"architecture": arch, "version": "v3.0.0", "health": "passed", "pending_provider_readiness": "passed", "loopback_and_network_opt_in": "passed", "user_override": "passed"},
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
            return subprocess.CompletedProcess(args, 0, output, "")

        with patch.object(r, "run", side_effect=fake_run):
            with self.assertRaises(RuntimeError):
                r.runtime_checks("test@" + NEW, "amd64", "v3.0.0")
        self.assertFalse(any(c[:2] == ("docker", "rm") for c in calls))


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

    def test_published_versions_paginate_and_exclude_previews_and_drafts(self):
        stable = {"tag_name": "v3.4.0", "draft": False, "prerelease": False}
        preview = {**stable, "tag_name": "v4.0.0-rc.1", "prerelease": True}
        draft = {**stable, "tag_name": "v5.0.0", "draft": True}
        invalid = {**stable, "tag_name": "v03.4.0"}
        with patch.object(self.client, "request", side_effect=[[preview] * 100, [stable, draft, invalid]]) as request:
            self.assertEqual(self.client.published_stable_versions(), ["v3.4.0"])
        self.assertEqual([call.args[0] for call in request.call_args_list], ["/releases?per_page=100&page=1", "/releases?per_page=100&page=2"])

    def test_release_enumeration_cap_fails_instead_of_truncating_history(self):
        preview = {"tag_name": "v4.0.0-rc.1", "draft": False, "prerelease": True}
        with (
            patch.object(self.client, "request", return_value=[preview] * 100) as request,
            self.assertRaisesRegex(ValueError, "exceeded 100 pages"),
        ):
            self.client.published_stable_versions()
        self.assertEqual(request.call_count, 100)

    def test_release_enumeration_errors_are_not_an_empty_history(self):
        error = urllib.error.HTTPError("https://api.github.com", 403, "forbidden", {}, None)
        with (
            patch.object(self.client, "request", side_effect=error),
            self.assertRaises(urllib.error.HTTPError),
        ):
            self.client.published_stable_versions()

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


if __name__ == "__main__":
    unittest.main()
