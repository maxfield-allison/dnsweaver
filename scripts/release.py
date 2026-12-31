#!/usr/bin/env python3
"""Build, qualify and promote container images and their Linux binaries.

Build/assemble write to the CI registry only. Publish is a separate manual job
and requires an existing public tag, qualified evidence and explicit opt-in.
Credentials are read from the environment by clients, never passed in argv.
"""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from typing import Any, NamedTuple
import urllib.error
import urllib.parse
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "release"
ARCHES = ("amd64", "arm64")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
# A release tag is vX.Y.Z, vX.Y.Z-beta.N or vX.Y.Z-rc.N. Any other suffix is not a
# release identity: it neither qualifies nor publishes.
VERSION = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(beta|rc)\.([1-9][0-9]*))?\Z")
SOURCE_BUILD_VERSION = re.compile(r"sha-[0-9a-f]{12}\Z")
IMAGE_VERSION = re.compile(
    r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z"
)
OCI_VERSION = "org.opencontainers.image.version"
# Releases from this version on must open their changelog entry with the sections
# that check_release_notes requires.
NOTES_FROM = (3, 7, 0)
REVIEWED_IMPORT_PRODUCER = "reviewed-import/v1"
MISSING_MANIFEST = ("manifest unknown", "MANIFEST_UNKNOWN", "name unknown")
# The only skopeo replies read as "this version is absent": one line, optionally in
# skopeo's log wrapper, naming the reference and ending in a complete missing-resource
# error (OCI distribution spec code, optionally with its standard detail).
_MISSING_ERROR = (r'(?:manifest[ _]unknown(?:: manifest unknown)?'
                  r'|name[ _]unknown(?:: repository name not known to registry)?)')
_MISSING_BODY = (r'(?:Error parsing image name \\?"docker://[A-Za-z0-9._/:@-]+\\?": )?'
                 r'(?:reading manifest [A-Za-z0-9._-]+ in [A-Za-z0-9._/:-]+: )?' + _MISSING_ERROR)
REGISTRY_MISSING = re.compile(
    r'(?:time="?[0-9TZ:.+-]+"? level=fatal msg="' + _MISSING_BODY + r'"' +
    r'|FATA\[[0-9]+\] ' + _MISSING_BODY +
    r'|' + _MISSING_BODY + r')', re.I)
CHART_NAME = "dnsweaver"
CHART_DIR = ROOT / "deploy/helm" / CHART_NAME
ARTIFACTHUB_REPOSITORY = ROOT / "deploy/helm/artifacthub-repo.yml"
ARTIFACTHUB_TAG = "artifacthub.io"
# Media types are documented in the header of artifacthub-repo.yml.
ARTIFACTHUB_CONFIG = "application/vnd.cncf.artifacthub.config.v1+yaml"
ARTIFACTHUB_LAYER = "application/vnd.cncf.artifacthub.repository-metadata.layer.v1.yaml"
HELM_CHART_LAYER = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"


def run(*args, check=True, cwd=ROOT):
    result = subprocess.run(args, cwd=cwd, text=True, capture_output=True, timeout=1800, check=False)
    if check and result.returncode:
        # Commands carry no credential arguments. Tool errors may include server
        # text, so keep public logs limited to the failed operation and status.
        raise RuntimeError(f"{args[0]} {args[1]} failed (exit {result.returncode})")
    return result


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def read_json(path):
    return json.loads(path.read_text())


def unique_evidence_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject ambiguous keys at every level of an evidence document."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("release evidence contains duplicate JSON object keys")
        result[key] = value
    return result


def read_evidence_json(path: Path) -> Any:
    """Read release inputs and receipts without collapsing duplicate keys."""
    return json.loads(path.read_text(), object_pairs_hook=unique_evidence_object)


def env(name):
    value = os.environ.get(name, "")
    if not value:
        raise ValueError(f"{name} is required")
    return value


def source_identity():
    sha = env("CI_COMMIT_SHA")
    if not re.fullmatch(r"[0-9a-f]{40}", sha) or run("git", "rev-parse", "HEAD").stdout.strip() != sha:
        raise ValueError("build source does not match CI_COMMIT_SHA")
    if run("git", "status", "--porcelain", "--untracked-files=normal").stdout.strip():
        raise ValueError("release source contains modified or untracked files")
    version = os.environ.get("CI_COMMIT_TAG") or "sha-" + sha[:12]
    if os.environ.get("CI_COMMIT_TAG") and not VERSION.fullmatch(version):
        raise ValueError("release tag must be a semantic version")
    return sha, version


class Registry:
    def raw(self, ref):
        return run("skopeo", "inspect", "--raw", "docker://" + ref).stdout.encode()

    def config(self, ref):
        return run("skopeo", "inspect", "--config", "--raw", "docker://" + ref).stdout.encode()

    def resolve(self, ref):
        return digest(self.raw(ref))

    def optional_resolve(self, ref: str, *, strict: bool = False) -> str | None:
        """Return no digest only for an explicitly missing registry manifest."""
        result = run("skopeo", "inspect", "--raw", "docker://" + ref, check=False)
        if result.returncode == 0:
            return digest(result.stdout.encode())
        missing = registry_reports_missing(result.stderr) if strict else any(
            marker in result.stderr for marker in MISSING_MANIFEST)
        if missing:
            return None
        raise RuntimeError("cannot establish whether alias exists")

    def image_version(self, ref: str) -> str:
        """Read version metadata from an immutable image reference."""
        manifest = self.pinned_manifest(ref)
        annotated = manifest.get("annotations", {}).get(OCI_VERSION)
        if annotated is not None:
            return annotated
        if "manifests" not in manifest:
            return self.config_version(ref, manifest)
        repository = ref.split("@", 1)[0]
        versions = []
        for descriptor in manifest["manifests"]:
            if descriptor.get("annotations", {}).get("vnd.docker.reference.type") == "attestation-manifest":
                continue
            child_ref = repository + "@" + descriptor["digest"]
            versions.append(self.config_version(child_ref, self.pinned_manifest(child_ref)))
        if not versions or any(image_version_key(v) != image_version_key(versions[0]) for v in versions):
            raise ValueError("image index has no consistent version across its image manifests")
        return versions[0]

    def pinned_manifest(self, ref: str) -> dict[str, Any]:
        """Verify the returned manifest matches the digest in the reference."""
        expected = ref.rsplit("@", 1)[-1]
        if not DIGEST.fullmatch(expected):
            raise ValueError("invalid image manifest digest")
        raw = self.raw(ref)
        if digest(raw) != expected:
            raise ValueError("image manifest does not match its digest")
        return json.loads(raw)

    def config_version(self, ref: str, manifest: dict[str, Any]) -> str:
        """Read a manifest annotation or its digest-bound image config label."""
        annotated = manifest.get("annotations", {}).get(OCI_VERSION)
        if annotated is not None:
            return annotated
        raw = self.config(ref)
        if digest(raw) != manifest["config"]["digest"]:
            raise ValueError("image config does not match its digest")
        return json.loads(raw)["config"]["Labels"][OCI_VERSION]

    def copy(self, source, destination):
        run("skopeo", "copy", "--all", "--preserve-digests", "docker://" + source, "docker://" + destination)
        if self.resolve(destination) != self.resolve(source):
            raise RuntimeError("registry copy changed the qualified digest")

    def immutable_copy(self, source, destination):
        result = run("skopeo", "inspect", "--raw", "docker://" + destination, check=False)
        if result.returncode == 0:
            if digest(result.stdout.encode()) != self.resolve(source):
                raise RuntimeError("immutable destination tag already has different content")
            return
        # Only a missing manifest permits creation. Auth/network errors are not
        # evidence that an immutable destination is absent.
        if not any(marker in result.stderr for marker in MISSING_MANIFEST):
            raise RuntimeError("cannot establish whether destination exists")
        self.copy(source, destination)


def expected_upgrade_producers(inputs: dict[str, Any], version: str) -> dict[str, Any]:
    """Return the diagnostic that the committed producer binding requires."""
    producers = inputs.get("warning_producers")
    if (
        not isinstance(producers, list)
        or any(
            not isinstance(p, str) or not (VERSION.fullmatch(p) or SOURCE_BUILD_VERSION.fullmatch(p))
            for p in producers
        )
        or len(set(producers)) != len(producers)
    ):
        raise ValueError("release inputs must declare an exact warning producer list")
    if VERSION.fullmatch(version) and version_key(version)[0] >= 4:
        if not producers or any(not VERSION.fullmatch(p) for p in producers):
            raise ValueError("4.0 and later release tags require a warning producer binding to release tags")
    return {
        "version": version,
        "warning_producers": producers,
        "reviewed_import_producer": REVIEWED_IMPORT_PRODUCER,
    }


def check_upgrade_producers(reported: Any, expected: dict[str, Any]) -> None:
    """Reject a missing or mismatched producer report."""
    if reported != expected:
        raise ValueError("runtime upgrade producers do not match committed release inputs")


def runtime_checks(ref, arch, version, expected_producers):
    run("docker", "pull", "--platform", "linux/" + arch, ref)
    actual = run("docker", "image", "inspect", ref, "--format", "{{.Architecture}}").stdout.strip()
    if actual != arch:
        raise ValueError("runtime architecture mismatch")
    reported = run("docker", "run", "--rm", "--network", "none", ref, "--version").stdout
    if not reported.startswith(f"dnsweaver {version} (built "):
        raise ValueError("image did not report the requested version")
    diagnostic = run("docker", "run", "--rm", "--network", "none", ref, "upgrade", "producers").stdout
    try:
        producers = json.loads(diagnostic, object_pairs_hook=unique_evidence_object)
    except json.JSONDecodeError as exc:
        raise ValueError("image upgrade producers diagnostic is not JSON") from exc
    check_upgrade_producers(producers, expected_producers)
    run("sh", "scripts/test-image-healthcheck.sh", ref)
    run("sh", "scripts/test-image-user.sh", ref)
    # Verify the actual kernel listener on each architecture, not just config
    # parsing. Use the Docker API copy path for remote runner daemons.
    for network in (False, True):
        name = f"dnsweaver-release-{arch}-{uuid.uuid4().hex}-{int(network)}"
        args = ["docker", "create", "--name", name, "--network", "none"]
        if network:
            args += ["--env", "DNSWEAVER_HEALTH_ADDRESS=0.0.0.0", "--env", "DNSWEAVER_HEALTH_ALLOW_NETWORK=true"]
        args += [ref, "--config", "/tmp/probe.yml"]
        created = False
        try:
            run(*args)
            created = True
            run("docker", "cp", "testdata/image-healthcheck-config.yml", name + ":/tmp/probe.yml")
            run("docker", "start", name)
            for _ in range(30):
                probe = run("docker", "exec", name, "dnsweaver", "--healthcheck", check=False)
                if probe.returncode == 0:
                    break
                time.sleep(1)
            else:
                raise RuntimeError("image never became healthy")
            tcp = run("docker", "exec", name, "cat", "/proc/net/tcp", "/proc/net/tcp6").stdout
            addresses = {"00000000:46A0", "0" * 32 + ":46A0"} if network else {"0100007F:46A0"}
            if not any(len(line.split()) > 3 and line.split()[1] in addresses and line.split()[3] == "0A" for line in tcp.splitlines()):
                raise RuntimeError("management listener did not use expected address/port")
            # An unavailable startup provider remains pending. The documented
            # readiness contract is HTTP 200 with aggregate status degraded;
            # it must not report healthy or expose the upstream error.
            run("docker", "exec", name, "dnsweaver", "--readycheck")
            body = run("docker", "exec", name, "busybox", "wget", "-qO-", "http://127.0.0.1:18080/ready").stdout
            if json.loads(body) != {"status": "degraded"}:
                raise RuntimeError("pending-provider readiness was not aggregate degraded")
        finally:
            if created:
                run("docker", "rm", "-f", name, check=False)
    return {"architecture": arch, "version": version, "health": "passed", "pending_provider_readiness": "passed",
            "loopback_and_network_opt_in": "passed", "user_override": "passed", "upgrade_producers": producers}


def linux_archive_name(version: str, arch: str) -> str:
    """Name a Linux archive by the same version and architecture as its image."""
    return f"dnsweaver-{version}-linux-{arch}.tar.gz"


def write_linux_archive(binary: Path, destination: Path, arch: str) -> None:
    """Package the executable and license without runner file metadata."""
    if binary.is_symlink() or not binary.is_file():
        raise ValueError("Linux archive requires a regular binary file")
    with binary.open("rb") as executable:
        header = executable.read(20)
        executable.seek(0)
        machine = {"amd64": b"\x3e\x00", "arm64": b"\xb7\x00"}[arch]
        if header[:7] != b"\x7fELF\x02\x01\x01" or header[18:20] != machine:
            raise ValueError(f"Linux binary architecture does not match {arch}")
        with (
            destination.open("wb") as output,
            gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as compressed,
            tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as archive,
        ):
            program = tarfile.TarInfo("dnsweaver")
            program.size = binary.stat().st_size
            program.mode = 0o755
            archive.addfile(program, executable)
            license_text = ROOT / "LICENSE"
            license_entry = tarfile.TarInfo("LICENSE")
            license_entry.size = license_text.stat().st_size
            license_entry.mode = 0o644
            with license_text.open("rb") as license_file:
                archive.addfile(license_entry, license_file)


def package_linux(ref: str, arch: str, version: str, directory: Path) -> dict[str, str]:
    """Copy the binary from the immutable image that passed runtime checks."""
    name = f"dnsweaver-archive-{uuid.uuid4().hex}"
    destination = directory / linux_archive_name(version, arch)
    with tempfile.TemporaryDirectory() as temporary:
        binary = Path(temporary) / "dnsweaver"
        run("docker", "create", "--name", name, "--network", "none", ref)
        try:
            run("docker", "cp", name + ":/usr/local/bin/dnsweaver", str(binary))
            write_linux_archive(binary, destination, arch)
        finally:
            run("docker", "rm", name)
    return {"file": destination.name, "sha256": digest(destination.read_bytes())}


def build(arch):
    sha, version = source_identity()
    inputs = read_evidence_json(ROOT / "ci/release-inputs.json")
    expected_producers = expected_upgrade_producers(inputs, version)
    native = run("docker", "info", "--format", "{{.Architecture}}").stdout.strip()
    if native not in {"amd64": ("amd64", "x86_64"), "arm64": ("arm64", "aarch64")}[arch]:
        raise ValueError("architecture qualification requires a native runner")
    if inputs["platforms"] != ["linux/" + a for a in ARCHES] or inputs["signing"] != "unsigned":
        raise ValueError("unsupported release platform or signing policy")
    for key in ("builder", "runtime"):
        if not DIGEST.fullmatch(inputs[key].split("@")[-1]):
            raise ValueError("release base images must be pinned by digest")
    directory = OUT / arch
    directory.mkdir(parents=True, exist_ok=True)
    repository = env("CI_REGISTRY_IMAGE")
    tag = f"{repository}:candidate-{sha}-{env('CI_PIPELINE_ID')}-{arch}"
    build_date = run("git", "show", "-s", "--format=%cI", sha).stdout.strip()
    run("docker", "buildx", "build", "--pull", "--no-cache-filter", "runtime", "--platform", "linux/" + arch,
        "--provenance=false", "--build-arg", "BUILDER_IMAGE=" + inputs["builder"],
        "--build-arg", "RUNTIME_IMAGE=" + inputs["runtime"], "--build-arg", "VERSION=" + version,
        "--build-arg", "BUILDER_PACKAGES_SHA256=" + package_hash(inputs["builder_packages"]),
        "--build-arg", "RUNTIME_PACKAGES_SHA256=" + package_hash(inputs["runtime_packages"]),
        "--build-arg", "BUILD_DATE=" + build_date,
        "--label", "org.opencontainers.image.revision=" + sha,
        "--label", "org.opencontainers.image.version=" + version,
        "--metadata-file", str(directory / "build.json"), "--tag", tag, "--push", ".")
    image_digest = read_json(directory / "build.json")["containerimage.digest"]
    if not DIGEST.fullmatch(image_digest):
        raise ValueError("builder returned an invalid digest")
    ref = repository + "@" + image_digest
    if Registry().resolve(ref) != image_digest:
        raise ValueError("registry content differs from build result")
    identity = {"source": sha, "version": version, "arch": arch, "digest": image_digest, "image": ref}
    manifest_bytes = Registry().raw(ref)
    config_bytes = Registry().config(ref)
    (directory / "manifest.private.json").write_bytes(manifest_bytes)
    (directory / "config.private.json").write_bytes(config_bytes)
    metadata = image_metadata(manifest_bytes, config_bytes, identity)
    runtime = runtime_checks(ref, arch, version, expected_producers)
    native_archive = package_linux(ref, arch, version, directory)
    write_json(directory / "image.json", {"schema": 1, **identity,
        "inputs": inputs, "runtime": runtime, "metadata": metadata, "native_archive": native_archive})


def image_metadata(
    manifest_bytes: bytes, config_bytes: bytes, image: dict[str, Any]
) -> dict[str, str]:
    """Bind the original config to the image and reject known staging metadata."""
    manifest = json.loads(manifest_bytes)
    config = json.loads(config_bytes)
    descriptor = manifest["config"]
    if (
        digest(manifest_bytes) != image["digest"]
        or digest(config_bytes) != descriptor["digest"]
        or len(config_bytes) != descriptor["size"]
    ):
        raise ValueError("image metadata is not digest-bound")
    labels = config.get("config", {}).get("Labels", {})
    if (
        config.get("architecture") != image["arch"]
        or config.get("os") != "linux"
        or any(
            labels.get(key) != expected
            for key, expected in {
                "org.opencontainers.image.revision": image["source"],
                "org.opencontainers.image.version": image["version"],
                "org.opencontainers.image.source": "https://github.com/maxfield-allison/dnsweaver",
            }.items()
        )
    ):
        raise ValueError("image metadata belongs to another candidate")
    serialized = json.dumps(config)
    private_host = image["image"].split("/", 1)[0]
    if (
        private_host in serialized
        or "CACHE_BUST" in serialized
        or re.search(
            r"candidate-[0-9a-f]{40}-[0-9]+|\bCI_(?:PIPELINE|JOB|PROJECT|RUNNER)_[A-Z0-9_]+\b",
            serialized,
        )
    ):
        raise ValueError("image config contains private staging metadata")
    return {"status": "passed", "config_digest": descriptor["digest"]}


def package_hash(packages):
    if not packages or any(not re.fullmatch(r"[A-Za-z0-9_.+~-]+", p) for p in packages):
        raise ValueError("release package set must contain explicit name-version entries")
    return hashlib.sha256(("\n".join(sorted(packages)) + "\n").encode()).hexdigest()


def public_sbom(document: dict[str, Any], private_repo: str) -> dict[str, Any]:
    """Exclude staging tags while retaining digest and package evidence."""

    def without_tags(value: Any) -> Any:
        if isinstance(value, dict):
            result = {}
            for key, child in value.items():
                if key == "properties" and isinstance(child, list):
                    child = [
                        p
                        for p in child
                        if not isinstance(p, dict)
                        or p.get("name") != "aquasecurity:trivy:RepoTag"
                    ]
                result[key] = without_tags(child)
            return result
        if isinstance(value, list):
            return [without_tags(child) for child in value]
        return value

    serialized = json.dumps(without_tags(document))
    public_repo = "ghcr.io/maxfield-allison/dnsweaver"
    for safe in ("", "/"):
        serialized = serialized.replace(
            urllib.parse.quote(private_repo, safe=safe),
            urllib.parse.quote(public_repo, safe=safe),
        )
    serialized = serialized.replace(private_repo, public_repo)
    if private_repo.split("/")[0] in serialized or re.search(
        r"candidate-[0-9a-f]{40}-[0-9]+", serialized
    ):
        raise ValueError("SBOM still contains private staging metadata")
    return json.loads(serialized)


def scan(arch):
    directory = OUT / arch
    image = read_evidence_json(directory / "image.json")
    raw = directory / "scan.private.json"
    # A nonzero scanner exit is always fatal; the retained JSON alone cannot
    # establish completion. Existing reviewed ignores remain explicit inputs.
    run("trivy", "image", "--scanners", "vuln", "--exit-code", "1", "--severity", "HIGH,CRITICAL",
        "--ignore-unfixed", "--ignorefile", ".trivyignore", "--format", "json", "--output", str(raw), image["image"])
    sbom = directory / f"sbom-{arch}.cdx.json"
    run("trivy", "image", "--format", "cyclonedx", "--output", str(sbom), image["image"])
    # Trivy includes the private staging reference in SBOM metadata. Publish a
    # neutral digest reference instead; keep the original scan report internal.
    private_repo = image["image"].split("@")[0]
    write_json(sbom, public_sbom(read_json(sbom), private_repo))
    report = read_json(raw)
    write_json(directory / "qualified.json", {**image,
        "scan": {"status": "passed", "tool": run("trivy", "--version").stdout.strip(),
                 "ignore_sha256": digest((ROOT / ".trivyignore").read_bytes()),
                 "report_sha256": digest(raw.read_bytes()), "created_at": report.get("CreatedAt")},
        "sbom": {"file": sbom.name, "sha256": digest(sbom.read_bytes())}})


def qualification(directory, source, version):
    inputs = read_evidence_json(ROOT / "ci/release-inputs.json")
    expected_producers = expected_upgrade_producers(inputs, version)
    records = []
    for arch in ARCHES:
        record = read_evidence_json(directory / arch / "qualified.json")
        if record["source"] != source or record["version"] != version or record["arch"] != arch:
            raise ValueError("qualification belongs to another candidate")
        if not DIGEST.fullmatch(record["digest"]) or not record["image"].endswith("@" + record["digest"]):
            raise ValueError("qualification is not digest-bound")
        if record["scan"]["status"] != "passed" or any(record["runtime"].get(k) != "passed" for k in ("health", "pending_provider_readiness", "loopback_and_network_opt_in", "user_override")):
            raise ValueError("candidate checks did not pass")
        if record["runtime"]["architecture"] != arch or record["runtime"]["version"] != version:
            raise ValueError("runtime evidence belongs to another candidate")
        if record["inputs"] != inputs:
            raise ValueError("build inputs differ from committed release inputs")
        check_upgrade_producers(record["runtime"].get("upgrade_producers"), expected_producers)
        if record["scan"]["ignore_sha256"] != digest((ROOT / ".trivyignore").read_bytes()):
            raise ValueError("scan used a different exception policy")
        if record["scan"]["report_sha256"] != digest((directory / arch / "scan.private.json").read_bytes()):
            raise ValueError("scan report does not match qualification")
        metadata = image_metadata((directory / arch / "manifest.private.json").read_bytes(),
                                  (directory / arch / "config.private.json").read_bytes(), record)
        if record.get("metadata") != metadata:
            raise ValueError("image metadata differs from qualification")
        sbom = directory / arch / record["sbom"]["file"]
        if sbom.name != f"sbom-{arch}.cdx.json" or sbom.parent != directory / arch or digest(sbom.read_bytes()) != record["sbom"]["sha256"]:
            raise ValueError("SBOM does not match qualification")
        native_archive = record.get("native_archive", {})
        expected_name = linux_archive_name(version, arch)
        archive = directory / arch / expected_name
        if (
            native_archive.get("file") != expected_name
            or archive.is_symlink() or not archive.is_file()
            or digest(archive.read_bytes()) != native_archive.get("sha256")
        ):
            raise ValueError("Linux archive does not match qualification")
        records.append(record)
    if records[0]["inputs"] != records[1]["inputs"]:
        raise ValueError("architecture builds used different inputs")
    return records


def assemble():
    sha, version = source_identity()
    if os.environ.get("CI_COMMIT_TAG"):
        check_release_chart(version)
        # Refuse a minor or major release without Highlights here, before any image is
        # promoted, rather than at the manual publication job.
        check_release_notes(version, changelog_entry(version, (ROOT / "CHANGELOG.md").read_text()))
    records = qualification(OUT, sha, version)
    refs = [r["image"] for r in records]
    tag = f"{env('CI_REGISTRY_IMAGE')}:candidate-{sha}-{env('CI_PIPELINE_ID')}"
    run("docker", "buildx", "imagetools", "create", "--tag", tag, *refs)
    raw = Registry().raw(tag)
    index = json.loads(raw)
    actual = {(m["platform"]["architecture"], m["digest"]) for m in index["manifests"] if m["platform"]["os"] == "linux"}
    if actual != {(r["arch"], r["digest"]) for r in records} or len(index["manifests"]) != 2:
        raise ValueError("release index does not contain exactly the qualified architectures")
    write_json(OUT / "plan.json", {"schema": 1, "source": sha, "version": version,
        "image": env("CI_REGISTRY_IMAGE") + "@" + digest(raw), "digest": digest(raw)})
    public = provenance(records, sha, version, digest(raw))
    write_json(OUT / "provenance.json", public)
    (OUT / "SHA256SUMS").write_text(checksums(release_assets(records)))
    # Preserve private development aliases only after both architectures have
    # qualified. Public tags are exclusively the manual publication job's job.
    registry = Registry()
    repository = env("CI_REGISTRY_IMAGE")
    qualified = repository + "@" + digest(raw)
    registry.copy(qualified, repository + ":sha-" + sha[:8])
    if os.environ.get("CI_COMMIT_BRANCH") == os.environ.get("CI_DEFAULT_BRANCH", "main"):
        registry.copy(qualified, repository + ":edge")


def provenance(records, sha, version, index_digest):
    return {"schema": 1, "source": {"repository": "https://github.com/maxfield-allison/dnsweaver", "commit": sha},
        "version": version, "index_digest": index_digest, "signing": records[0]["inputs"]["signing"],
        "provenance_kind": "declared build and qualification record; not a signed attestation",
        "architectures": [{k: r[k] for k in ("arch", "digest", "inputs", "runtime", "metadata", "scan", "sbom", "native_archive")} for r in records]}


def release_assets(records: list[dict[str, Any]]) -> list[Path]:
    """Select the same qualified files for checksumming and publication."""
    return [OUT / "provenance.json"] + [
        OUT / record["arch"] / record[kind]["file"]
        for kind in ("sbom", "native_archive")
        for record in records
    ]


def checksums(assets):
    return "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in assets)


def registry_reports_missing(stderr: str) -> bool:
    """Accept a skopeo failure as "absent" only when the whole reply is a known missing error.

    The reply must be a single line that matches REGISTRY_MISSING in full. Any other
    line, clause or wording, such as a denial or a network failure anywhere in the
    reply, makes it unrecognised, and the job stops instead of pushing.
    """
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    return len(lines) == 1 and REGISTRY_MISSING.fullmatch(lines[0]) is not None


def chart_scalar(text: str, key: str) -> str:
    """Read a top-level scalar from Chart.yaml without a YAML dependency."""
    match = re.search(rf"^{re.escape(key)}:[ \t]*(.*?)[ \t]*$", text, re.M)
    if match is None or not match[1].strip("\"'"):
        raise ValueError(f"Chart.yaml has no {key}")
    return match[1].strip("\"'")


def chart_annotations(text: str) -> dict[str, str]:
    """Collect Chart.yaml annotations; only a block scalar keeps continuation lines."""
    values: dict[str, str] = {}
    key = None
    block = False
    inside = False
    for line in text.splitlines():
        if line.startswith("annotations:"):
            inside = True
        elif not inside or line.lstrip().startswith("#"):
            continue
        elif line and not line.startswith(" "):
            break
        elif entry := re.fullmatch(r"  ([A-Za-z0-9./-]+):[ \t]*([|>][-+]?)?(.*)", line):
            key = entry[1]
            block = bool(entry[2])
            values[key] = "" if block else entry[3].strip().strip("\"'")
        elif key is not None and block:
            values[key] += line + "\n"
    return values


CHART_IMAGE_LINE = re.compile(r"^[ \t]*(?:-[ \t]+)?image:(.*)$", re.M)
# One image reference, plain or quoted, then an optional YAML comment, which
# starts at a `#` that follows whitespace.
CHART_IMAGE_VALUE = re.compile(r"""[ \t]*(?:"([^"\s]+)"|'([^'\s]+)'|([^\s"'#]\S*))(?:[ \t]+#.*)?""")


def chart_images(block: str) -> list[str]:
    """List the image references in the artifacthub.io/images annotation.

    A trailing YAML comment is not part of the reference. A line that names an
    `image:` key this reader cannot parse is an error: skipping it would let a
    stale image through the release check unseen.
    """
    images = []
    for line in CHART_IMAGE_LINE.finditer(block):
        value = CHART_IMAGE_VALUE.fullmatch(line[1])
        if value is None:
            raise ValueError(f"Chart.yaml artifacthub.io/images has an image line this check cannot read: {line[0].strip()!r}")
        images.append(next(group for group in value.groups() if group))
    if len(re.findall(r"\bimage:", block)) != len(images):
        raise ValueError("Chart.yaml artifacthub.io/images names an image in a form this check cannot read; write each as `image: <reference>` on its own line")
    return images


def check_chart(version: str, text: str) -> None:
    """Fail unless Chart.yaml and its Artifact Hub annotations describe this tag.

    The chart version is the tag without its `v`; the application version is the
    tag. The image list and release-notes links in the annotations are written by
    hand at release preparation, so a stale tag in them is rejected here.
    """
    if not VERSION.fullmatch(version):
        raise ValueError("release tag must be a semantic version")
    if chart_scalar(text, "version") != version[1:]:
        raise ValueError(f"Chart.yaml version must be {version[1:]}")
    if chart_scalar(text, "appVersion") != version:
        raise ValueError(f"Chart.yaml appVersion must be {version}")
    annotations = chart_annotations(text)
    prerelease = "true" if "-" in version else "false"
    if annotations.get("artifacthub.io/prerelease") != prerelease:
        raise ValueError(f"Chart.yaml artifacthub.io/prerelease must be {prerelease}")
    images = chart_images(annotations.get("artifacthub.io/images", ""))
    if not images or any(not image.endswith(":" + version) for image in images):
        raise ValueError(f"Chart.yaml artifacthub.io/images must list only {version} images")
    changes = annotations.get("artifacthub.io/changes", "")
    notes = re.findall(r"/releases/tag/([^\s\"']+)", annotations.get("artifacthub.io/links", "") + changes)
    if version not in re.findall(r"/releases/tag/([^\s\"']+)", changes) or set(notes) != {version}:
        raise ValueError(f"Chart.yaml artifacthub.io/changes and links must point to the {version} release notes")


def commit_time(sha: str) -> int:
    """Return the commit's Unix time, the fixed timestamp for chart packaging."""
    stamp = run("git", "log", "-1", "--format=%ct", sha).stdout.strip()
    if not stamp.isdigit():
        raise ValueError("cannot read the release commit time")
    return int(stamp)


def check_release_chart(version: str) -> None:
    check_chart(version, (CHART_DIR / "Chart.yaml").read_text())


def chart_content_digest(raw_manifest: bytes) -> str:
    """Return the digest of the one chart archive layer in a published manifest."""
    try:
        layers = json.loads(raw_manifest).get("layers", [])
        found = [layer["digest"] for layer in layers if layer.get("mediaType") == HELM_CHART_LAYER]
    except (AttributeError, KeyError, TypeError, ValueError):
        found = []
    if len(found) != 1 or not DIGEST.fullmatch(found[0]):
        raise ValueError("published chart manifest has no single chart content layer")
    return found[0]


class Charts:
    """Package the Helm chart and publish it to an OCI repository under GHCR.

    Registry reads use the same skopeo client as image promotion. Helm and ORAS
    write with the registry login of the release job, passed as the auth file
    path; no credential appears in an argument.
    """

    def __init__(self, owner: str, registry: Registry, auth_file: str):
        self.parent = f"ghcr.io/{owner}/charts"
        self.repository = f"{self.parent}/{CHART_NAME}"
        self.registry = registry
        self.auth_file = auth_file

    def reference(self, tag: str) -> str:
        return f"{self.repository}:{tag}"

    def package(self, version: str, directory: Path, source_time: int) -> Path:
        """Package a copy of the chart whose file times are the tag commit's time.

        Helm writes each file's modification time into the archive, and a fresh
        checkout stamps every file with the checkout time. Fixing the times makes
        the archive, and so its digest, the same on every runner for one commit.
        """
        directory.mkdir(parents=True, exist_ok=True)
        archive = directory / f"{CHART_NAME}-{version[1:]}.tgz"
        archive.unlink(missing_ok=True)
        with tempfile.TemporaryDirectory(dir=directory) as scratch:
            source = Path(scratch) / CHART_NAME
            shutil.copytree(CHART_DIR, source)
            for path in (source, *source.rglob("*")):
                os.utime(path, (source_time, source_time), follow_symlinks=False)
            run("helm", "package", str(source), "--destination", str(directory))
        if archive.is_symlink() or not archive.is_file():
            raise RuntimeError("helm did not write the expected chart archive")
        return archive

    def manifest(self, tag: str) -> bytes | None:
        """Return the manifest, or None only when the registry plainly says the tag is absent.

        Only a recognised missing-manifest or missing-name reply counts as absent. A
        reply with any other clause, or one not recognised, is an error: the job
        must establish that the version is absent before it pushes.
        """
        ref = self.reference(tag)
        result = run("skopeo", "inspect", "--raw", "docker://" + ref, check=False)
        if result.returncode == 0:
            return result.stdout.encode()
        if registry_reports_missing(result.stderr):
            return None
        raise RuntimeError(
            f"Cannot establish whether {ref} exists. "
            "Check registry connectivity, the package name and credentials.")

    def push(self, archive: Path) -> None:
        run("helm", "push", str(archive), "oci://" + self.parent, "--registry-config", self.auth_file)

    def push_repository_metadata(self) -> None:
        """Overwrite the Artifact Hub tag; ORAS runs beside the file as documented."""
        run("oras", "push", self.reference(ARTIFACTHUB_TAG), "--registry-config", self.auth_file,
            "--config", f"/dev/null:{ARTIFACTHUB_CONFIG}",
            f"{ARTIFACTHUB_REPOSITORY.name}:{ARTIFACTHUB_LAYER}", cwd=ARTIFACTHUB_REPOSITORY.parent)


def plan_chart(charts: Charts, version: str, directory: Path, source_time: int) -> dict[str, Any]:
    """Package the chart and refuse a published version with different content.

    Packaging with the commit's file times and a pinned Helm gives the same
    archive digest on any runner, so a retry compares equal. Nothing is written
    to a registry here.
    """
    archive = charts.package(version, directory, source_time)
    content = digest(archive.read_bytes())
    published = charts.manifest(version[1:])
    if published is not None and chart_content_digest(published) != content:
        raise ValueError("published chart version already has different content")
    return {"version": version[1:], "archive": archive, "content_digest": content,
            "manifest_digest": None if published is None else digest(published)}


def publish_chart(charts: Charts, plan: dict[str, Any], evidence: Path, identity: dict[str, str]) -> dict[str, Any]:
    """Push a chart version once, refresh its Artifact Hub tag and write the evidence file."""
    record = {"schema": 1, **identity, "reference": charts.reference(plan["version"]),
              "content_digest": plan["content_digest"], "manifest_digest": plan["manifest_digest"],
              "status": "already-published" if plan["manifest_digest"] else "pushing"}
    try:
        if plan["manifest_digest"] is None:
            # The public-release resource group excludes a concurrent writer; the
            # read-back below still proves what the registry now holds.
            charts.push(plan["archive"])
            pushed = charts.manifest(plan["version"])
            if pushed is None or chart_content_digest(pushed) != plan["content_digest"]:
                raise RuntimeError("registry chart content differs from the packaged chart")
            record.update(manifest_digest=digest(pushed), status="pushed")
        charts.push_repository_metadata()
        metadata = charts.manifest(ARTIFACTHUB_TAG)
        if metadata is None:
            raise RuntimeError("Artifact Hub repository metadata is missing after push")
        record["artifacthub_metadata"] = {"reference": charts.reference(ARTIFACTHUB_TAG), "digest": digest(metadata)}
    except Exception:
        write_json(evidence, {**record, "status": "failed"})
        raise
    write_json(evidence, record)
    return record


def publish_release_chart() -> None:
    """Publish the chart for the release tag, independently of the image promotion.

    Runs after the images and GitHub release are public, so an unexpected registry
    answer here can fail this job without blocking them. A rerun is safe: an
    identical published chart is skipped and a different one is never overwritten.
    """
    if env("RELEASE_PUBLISH") != "yes":
        raise ValueError("publication requires RELEASE_PUBLISH=yes")
    sha, version = source_identity()
    if not VERSION.fullmatch(version):
        raise ValueError("chart publication requires the release tag")
    check_release_chart(version)
    charts = Charts(env("GITHUB_REPO").split("/")[0], Registry(), env("REGISTRY_AUTH_FILE"))
    source_time = commit_time(sha)
    evidence = OUT / "chart.json"
    identity = {"source": sha, "version": version}
    try:
        plan = plan_chart(charts, version, OUT / "chart", source_time)
    except Exception:
        write_json(evidence, {"schema": 1, **identity, "reference": charts.reference(version[1:]), "status": "failed"})
        raise
    record = publish_chart(charts, plan, evidence, identity)
    print(f"Chart {record['reference']} {record['status']}: archive {record['content_digest']}, "
          f"manifest {record['manifest_digest']}, Artifact Hub metadata {record['artifacthub_metadata']['digest']}")


class GitHub:
    def __init__(self, repository, token):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
            raise ValueError("invalid GitHub repository")
        self.base = "https://api.github.com/repos/" + repository
        self.token = token

    def request(self, path, method="GET", data=None, binary=False):
        url = path if path.startswith("https://") else self.base + path
        if urllib.parse.urlparse(url).hostname not in ("api.github.com", "uploads.github.com"):
            raise ValueError("unexpected GitHub API host")
        body = data if binary else (json.dumps(data).encode() if data is not None else None)
        request = urllib.request.Request(url, data=body, method=method, headers={
            "Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json",
            "Content-Type": "application/octet-stream" if binary else "application/json", "User-Agent": "dnsweaver-release"})
        # Authenticated API requests must not forward credentials on redirects.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None
        with urllib.request.build_opener(NoRedirect).open(request, timeout=60) as response:
            return json.load(response)

    def tag_commit(self, version):
        obj = self.request("/git/ref/tags/" + version)["object"]
        for _ in range(4):
            if obj["type"] == "commit":
                return obj["sha"]
            if obj["type"] != "tag":
                break
            obj = self.request("/git/tags/" + obj["sha"])["object"]
        raise ValueError("public release tag does not resolve to a commit")

    def prepare(self, plan, body, assets):
        try:
            release = self.request("/releases/tags/" + plan["version"])
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
            # The tag endpoint may omit drafts; enumerate before creating one
            # so a retry after an upload failure resumes the existing draft.
            release = None
            page = 1
            while release is None:
                batch = self.request(f"/releases?per_page=100&page={page}")
                release = next((r for r in batch if r["tag_name"] == plan["version"]), None)
                if len(batch) < 100:
                    break
                page += 1
            if release is None:
                release = self.request("/releases", "POST", {"tag_name": plan["version"], "target_commitish": plan["source"],
                    "name": plan["version"], "body": body, "draft": True, "prerelease": "-" in plan["version"], "make_latest": "false"})
        if release["body"] != body or release["prerelease"] != ("-" in plan["version"]):
            raise ValueError("existing release has different notes or prerelease status")
        existing = {a["name"]: a for a in self.request(f"/releases/{release['id']}/assets?per_page=100")}
        for asset in assets:
            wanted = digest(asset.read_bytes())
            if asset.name in existing:
                if existing[asset.name].get("digest") != wanted:
                    raise ValueError("existing release asset has a different or unavailable digest")
                continue
            if not release["draft"]:
                raise ValueError("published release is missing qualification evidence")
            upload = release["upload_url"].split("{")[0] + "?" + urllib.parse.urlencode({"name": asset.name})
            receipt = self.request(upload, "POST", asset.read_bytes(), binary=True)
            if receipt.get("digest") != wanted:
                raise ValueError("uploaded evidence digest mismatch")
        return release

    def publish(self, release):
        if release["draft"]:
            release = self.request(f"/releases/{release['id']}", "PATCH", {"draft": False, "make_latest": "false"})
        if release["draft"]:
            raise RuntimeError("release is still draft")

    def published_versions(self) -> list["PublishedVersion"]:
        """Enumerate published versions, stopping rather than truncating.

        Every supported, non-draft tag is returned, whatever GitHub's prerelease flag
        says, so the `rc` comparison sees the whole history. The flag travels with the
        tag for the stable streams to read.
        """
        versions = []
        for page in range(1, 101):
            batch = self.request(f"/releases?per_page=100&page={page}")
            if not isinstance(batch, list):
                raise TypeError("invalid GitHub releases response")
            for release in batch:
                tag = release["tag_name"]
                # Skip drafts and tags that are not release identities.
                if not release["draft"] and VERSION.fullmatch(tag):
                    versions.append(PublishedVersion(tag, bool(release["prerelease"])))
            if len(batch) < 100:
                return versions
        raise ValueError("GitHub release enumeration exceeded 100 pages")

    def latest(self):
        return self.request("/releases/latest")["id"]

    def set_latest(self, release_id):
        self.request(f"/releases/{release_id}", "PATCH", {"make_latest": "true"})
        if self.latest() != release_id:
            raise RuntimeError("GitHub latest release did not update")


class PublishedVersion(NamedTuple):
    """A published release tag and whether GitHub flags the release as a prerelease."""

    tag: str
    prerelease: bool


def version_key(tag: str) -> tuple[int, int, int, int, int]:
    """Order release tags by SemVer precedence: beta.N < rc.N < the stable version."""
    match = VERSION.fullmatch(tag)
    if match is None:
        raise ValueError("release tag must be a semantic version")
    major, minor, patch, stage, number = match.groups()
    rank = {"beta": 0, "rc": 1, None: 2}[stage]
    return int(major), int(minor), int(patch), rank, int(number or 0)


def image_version_key(version: str) -> tuple[int, int, int, bool, tuple[tuple[int, int | str], ...]]:
    """Compare OCI version strings by SemVer precedence, ignoring build metadata."""
    match = IMAGE_VERSION.fullmatch(version) if isinstance(version, str) else None
    if match is None:
        raise ValueError("image version metadata is missing or invalid")
    major, minor, patch, prerelease = match.groups()
    identifiers: list[tuple[int, int | str]] = []
    for part in prerelease.split(".") if prerelease else ():
        if part.isdecimal():
            if len(part) > 1 and part.startswith("0"):
                raise ValueError("image version metadata has an invalid numeric prerelease identifier")
            identifiers.append((0, int(part)))
        else:
            identifiers.append((1, part))
    return int(major), int(minor), int(patch), prerelease is None, tuple(identifiers)


def rc_alias_digest(registry: Registry, repository: str, candidate: str) -> tuple[bool, str | None]:
    """Decide whether rc can advance and return the digest used for rollback."""
    ref = repository + ":rc"
    try:
        previous = registry.optional_resolve(ref, strict=True)
        if previous is None:
            return True, None
        current = registry.image_version(repository + "@" + previous)
        advances = image_version_key(candidate) > image_version_key(current)
    except (AttributeError, KeyError, OSError, RuntimeError, subprocess.SubprocessError, TypeError, ValueError) as exc:
        raise RuntimeError(f"cannot establish the current version behind {ref}; rc promotion refused") from exc
    if not advances:
        print(f"Keeping {ref} at {current}; {candidate} does not advance it.")
    return advances, previous


def release_aliases(version: str, published: list[PublishedVersion | str]) -> list[str]:
    """Select the moving aliases for which this candidate is the newest published version.

    `vX.Y`, `vX` and `latest` follow stable versions only, so a prerelease never moves
    them. `rc` follows the newest version of any kind, so it also moves for a stable
    release that is the newest, and never for an older line's patch.

    The `rc` comparison counts every published tag, even a stable-shaped one that GitHub
    flags as a prerelease. The registry version also gates each actual `rc` move.
    The flag only keeps the tag out of the stable streams. A bare tag string counts
    as unflagged.
    """
    candidate = version_key(version)
    keys = [candidate]
    stable = [candidate] if candidate[3] == 2 else []
    for item in published:
        tag, flagged = (item.tag, item.prerelease) if isinstance(item, PublishedVersion) else (item, False)
        try:
            key = version_key(tag)
        except ValueError as exc:
            raise ValueError("published version is invalid") from exc
        keys.append(key)
        if key[3] == 2 and not flagged:
            stable.append(key)
    aliases = []
    if "-" not in version:
        major, minor = candidate[:2]
        if candidate == max(key for key in stable if key[:2] == candidate[:2]):
            aliases.append(f"v{major}.{minor}")
        if candidate == max(key for key in stable if key[0] == major):
            aliases.append(f"v{major}")
        if candidate == max(stable):
            aliases.append("latest")
    if candidate == max(keys):
        aliases.append("rc")
    return aliases


def promote(plan, registries, github, registry, notes, assets, journal):
    if github.tag_commit(plan["version"]) != plan["source"]:
        raise ValueError("public tag does not match qualified source")
    if registry.resolve(plan["image"]) != plan["digest"]:
        raise ValueError("qualified index digest mismatch")
    # Inspect every immutable destination before the first public write. The
    # final immutable_copy checks again because another writer may race us.
    for repository in registries:
        existing = registry.optional_resolve(repository + ":" + plan["version"])
        if existing is not None and existing != plan["digest"]:
            raise ValueError("immutable destination tag already has different content")
    aliases = release_aliases(plan["version"], github.published_versions())
    previous = {}
    for repository in registries:
        for alias in aliases:
            ref = repository + ":" + alias
            if alias == "rc":
                advances, current = rc_alias_digest(registry, repository, plan["version"])
                if advances:
                    previous[ref] = current
                continue
            # Existing latest is still required: first-ever bootstrap remains
            # an explicit operator action outside ordinary promotion.
            previous[ref] = registry.resolve(ref) if alias == "latest" else registry.optional_resolve(ref)
    previous_release = github.latest() if "latest" in aliases else None
    state = {"source": plan["source"], "version": plan["version"], "digest": plan["digest"],
        "previous_aliases": previous, "previous_release": previous_release,
        "previous_latest": {r: previous[r + ":latest"] for r in registries if r + ":latest" in previous}}
    write_json(journal, {**state, "phase": "prepared"})
    for repository in registries:
        registry.immutable_copy(plan["image"], repository + ":" + plan["version"])
    release = github.prepare(plan, notes, assets)
    github.publish(release)
    write_json(journal, {**state, "phase": "release-published"})
    changed = []
    release_changed = False
    try:
        for ref in previous:
            changed.append(ref)  # include an ambiguous failed write
            registry.copy(plan["image"], ref)
        if "latest" in aliases:
            release_changed = True
            github.set_latest(release["id"])
    except Exception:
        failures = []
        if release_changed:
            try:
                github.set_latest(previous_release)
            except Exception:  # noqa: BLE001
                # Protocol read-back can fail after applying the compensation.
                # Record any ordinary error and continue all registry restores;
                # the outer handler re-raises the original promotion failure.
                failures.append("github-latest")
        retained = []
        for ref in reversed(changed):
            if previous[ref] is None:
                # Registry deletion is by digest and could remove the immutable
                # version too. Preserve first-time aliases for operator read-back.
                retained.append(ref)
                continue
            try:
                repository = ref.rsplit(":", 1)[0]
                registry.copy(repository + "@" + previous[ref], ref)
            except Exception:  # noqa: BLE001
                # A malformed response must not skip the other compensations
                # or replace the original error; the journal records this one.
                failures.append(ref)
        write_json(journal, {**state, "phase": "latest-update-failed",
            "rollback_failures": failures, "retained_new_aliases": retained})
        raise
    write_json(journal, {**state, "phase": "complete"})


def changelog_entry(version: str, changelog: str) -> str:
    """Return the body of the `## [X.Y.Z]` changelog entry for a release tag."""
    match = re.search(r"^## \[" + re.escape(version[1:]) + r"\][^\n]*\n(.*?)(?=^## \[|\Z)", changelog, re.M | re.S)
    if not match or not match[1].strip():
        raise ValueError("release has no versioned changelog entry")
    return match[1]


def check_release_notes(version: str, entry: str) -> None:
    """Fail unless a minor or major release's changelog entry opens as the format requires.

    From NOTES_FROM on, a release whose patch number is 0 (every minor and major, and
    each of their release candidates) opens with a non-empty `### Highlights` section.
    A major also needs a non-empty `### Migration notes` section straight after it;
    on a minor it is optional, but when present it must not be empty. Patch releases
    are exempt. The generated sections (`### Added` and the rest) follow both.
    """
    key = version_key(version)
    if key[:3] < NOTES_FROM or key[2] != 0:
        return
    sections = re.split(r"^### +(.*?) *$", entry, flags=re.M)
    # re.split returns [preamble, title, body, title, body, ...].
    if sections[0].strip():
        raise ValueError(f"{version} changelog entry has text before its first section")
    titles = sections[1::2]
    bodies = {title: body.strip() for title, body in zip(titles, sections[2::2])}
    if not titles or titles[0] != "Highlights" or not bodies["Highlights"]:
        raise ValueError(f"{version} changelog entry must open with a non-empty Highlights section")
    major = key[1] == 0
    if "Migration notes" in titles:
        if titles[1] != "Migration notes":
            raise ValueError(f"{version} changelog entry must place Migration notes straight after Highlights")
        if not bodies["Migration notes"]:
            raise ValueError(f"{version} changelog entry has an empty Migration notes section")
    elif major:
        raise ValueError(f"{version} is a major release and its changelog entry needs a Migration notes section")


def publish():
    if env("RELEASE_PUBLISH") != "yes":
        raise ValueError("publication requires RELEASE_PUBLISH=yes")
    plan = read_json(OUT / "plan.json")
    sha, version = source_identity()
    if plan["source"] != sha or plan["version"] != version or not VERSION.fullmatch(version):
        raise ValueError("publication requires the qualified release tag")
    records = qualification(OUT, sha, version)
    if not DIGEST.fullmatch(plan["digest"]) or not plan["image"].endswith("@" + plan["digest"]):
        raise ValueError("release plan is not digest-bound")
    if read_json(OUT / "provenance.json") != provenance(records, sha, version, plan["digest"]):
        raise ValueError("provenance differs from qualification")
    evidence = release_assets(records)
    if (OUT / "SHA256SUMS").read_text() != checksums(evidence):
        raise ValueError("release checksums differ from qualification")
    entry = changelog_entry(version, (ROOT / "CHANGELOG.md").read_text())
    check_release_notes(version, entry)
    repositories = ["ghcr.io/" + env("GITHUB_REPO"), "docker.io/" + env("DOCKERHUB_USERNAME") + "/dnsweaver"]
    notes = entry.strip() + "\n\n## Container images\n\n" + "\n".join(f"- `{r}:{version}`" for r in repositories)
    notes += "\n\nImage index: `" + plan["digest"] + "`. Qualification evidence and SBOMs are attached.\n"
    notes += "\n## Standalone Linux\n\n"
    notes += "\n".join(f"- `{record['native_archive']['file']}`" for record in records)
    notes += "\n\nVerify the archive against `SHA256SUMS` before extracting it.\n"
    assets = [*evidence, OUT / "SHA256SUMS"]
    # The staging registry retains the same stable aliases for private users;
    # its name belongs only in the private plan/journal, never public notes.
    promote(plan, repositories + [env("CI_REGISTRY_IMAGE")], GitHub(env("GITHUB_REPO"), env("GITHUB_TOKEN")), Registry(), notes, assets, OUT / "publication.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "scan", "assemble", "publish", "publish-chart"))
    parser.add_argument("--arch", choices=ARCHES)
    args = parser.parse_args()
    if args.command in ("build", "scan"):
        if not args.arch:
            parser.error("--arch is required")
        {"build": build, "scan": scan}[args.command](args.arch)
    else:
        {"assemble": assemble, "publish": publish, "publish-chart": publish_release_chart}[args.command]()


if __name__ == "__main__":
    main()
