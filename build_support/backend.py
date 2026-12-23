"""Guard the PEP 517 build, including local installs and sdist rebuilds."""

import base64
import csv
import hashlib
import io
import stat
import struct
import tarfile
import tempfile
import tomllib
import zipfile
import zlib
from contextlib import chdir
from pathlib import Path

from flit_core import buildapi

MODULES = {
    f"blackscope/{name}.py"
    for name in (
        "__init__",
        "_workshop",
        "access",
        "access_flow",
        "access_reader",
        "access_routes",
        "advisory",
        "assessment",
        "check",
        "check_again",
        "check_brief",
        "check_compared",
        "check_marks",
        "check_report",
        "cli",
        "code_scan",
        "collection",
        "console",
        "crypto_analysis",
        "crypto_brief",
        "crypto_catalog",
        "crypto_cli",
        "crypto_flow",
        "crypto_go",
        "crypto_go_reader",
        "crypto_java",
        "crypto_java_rules",
        "crypto_java_syntax",
        "crypto_javascript",
        "crypto_javascript_reader",
        "crypto_javascript_rules",
        "crypto_javascript_tokens",
        "crypto_outline",
        "crypto_project",
        "crypto_python",
        "crypto_recommend",
        "crypto_registry",
        "crypto_report",
        "crypto_scan",
        "crypto_settings",
        "crypto_settings_keys",
        "crypto_settings_lists",
        "crypto_settings_manifests",
        "crypto_settings_servers",
        "crypto_store",
        "crypto_walk",
        "dependency_advisories",
        "dependency_check",
        "dependency_data",
        "dependency_locks",
        "dependency_versions",
        "doctor",
        "errors",
        "findings_checks",
        "findings_cli",
        "findings_dedup",
        "findings_export",
        "findings_import",
        "findings_redact",
        "findings_state",
        "findings_store",
        "findings_suggest",
        "findings_triage",
        "findings_words",
        "go_access",
        "go_checks",
        "go_doubts",
        "go_library",
        "go_link",
        "go_routes",
        "go_rules",
        "go_patterns",
        "go_signs",
        "go_syntax",
        "go_types",
        "guidance",
        "interpretation",
        "laboratory",
        "local_chat",
        "markers",
        "policy",
        "programs",
        "recovery",
        "rehearsal",
        "reporting",
        "repository",
        "retention",
        "reviewer",
        "status",
        "system",
        "stopping",
        "storage",
        "weakness",
        "weakness_access",
        "weakness_advice",
        "weakness_brief",
        "weakness_code",
        "weakness_containers",
        "weakness_database",
        "weakness_fields",
        "weakness_firebase",
        "weakness_fix",
        "weakness_fixes_javascript",
        "weakness_fixes_others",
        "weakness_fixes_python",
        "weakness_flow",
        "weakness_go",
        "weakness_forms",
        "weakness_java",
        "weakness_java_access",
        "weakness_java_calls",
        "weakness_java_code",
        "weakness_java_flow",
        "weakness_java_gates",
        "weakness_java_mappers",
        "weakness_java_names",
        "weakness_java_patterns",
        "weakness_java_routes",
        "weakness_java_rules",
        "weakness_java_settings",
        "weakness_java_shapes",
        "weakness_java_sure",
        "weakness_java_units",
        "weakness_headers",
        "weakness_components",
        "weakness_javascript",
        "weakness_javascript_routes",
        "weakness_javascript_rules",
        "weakness_logic",
        "weakness_meaning",
        "weakness_models",
        "weakness_names",
        "weakness_platforms",
        "weakness_python",
        "weakness_python_calls",
        "weakness_python_files",
        "weakness_python_objects",
        "weakness_python_rules",
        "weakness_recommend",
        "weakness_registry",
        "weakness_rules",
        "weakness_scan",
        "weakness_secrets",
        "weakness_settings",
        "weakness_settings_words",
        "weakness_spots",
        "weakness_templates",
        "weakness_units",
        "weakness_unsafe",
        "weakness_uploads",
        "weakness_values",
        "weakness_workflows",
        "weakness_yaml",
        "workers",
        "workflow",
    )
}
LICENSES = {"LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.md"}
SOURCES = (
    MODULES | LICENSES | {"README.md", "pyproject.toml", "build_support/backend.py"}
)


TIMESTAMP = 315532800  # 1980-01-01 UTC, the earliest date a wheel can hold


def require(ok):
    if not ok:
        raise ValueError(
            "Unexpected package input or archive; review the build privately"
        )


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    return path


def sources():
    for directory in ("blackscope", "build_support"):
        require(stat.S_ISDIR(Path(directory).lstat().st_mode))
    for path in Path("blackscope").iterdir():
        if path.name == "__pycache__" and stat.S_ISDIR(path.lstat().st_mode):
            continue
        require(str(path) in MODULES)
    return {name: regular(Path(name)).read_bytes() for name in SOURCES}


def verify_sdist(path, prefix, files):
    with tarfile.open(regular(path), "r:gz") as archive:
        for member in archive:
            require(member.isfile() and member.name.startswith(prefix + "/"))
            name = member.name.removeprefix(prefix + "/")
            require(
                name in files and archive.extractfile(member).read() == files.pop(name)
            )
    require(not files)


def verify_wheel(path, info, files):
    record = f"{info}/RECORD"
    rows = {record: ["", ""]}
    for name, data in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
        rows[name] = ["sha256=" + digest.decode(), str(len(data))]
    with zipfile.ZipFile(regular(path)) as archive:
        require(len(archive.infolist()) == len(rows))
        for member in archive.infolist():
            name = member.orig_filename
            require(name == member.filename and name in rows)
            require(stat.S_IFMT(member.external_attr >> 16) in (0, stat.S_IFREG))
            if name != record:
                require(name in files and archive.read(member) == files.pop(name))
        require(not files)
        for name, *fields in csv.reader(io.StringIO(archive.read(record).decode())):
            require(name in rows and fields == rows.pop(name))
    require(not rows)


def repack_sdist(path):
    """Fix dates and store without compression, whose output varies by zlib build."""
    output = io.BytesIO()
    with (
        tarfile.open(path, "r:gz") as built,
        tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive,
    ):
        for member in built:
            member.mtime = TIMESTAMP
            member.pax_headers = {}
            archive.addfile(member, built.extractfile(member))
    data = output.getvalue()
    parts = [struct.pack("<4BL2B", 31, 139, 8, 0, TIMESTAMP, 0, 255)]
    for start in range(0, len(data), 65535):
        block = data[start : start + 65535]
        last = start + 65535 >= len(data)
        parts += [struct.pack("<BHH", last, len(block), len(block) ^ 65535), block]
    parts.append(struct.pack("<LL", zlib.crc32(data), len(data)))
    path.write_bytes(b"".join(parts))


def repack_wheel(path):
    output = io.BytesIO()
    with zipfile.ZipFile(path) as built, zipfile.ZipFile(output, "w") as archive:
        for member in built.infolist():
            entry = zipfile.ZipInfo(member.filename)
            entry.external_attr = member.external_attr
            archive.writestr(entry, built.read(member))
    path.write_bytes(output.getvalue())


def build(destination, *, wheel):
    inputs = sources()
    version = tomllib.loads(inputs["pyproject.toml"].decode())["project"]["version"]
    prefix = f"blackscope-{version}"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, data in inputs.items():
            (root / name).parent.mkdir(exist_ok=True)
            (root / name).write_bytes(data)
        with chdir(root):
            info = buildapi.prepare_metadata_for_build_wheel(tmp)
            require(info == prefix + ".dist-info")
            if wheel:
                name = buildapi.build_wheel(tmp)
                require(name == prefix + "-py3-none-any.whl")
                repack_wheel(root / name)
                files = {key: inputs[key] for key in MODULES}
                for key in LICENSES:
                    files[f"{info}/licenses/{key}"] = inputs[key]
                for key in ("METADATA", "WHEEL", "entry_points.txt"):
                    files[f"{info}/{key}"] = (root / info / key).read_bytes()
                verify_wheel(root / name, info, files)
            else:
                name = buildapi.build_sdist(tmp)
                require(name == prefix + ".tar.gz")
                repack_sdist(root / name)
                verify_sdist(
                    root / name,
                    prefix,
                    inputs | {"PKG-INFO": (root / info / "METADATA").read_bytes()},
                )
        with (Path(destination) / name).open("xb") as output:
            output.write((root / name).read_bytes())
    return name


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    return build(wheel_directory, wheel=True)


def build_sdist(sdist_directory, config_settings=None):
    return build(sdist_directory, wheel=False)
