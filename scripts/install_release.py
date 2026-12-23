"""Verify and install the ADSentinel release bundle into a new private venv.

Only local, explicitly listed wheel files are installed. The manifest verifies
consistency with the bundle; it is not a publisher signature.
"""
import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = "release/index.json"
MAX_INDEX_BYTES = 256 * 1024
TARGETS = {"cp312-linux-x86_64", "cp313-linux-x86_64"}
HEX_DIGEST = re.compile(r"[a-f0-9]{64}")
WHEEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+!-]*\.whl")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


class ReleaseError(Exception):
    """An unsupported, invalid, or damaged local release bundle."""


def _no_duplicates(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReleaseError("Duplicate release manifest key.")
        result[key] = value
    return result


def _artifact_path(root: Path, relative: str) -> Path:
    # The index uses portable, fixed relative paths, never arbitrary inputs.
    parts = relative.split("/")
    if any(part in ("", ".", "..") for part in parts) or "\\" in relative:
        raise ReleaseError("Invalid release artifact path.")
    path = root.joinpath(*parts)
    for part in (path, *path.parents):
        if part == root:
            break
        if part.is_symlink():
            raise ReleaseError("Symbolic links are not permitted in release artifacts.")
    if not path.is_file():
        raise ReleaseError(f"Missing release artifact: {relative}")
    return path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_release(root: Path = ROOT) -> dict:
    """Validate every indexed distribution file and each supported target."""
    root = root.resolve()
    try:
        index = _artifact_path(root, INDEX)
        with index.open("rb") as handle:
            raw = handle.read(MAX_INDEX_BYTES + 1)
        if len(raw) > MAX_INDEX_BYTES:
            raise ReleaseError("Release manifest exceeds its size limit.")
        manifest = json.loads(raw, object_pairs_hook=_no_duplicates)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ReleaseError("Unable to read release manifest.") from exc
    if not isinstance(manifest, dict) or set(manifest) != {
        "schema_version", "version", "artifacts", "targets"
    }:
        raise ReleaseError("Invalid release manifest structure.")
    version = manifest["version"]
    if (
        type(manifest["schema_version"]) is not int
        or manifest["schema_version"] != 1
        or not isinstance(version, str)
        or not VERSION.fullmatch(version)
    ):
        raise ReleaseError("Unsupported release manifest version.")
    app_wheel = f"dist/adsentinel-{version}-py3-none-any.whl"
    sdist = f"dist/adsentinel-{version}.tar.gz"
    artifacts = manifest["artifacts"]
    targets = manifest["targets"]
    if (
        not isinstance(artifacts, dict)
        or not 3 <= len(artifacts) <= 200
        or not isinstance(targets, dict)
        or set(targets) != TARGETS
    ):
        raise ReleaseError("Invalid release artifact or target inventory.")
    for relative, digest in artifacts.items():
        if not (
            relative in (app_wheel, sdist)
            or (
                relative.startswith("release/wheelhouse/")
                and WHEEL_NAME.fullmatch(relative.removeprefix("release/wheelhouse/"))
            )
        ):
            raise ReleaseError("Unrecognized release artifact path.")
        if not isinstance(digest, str) or not HEX_DIGEST.fullmatch(digest):
            raise ReleaseError("Invalid release artifact digest.")
        try:
            if _sha256(_artifact_path(root, relative)) != digest:
                raise ReleaseError(f"Checksum mismatch: {relative}")
        except OSError as exc:
            raise ReleaseError("Unable to read release artifacts.") from exc
    used = {sdist}
    for target in targets.values():
        if not isinstance(target, dict) or set(target) != {"bootstrap", "runtime", "development"}:
            raise ReleaseError("Invalid target dependency inventory.")
        runtime, development, bootstrap = target["runtime"], target["development"], target["bootstrap"]
        if (
            not isinstance(bootstrap, str)
            or not bootstrap.startswith("release/wheelhouse/pip-")
            or not bootstrap.endswith("-py3-none-any.whl")
            or not isinstance(runtime, list)
            or not isinstance(development, list)
            or not 1 <= len(runtime) <= 40
            or not 1 <= len(development) <= 40
            or not all(isinstance(item, str) for item in runtime + development)
        ):
            raise ReleaseError("Invalid target dependency inventory.")
        dependencies = runtime + development
        if (
            len(set(dependencies)) != len(dependencies)
            or app_wheel not in runtime
            or bootstrap not in runtime
            or any(item not in artifacts or not item.endswith(".whl") for item in dependencies)
        ):
            raise ReleaseError("Invalid or duplicate target dependency.")
        used.update(dependencies)
    if used != set(artifacts):
        raise ReleaseError("Release artifact inventory does not match the target lists.")
    return manifest


def current_target() -> str:
    """Limit bundled installation to the platform combinations actually validated."""
    target = f"cp{sys.version_info.major}{sys.version_info.minor}-linux-x86_64"
    libc, libc_version = platform.libc_ver()
    try:
        glibc = tuple(int(part) for part in libc_version.split(".")[:2])
    except ValueError:
        glibc = ()
    if (
        platform.system() != "Linux"
        or platform.machine().lower() not in {"x86_64", "amd64"}
        or sys.implementation.name != "cpython"
        or target not in TARGETS
        or libc != "glibc"
        or glibc < (2, 28)
    ):
        raise ReleaseError(
            "Offline bundle requires Linux x86-64, glibc 2.28+, and CPython 3.12 or 3.13."
        )
    return target


def install(root: Path, destination: Path, *, development: bool = False) -> Path:
    manifest = verify_release(root)
    target = manifest["targets"][current_target()]
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise ReleaseError("Run the installer as an unprivileged user, without sudo.")
    # Never reuse, replace, or remove an existing environment.
    root = root.resolve()
    destination = destination.absolute()
    try:
        destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    except OSError as exc:
        raise ReleaseError("Choose a new virtual environment path with an existing parent.") from exc
    try:
        venv.EnvBuilder(with_pip=False, clear=False, symlinks=False).create(destination)
        interpreter = destination / "bin/python"
        wheels = target["runtime"] + (target["development"] if development else [])
        # Pass exact wheel paths. No index, dependency resolution, or remote sources.
        clean_env = os.environ.copy()
        clean_env.pop("PYTHONHOME", None)
        clean_env.pop("PYTHONPATH", None)
        clean_env["PIP_CONFIG_FILE"] = os.devnull
        bootstrap_env = {**clean_env, "PYTHONPATH": str(root / target["bootstrap"])}
        commands = (
            (
                [
                    str(interpreter), "-s", "-m", "pip", "--isolated", "install",
                    "--no-index", "--no-deps", "--no-input", "--disable-pip-version-check",
                    "--no-cache-dir", "--ignore-installed",
                    *(str(root / item) for item in wheels),
                ],
                bootstrap_env,
            ),
            ([str(interpreter), "-I", "-m", "pip", "check", "--disable-pip-version-check"], clean_env),
            ([str(interpreter), "-I", "-m", "adsentinel", "version"], clean_env),
        )
        for command, environment in commands:
            subprocess.run(command, check=True, cwd=destination, env=environment, timeout=300)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ReleaseError(
            "Installation did not complete. The new environment was left in place for inspection."
        ) from exc
    return interpreter


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-only", action="store_true", help="Verify all bundled distributions.")
    parser.add_argument("--venv", type=Path, default=Path(".venv-release"), help="New environment path.")
    parser.add_argument("--dev", action="store_true", help="Also install bundled testing dependencies.")
    args = parser.parse_args()
    try:
        if args.verify_only:
            manifest = verify_release()
            print(f"Verified {len(manifest['artifacts'])} distribution artifacts.")
        else:
            interpreter = install(ROOT, args.venv, development=args.dev)
            print(f"Installation completed: {interpreter}")
    except ReleaseError as exc:
        print(f"Release error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
