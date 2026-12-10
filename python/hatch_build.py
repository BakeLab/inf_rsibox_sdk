"""Hatchling build hook that compiles and bundles the native Go `rsibox` CLI."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

PLATFORM_TAGS: dict[tuple[str, str], str] = {
    ("linux", "amd64"): "manylinux_2_17_x86_64.manylinux2014_x86_64.musllinux_1_1_x86_64",
    ("linux", "arm64"): "manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64",
    ("darwin", "universal2"): "macosx_13_0_universal2",
    ("darwin", "arm64"): "macosx_13_0_arm64",
    ("darwin", "amd64"): "macosx_13_0_x86_64",
    ("windows", "amd64"): "win_amd64",
}

ARCH_ALIASES: dict[str, str] = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "universal2": "universal2",
}

SHORT_NAME_LAUNCHER = """#!/bin/sh
# rsi is the short name of rsibox. It runs the client installed beside it.
RSIBOX_INVOKED_AS=rsi exec "$(dirname "$0")/rsibox" "$@"
"""

WINDOWS_SHORT_NAME_LAUNCHER = (
    '@echo off\r\nsetlocal\r\nset "RSIBOX_INVOKED_AS=rsi"\r\n"%~dp0rsibox.exe" %*\r\n'
)


def _resolve_target() -> tuple[str, str]:
    target_os = os.environ.get("BB_GOOS", platform.system().lower()).strip().lower()
    raw_arch = os.environ.get("BB_GOARCH", platform.machine().lower()).strip().lower()
    target_arch = ARCH_ALIASES.get(raw_arch, raw_arch)
    return target_os, target_arch


def _platform_tag(target_os: str, target_arch: str) -> str:
    tag = PLATFORM_TAGS.get((target_os, target_arch))
    if tag is None:
        raise ValueError(
            f"Unsupported rsibox wheel target ({target_os}/{target_arch}); "
            "supported targets are linux/amd64, linux/arm64, darwin/universal2, "
            "darwin/arm64, darwin/amd64, and windows/amd64"
        )
    return f"py3-none-{tag}"


def _go_build(cli_dir: Path, out_path: Path, goos: str, goarch: str, version: str) -> None:
    env = os.environ.copy()
    env["CGO_ENABLED"] = "0"
    env["GOOS"] = goos
    env["GOARCH"] = goarch
    ldflags = f"-s -w -X main.version={version}"
    subprocess.run(
        ["go", "build", "-trimpath", "-ldflags", ldflags, "-o", str(out_path), "."],
        cwd=cli_dir,
        env=env,
        check=True,
    )


def _build_or_stage_cli(
    root: Path,
    stage_dir: Path,
    target_os: str,
    target_arch: str,
    pkg_version: str,
) -> Path | None:
    suffix = ".exe" if target_os == "windows" else ""
    staged_bin = stage_dir / f"rsibox-{target_os}-{target_arch}{suffix}"

    prebuilt = os.environ.get("BB_PREBUILT_CLI", "").strip()
    if prebuilt:
        src = Path(prebuilt)
        if not src.is_file():
            raise ValueError(f"BB_PREBUILT_CLI does not exist: {src}")
        shutil.copy2(src, staged_bin)
        if target_os != "windows":
            staged_bin.chmod(0o755)
        return staged_bin

    cli_dir = root.parent / "cli"
    if not (cli_dir / "go.mod").is_file():
        # Building from a standalone sdist without ../cli: produce a pure-Python SDK wheel.
        return None

    if (target_os, target_arch) == ("darwin", "universal2"):
        arm64_bin = stage_dir / "rsibox-darwin-arm64"
        amd64_bin = stage_dir / "rsibox-darwin-amd64"
        _go_build(cli_dir, arm64_bin, "darwin", "arm64", pkg_version)
        _go_build(cli_dir, amd64_bin, "darwin", "amd64", pkg_version)
        subprocess.run(
            ["lipo", "-create", "-output", str(staged_bin), str(arm64_bin), str(amd64_bin)],
            check=True,
        )
        staged_bin.chmod(0o755)
        return staged_bin

    _go_build(cli_dir, staged_bin, target_os, target_arch, pkg_version)
    if target_os != "windows":
        staged_bin.chmod(0o755)
    return staged_bin


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        if self.target_name != "wheel":
            return
        if version == "editable" or os.environ.get("RSIBOX_PURE_WHEEL") == "1":
            return

        root = Path(self.root)
        target_os, target_arch = _resolve_target()
        tag = _platform_tag(target_os, target_arch)

        stage_dir = root / ".rsibox-go-build"
        stage_dir.mkdir(parents=True, exist_ok=True)

        cli_bin = _build_or_stage_cli(
            root=root,
            stage_dir=stage_dir,
            target_os=target_os,
            target_arch=target_arch,
            pkg_version=self.metadata.version,
        )
        if cli_bin is None:
            return

        if not cli_bin.is_file() or (target_os != "windows" and not os.access(cli_bin, os.X_OK)):
            raise ValueError(f"Go executable is missing or not executable: {cli_bin}")

        build_data["tag"] = tag
        build_data["pure_python"] = False

        if target_os == "windows":
            build_data["shared_scripts"][str(cli_bin)] = "rsibox.exe"
            launcher = stage_dir / "rsi.cmd"
            launcher.write_bytes(WINDOWS_SHORT_NAME_LAUNCHER.encode("ascii"))
            build_data["shared_scripts"][str(launcher)] = "rsi.cmd"
        else:
            build_data["shared_scripts"][str(cli_bin)] = "rsibox"
            launcher = stage_dir / "rsi"
            launcher.write_text(SHORT_NAME_LAUNCHER, encoding="utf-8")
            launcher.chmod(0o755)
            build_data["shared_scripts"][str(launcher)] = "rsi"
