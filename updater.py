"""
updater.py
----------
GitHub Releases auto-updater for ZetaCore changer.

Triggered automatically right after live "Approved" authentication succeeds on startup.
Checks https://api.github.com/repos/Engr-Zihad/zetacore-releases/releases/latest
against version.BUILD_NUMBER, downloads ZetaCore_changer_Setup.exe into
%TEMP%\\ZetaCore_Update\\ with progress reporting, verifies PE header ("MZ") and
file size, writes apply_update.bat (/VERYSILENT /SUPPRESSMSGBOXES /NORESTART),
launches it detached, and exits via os._exit(0).
"""

from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import urlparse

import requests

import config
import version


_GITHUB_TIMEOUT_S = 10
_DOWNLOAD_TIMEOUT = (10, 120)
_TARGET_ASSET_NAME = "ZetaCore_changer_Setup.exe"
_PE_MAGIC = b"MZ"


@dataclass(frozen=True)
class ReleaseInfo:
    """Metadata for an available remote installer release."""
    tag_name: str
    remote_tuple: Tuple[int, int, int]
    asset_name: str
    download_url: str
    expected_size: int = 0


def _make_session() -> requests.Session:
    s = requests.Session()
    s.trust_env = False
    s.verify = True
    return s


def _headers() -> Dict[str, str]:
    return {
        "User-Agent": f"ZetaCore-changer/{version.APP_VERSION} (Build {version.BUILD_NUMBER})",
        "Accept": "application/vnd.github+json",
    }


def _is_trusted_github_url(raw_url: str) -> bool:
    """Restrict GitHub API and asset downloads strictly to HTTPS GitHub hosts."""
    try:
        parsed = urlparse(str(raw_url or "").strip())
        if parsed.scheme.lower() != "https":
            return False
        host = (parsed.hostname or "").strip().lower()
        return (
            host == "github.com"
            or host.endswith(".github.com")
            or host == "githubusercontent.com"
            or host.endswith(".githubusercontent.com")
        )
    except Exception:
        return False


def parse_version_tuple(tag: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse release tag or build tag into a comparable (major, minor, build) tuple.
    Examples:
      "v1.0.2"  -> (1, 0, 2)
      "1.0.15"  -> (1, 0, 15)
      "build-4" -> (1, 0, 4)
      "v3"      -> (1, 0, 3)
    """
    raw = str(tag or "").strip()
    if not raw:
        return None
    nums = [int(n) for n in re.findall(r"\d+", raw)]
    if not nums:
        return None
    if len(nums) == 1:
        return (1, 0, nums[0])
    if len(nums) == 2:
        return (nums[0], nums[1], 0)
    return (nums[0], nums[1], nums[2])


def local_version_tuple(build_number: Optional[int] = None) -> Tuple[int, int, int]:
    bn = version.BUILD_NUMBER if build_number is None else int(build_number)
    return (1, 0, bn)


def _select_installer_asset(assets: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(assets, list):
        return None
    exact = None
    fallback = None
    for item in assets:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        url = str(item.get("browser_download_url") or "").strip()
        if not name or not _is_trusted_github_url(url):
            continue
        if name.lower() == _TARGET_ASSET_NAME.lower():
            exact = item
            break
        low = name.lower()
        if low.endswith(".exe") and "zetacore" in low and "setup" in low and fallback is None:
            fallback = item
    return exact or fallback


def get_update_staging_dir() -> Path:
    """Return %TEMP%\\ZetaCore_Update staging directory."""
    temp_root = (
        os.environ.get("TEMP")
        or os.environ.get("TMP")
        or tempfile.gettempdir()
    )
    staging = Path(temp_root) / "ZetaCore_Update"
    staging.mkdir(parents=True, exist_ok=True)
    return staging


def check_latest_release(
    local_build: Optional[int] = None,
    session: Optional[requests.Session] = None,
) -> Optional[ReleaseInfo]:
    """
    Query GitHub latest release for GITHUB_RELEASE_REPO (10s timeout).
    Returns ReleaseInfo ONLY when a newer release containing ZetaCore_changer_Setup.exe
    is published; returns None otherwise (including 404/no releases/offline).
    """
    api_url = f"https://api.github.com/repos/{config.GITHUB_RELEASE_REPO}/releases/latest"
    if not _is_trusted_github_url(api_url):
        return None

    own_sess = session is None
    sess = session or _make_session()
    try:
        resp = sess.get(
            api_url,
            headers=_headers(),
            timeout=_GITHUB_TIMEOUT_S,
            allow_redirects=True,
        )
        if resp.status_code != 200:
            return None
        if resp.url and not _is_trusted_github_url(resp.url):
            return None
        data = resp.json()
    except Exception:
        return None
    finally:
        if own_sess:
            try:
                sess.close()
            except Exception:
                pass

    if not isinstance(data, dict) or data.get("draft"):
        return None

    tag_name = str(data.get("tag_name") or data.get("name") or "").strip()
    remote_ver = parse_version_tuple(tag_name)
    if remote_ver is None:
        return None

    if remote_ver <= local_version_tuple(local_build):
        return None

    asset = _select_installer_asset(data.get("assets"))
    if not asset:
        return None

    dl_url = str(asset.get("browser_download_url") or "").strip()
    if not _is_trusted_github_url(dl_url):
        return None

    try:
        expected_size = max(0, int(asset.get("size") or 0))
    except Exception:
        expected_size = 0

    return ReleaseInfo(
        tag_name=tag_name,
        remote_tuple=remote_ver,
        asset_name=str(asset.get("name") or _TARGET_ASSET_NAME),
        download_url=dl_url,
        expected_size=expected_size,
    )


def verify_pe_installer(installer_path: Path, expected_size: int = 0) -> None:
    """Verify downloaded installer file is non-empty and starts with Windows 'MZ' PE magic."""
    if not installer_path.is_file():
        raise RuntimeError(f"Installer not found: {installer_path}")

    size = installer_path.stat().st_size
    if size <= 0:
        raise RuntimeError("Downloaded installer file is empty (0 bytes).")
    if expected_size > 0 and size != expected_size:
        raise RuntimeError(
            f"Downloaded installer size mismatch (got {size} bytes, expected {expected_size})."
        )

    with open(installer_path, "rb") as f:
        magic = f.read(2)
    if magic != _PE_MAGIC:
        raise RuntimeError(
            f"Downloaded file is not a valid Windows executable (header={magic!r})."
        )


def download_installer(
    release: ReleaseInfo,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    session: Optional[requests.Session] = None,
) -> Path:
    """
    Download ZetaCore_changer_Setup.exe into %TEMP%\\ZetaCore_Update\\ with
    chunked progress callbacks, then verify size > 0 and PE 'MZ' header.
    """
    if not _is_trusted_github_url(release.download_url):
        raise RuntimeError("Untrusted download URL rejected.")

    staging = get_update_staging_dir()
    target = staging / _TARGET_ASSET_NAME
    part_path = staging / f"{_TARGET_ASSET_NAME}.part"

    for p in (target, part_path):
        try:
            if p.exists():
                p.unlink()
        except Exception:
            pass

    own_sess = session is None
    sess = session or _make_session()
    try:
        with sess.get(
            release.download_url,
            headers={"User-Agent": _headers()["User-Agent"]},
            stream=True,
            timeout=_DOWNLOAD_TIMEOUT,
            allow_redirects=True,
        ) as resp:
            if resp.status_code != 200:
                raise RuntimeError(f"Installer download returned HTTP {resp.status_code}.")
            if resp.url and not _is_trusted_github_url(resp.url):
                raise RuntimeError("Untrusted redirect URL during installer download.")

            try:
                total = int(resp.headers.get("Content-Length") or release.expected_size or 0)
            except Exception:
                total = release.expected_size or 0

            downloaded = 0
            with open(part_path, "wb") as fh:
                for chunk in resp.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    fh.write(chunk)
                    downloaded += len(chunk)
                    if callable(progress_cb):
                        progress_cb(downloaded, max(total, downloaded))

        os.replace(part_path, target)
    finally:
        if own_sess:
            try:
                sess.close()
            except Exception:
                pass
        if part_path.exists():
            try:
                part_path.unlink()
            except Exception:
                pass

    verify_pe_installer(target, expected_size=release.expected_size)
    return target


def resolve_relaunch_exe() -> Path:
    """Determine target ZetaCore_changer.exe path to relaunch after silent install."""
    if sys.executable and Path(sys.executable).name.lower() == "zetacore_changer.exe":
        return Path(sys.executable).resolve()
    local_app = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return Path(local_app) / "ZetaCore_changer" / "ZetaCore_changer.exe"


def write_apply_update_bat(
    installer_path: Path,
    relaunch_exe: Optional[Path] = None,
    staging_dir: Optional[Path] = None,
) -> Path:
    """
    Generate %TEMP%\\ZetaCore_Update\\apply_update.bat to silently install the update
    (/VERYSILENT /SUPPRESSMSGBOXES /NORESTART), relaunch ZetaCore_changer.exe, and
    clean up temporary staging files.
    """
    staging = staging_dir or installer_path.parent
    staging.mkdir(parents=True, exist_ok=True)
    bat_path = staging / "apply_update.bat"

    exe_target = relaunch_exe or resolve_relaunch_exe()
    fallback_exe = r"%LOCALAPPDATA%\ZetaCore_changer\ZetaCore_changer.exe"

    bat_content = (
        "@echo off\r\n"
        "setlocal\r\n"
        "timeout /t 2 /nobreak >nul\r\n"
        f'"{installer_path}" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART '
        "/CLOSEAPPLICATIONS /FORCECLOSEAPPLICATIONS\r\n"
        f'del /f /q "{installer_path}" >nul 2>&1\r\n'
        f'if exist "{exe_target}" (\r\n'
        f'    start "" "{exe_target}"\r\n'
        f') else if exist "{fallback_exe}" (\r\n'
        f'    start "" "{fallback_exe}"\r\n'
        ")\r\n"
        'del /f /q "%~f0" >nul 2>&1\r\n'
    )
    bat_path.write_text(bat_content, encoding="utf-8")
    return bat_path


def launch_updater_and_exit(
    bat_path: Path,
    exit_fn: Optional[Callable[[int], Any]] = None,
) -> None:
    """Spawn apply_update.bat detached without console window and exit immediately via os._exit(0)."""
    creation_flags = 0
    if sys.platform == "win32":
        creation_flags = (
            getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            | getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        )

    subprocess.Popen(
        ["cmd.exe", "/c", str(bat_path)],
        cwd=str(bat_path.parent),
        creationflags=creation_flags,
        close_fds=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
    )

    if callable(exit_fn):
        exit_fn(0)
    else:
        os._exit(0)
