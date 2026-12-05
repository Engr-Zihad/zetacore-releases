"""
version.py
----------
Auto-managed build metadata for ZetaCore changer.
BUILD_NUMBER is incremented automatically by build_app.ps1 on every release build.
"""

APP_NAME = "ZetaCore changer"
BUILD_NUMBER = 2
APP_VERSION = f"1.0.{BUILD_NUMBER}"


def get_version_string() -> str:
    """Return human-readable version string."""
    return f"v{APP_VERSION} (Build {BUILD_NUMBER})"
