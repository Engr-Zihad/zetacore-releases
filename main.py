"""
main.py
-------
Production entry point for ZetaCore changer.
"""

import os
import sys

# Set working directory to executable directory in Nuitka/frozen mode, else script dir
_IS_COMPILED = ("__compiled__" in globals()) or bool(getattr(sys, "frozen", False))
if _IS_COMPILED:
    BASE_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

os.chdir(BASE_DIR)

# ── 1. Enforce runtime security BEFORE loading automation or UI ───────────────
import security_guard

security_guard.enforce_runtime_security()


# ── 2. Configure bundled Playwright browsers path BEFORE importing Playwright ──
def _configure_playwright_browsers_path() -> None:
    """Point Playwright to the bundled browsers directory in Nuitka/frozen or local runs."""
    exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    if _IS_COMPILED:
        meipass = getattr(sys, "_MEIPASS", exe_dir)
        candidates = (
            os.path.join(exe_dir, "browsers"),
            os.path.join(meipass, "browsers"),
            os.path.join(BASE_DIR, "browsers"),
            os.path.join(exe_dir, "_internal", "browsers"),
        )
        for candidate in candidates:
            if os.path.isdir(candidate):
                os.environ["PLAYWRIGHT_BROWSERS_PATH"] = candidate
                return
        os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", os.path.join(exe_dir, "browsers"))
    else:
        local_browsers = os.path.join(BASE_DIR, "browsers")
        if os.path.isdir(local_browsers):
            try:
                if any(os.scandir(local_browsers)):
                    os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", local_browsers)
            except OSError:
                pass


_configure_playwright_browsers_path()

# ── Dependency validation (source mode only) ──────────────────────────────────
if not _IS_COMPILED:
    _MISSING = []
    for pkg in ("customtkinter", "playwright", "requests"):
        try:
            __import__(pkg)
        except ImportError:
            _MISSING.append(pkg)

    if _MISSING:
        print("[CRITICAL] Missing required dependencies:")
        for pkg in _MISSING:
            print(f"  - {pkg}")
        print("\nInstall via: pip install -r requirements.txt")
        sys.exit(1)

# ── Launch Application ─────────────────────────────────────────────────────────
from ui import App

if __name__ == "__main__":
    app = App()
    app.mainloop()
