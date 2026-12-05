"""
security_guard.py
-----------------
Runtime anti-debug, anti-tamper, anti-MitM, and obfuscated signing key guard
for ZetaCore changer. Designed for native C compilation with Nuitka.
"""

import ctypes
import hmac
import os
import sys
from typing import Optional

import config

if sys.platform == "win32":
    from ctypes import wintypes
else:
    wintypes = None


# ── XOR-Masked Signing Key (66 bytes) & Admin Endpoint Integrity Data ──────────
_K_ENC = (
    253, 155, 182, 3, 13, 100, 200, 201, 203, 102, 114, 7, 145, 224, 244, 69,
    142, 218, 33, 27, 76, 157, 171, 223, 138, 81, 53, 19, 240, 149, 183, 87,
    246, 201, 57, 5, 17, 217, 249, 191, 12, 31, 67, 183, 140, 249, 20, 37,
    163, 109, 75, 1, 62, 245, 162, 252, 111, 50, 23, 157, 240, 225, 6, 51,
    149, 125,
)
_U_ENC = (
    207, 172, 157, 74, 24, 102, 130, 209, 220, 51, 99, 91, 131, 160, 187, 17,
    216, 135, 126, 70, 30, 130, 254, 129, 210, 79, 108, 67, 160, 214, 234, 21,
    232, 139, 38, 27, 0, 218, 244, 189, 45, 9, 9, 176, 152, 131, 45, 25,
    129, 125, 64, 5, 63, 206, 167, 165, 30, 99, 109, 183, 209, 206, 72, 43,
    144, 97, 124, 18, 220, 233, 171, 118, 90, 84, 191, 196, 138, 205, 13, 14,
    142, 112, 6, 56, 243, 138, 130, 26, 22, 83, 153, 170, 239, 29, 114, 20,
    100, 124, 126, 243, 232, 150, 154, 125, 91, 69, 146, 189, 246, 12, 80, 117,
)

_BLOCKED_ENV_VARS = (
    "PYTHONINSPECT",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "SSL_CERT_FILE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
)

_BLOCKED_TOOLS = (
    "fiddler",
    "charles",
    "mitmproxy",
    "mitmdump",
    "x64dbg",
    "x32dbg",
    "ollydbg",
    "ida",
    "ida64",
    "ghidra",
    "wireshark",
    "processhacker",
    "dnspy",
    "cheatengine",
)

_HOSTS_PATH = os.path.join(
    os.environ.get("SystemRoot", r"C:\Windows"),
    "System32",
    "drivers",
    "etc",
    "hosts",
)


def _derive_mask(idx: int) -> int:
    return ((idx * 41 + 0xA7) ^ ((idx << 3) & 0xFF)) & 0xFF


def _decode_bytes(enc: tuple) -> bytes:
    buf = bytearray(len(enc))
    for idx, b in enumerate(enc):
        buf[idx] = b ^ _derive_mask(idx)
    return bytes(buf)


def get_signing_key() -> bytes:
    """Reconstruct and integrity-verify the HMAC signing key dynamically."""
    expected = _decode_bytes(_K_ENC)
    cfg_key = str(getattr(config, "SECRET_SIGNING_KEY", "") or "").encode("utf-8")
    if len(expected) != 66 or not hmac.compare_digest(expected, cfg_key):
        raise RuntimeError("Invalid runtime key integrity state.")
    return expected


def get_admin_url() -> str:
    """Reconstruct and integrity-verify the hardcoded Apps Script URL."""
    expected = _decode_bytes(_U_ENC)
    cfg_url = str(getattr(config, "ADMIN_API_URL", "") or "").strip().encode("utf-8")
    if not expected or not hmac.compare_digest(expected, cfg_url):
        raise RuntimeError("Invalid runtime endpoint integrity state.")
    return expected.decode("ascii")


# ── Windows Toolhelp32 Silent Process Snapshot ─────────────────────────────────

if sys.platform == "win32" and wintypes is not None:
    _TH32CS_SNAPPROCESS = 0x00000002
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize",              wintypes.DWORD),
            ("cntUsage",            wintypes.DWORD),
            ("th32ProcessID",       wintypes.DWORD),
            ("th32DefaultHeapID",   ctypes.c_size_t),
            ("th32ModuleID",        wintypes.DWORD),
            ("cntThreads",          wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase",      wintypes.LONG),
            ("dwFlags",             wintypes.DWORD),
            ("szExeFile",           wintypes.WCHAR * 260),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    _kernel32.IsDebuggerPresent.restype = wintypes.BOOL
    _kernel32.CheckRemoteDebuggerPresent.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    _kernel32.CheckRemoteDebuggerPresent.restype = wintypes.BOOL
    _kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32FirstW.restype = wintypes.BOOL
    _kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32NextW.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _user32.MessageBoxW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
    _user32.MessageBoxW.restype = ctypes.c_int
else:
    _kernel32 = None
    _user32 = None


def _check_debugger() -> Optional[str]:
    if sys.gettrace() is not None:
        return "python-trace"
    if _kernel32 is not None:
        try:
            if _kernel32.IsDebuggerPresent():
                return "native-debugger"
            remote_dbg = wintypes.BOOL(0)
            if _kernel32.CheckRemoteDebuggerPresent(
                _kernel32.GetCurrentProcess(), ctypes.byref(remote_dbg)
            ) and remote_dbg.value:
                return "remote-debugger"
        except Exception:
            pass
    return None


def _check_tampered_env() -> Optional[str]:
    env_upper = {k.upper(): v for k, v in os.environ.items()}
    for var in _BLOCKED_ENV_VARS:
        val = env_upper.get(var, "")
        if val is not None and str(val).strip() != "":
            return f"env:{var}"
    return None


def _protected_domains() -> tuple:
    # Constructed dynamically to avoid static hosts target literals
    return (
        ".".join(("script", "google", "com")),
        ".".join(("script", "googleusercontent", "com")),
    )


def _check_hosts_file(hosts_path: str = _HOSTS_PATH) -> Optional[str]:
    try:
        if not os.path.isfile(hosts_path):
            return None
        targets = _protected_domains()
        with open(hosts_path, "r", encoding="utf-8", errors="ignore") as f:
            for raw_line in f:
                line = raw_line.split("#", 1)[0].strip().lower()
                if not line:
                    continue
                tokens = line.split()
                if len(tokens) < 2:
                    continue
                for tok in tokens[1:]:
                    if any(t == tok or tok.endswith("." + t) for t in targets):
                        return f"hosts:{tok}"
    except Exception:
        pass
    return None


def _matches_blocked_tool(exe_name: str) -> Optional[str]:
    stem = os.path.splitext(exe_name.strip().lower())[0]
    if not stem:
        return None
    for tool in _BLOCKED_TOOLS:
        if (
            stem == tool
            or stem.startswith(tool + "-")
            or stem.startswith(tool + "_")
            or stem.startswith(tool + " ")
        ):
            return tool
    return None


def _check_running_processes() -> Optional[str]:
    if _kernel32 is None:
        return None
    snap = _kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == _INVALID_HANDLE_VALUE:
        return None
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = _kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            matched = _matches_blocked_tool(entry.szExeFile)
            if matched:
                return f"proc:{matched}"
            ok = _kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        _kernel32.CloseHandle(snap)
    return None


def _check_config_integrity() -> Optional[str]:
    try:
        get_signing_key()
        get_admin_url()
    except Exception:
        return "config-integrity"
    return None


def _detect_security_violation() -> Optional[str]:
    """Run all runtime integrity checks; return reason identifier or None."""
    for check_fn in (
        _check_config_integrity,
        _check_debugger,
        _check_tampered_env,
        _check_hosts_file,
        _check_running_processes,
    ):
        hit = check_fn()
        if hit:
            return hit
    return None


def _show_security_alert_and_exit() -> None:
    msg = (
        "Security violation detected. Close debugging or proxy tools and "
        "restart ZetaCore changer."
    )
    if _user32 is not None:
        try:
            _user32.MessageBoxW(
                None,
                msg,
                "ZetaCore changer — Security Alert",
                0x00000010 | 0x00040000,  # MB_ICONERROR | MB_TOPMOST
            )
        except Exception:
            pass
    os._exit(1)


def enforce_runtime_security() -> None:
    """
    Enforce anti-debug, environment integrity, hosts-file anti-hijack,
    and active MitM/RE process detection. Terminates via os._exit(1) on violation.
    """
    if _detect_security_violation() is not None:
        _show_security_alert_and_exit()
