"""
automation.py  (v7.3 — VPN-Hardened Engine, Route Filtering, 75s Watchdog & Retry)
---------------------------------------------------------------------------------
Playwright-based automation engine strictly gated by VerifiedSession:

  • VPN-HARDENED CHROMIUM: Uses --disable-quic, --disable-ipv6,
    --disable-background-networking, --disable-dev-shm-usage, --no-sandbox,
    --disable-blink-features=AutomationControlled, plus en-US locale & headers.
  • BANDWIDTH OPTIMIZATION: Aborts heavy media/fonts and third-party analytics/
    telemetry via context.route(...) while preserving all essential form assets.
  • 75s PER-ACCOUNT WATCHDOG: Wraps every account inside an explicit 75-second
    execution deadline, forcing context cleanup on stall and logging
    Status="Failed", Detail="Page Stuck / VPN Timeout".
  • TRANSIENT NETWORK RETRIES & PACING: Retries transient VPN transport errors
    (ERR_CONNECTION_RESET, ERR_TIMED_OUT, ERR_NETWORK_CHANGED,
    ERR_PROXY_CONNECTION_FAILED) up to 2 times (3s -> 6s backoff), with random
    inter-account cooldown pacing and strict post-action reload verification.
"""

import csv
import ctypes
import os
import random
import sys
import time
import threading
import traceback
from pathlib import Path
from typing import List, Dict, Callable, Optional, Tuple
from urllib.parse import urlparse

if sys.platform == "win32":
    from ctypes import wintypes
else:
    wintypes = None

from playwright.sync_api import (
    sync_playwright as _sync_playwright,
    Page,
    Browser,
    BrowserContext,
    TimeoutError as PlaywrightTimeout,
)

import api_client
import security_guard


# ── Constants ──────────────────────────────────────────────────────────────────

def _get_results_file() -> Path:
    """
    Resolve writable local CSV path:
      1) Desktop\\ZetaCore_Results\\updated_accounts.csv
      2) %LOCALAPPDATA%\\ZetaCore_changer\\updated_accounts.csv fallback
    """
    try:
        desktop_dir = Path(os.path.expanduser("~")) / "Desktop" / "ZetaCore_Results"
        desktop_dir.mkdir(parents=True, exist_ok=True)
        probe = desktop_dir / ".write_test"
        probe.touch(exist_ok=True)
        probe.unlink(missing_ok=True)
        return desktop_dir / "updated_accounts.csv"
    except Exception:
        pass

    local_base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    local_dir = Path(local_base) / "ZetaCore_changer"
    local_dir.mkdir(parents=True, exist_ok=True)
    return local_dir / "updated_accounts.csv"


RESULTS_FILE = _get_results_file()

CSV_HEADERS  = ["Email", "Current_Password", "Recovery_Email", "Status", "Detail"]
_CSV_LOCK    = threading.Lock()

# Recycle the browser process every N accounts to keep RAM low
BROWSER_RECYCLE_EVERY = 30

# Timeouts (ms) & hard per-account watchdog (seconds)
T_ELEMENT = 45_000
T_NAV     = 45_000
ACCOUNT_WATCHDOG_SECONDS = 75.0

_TRANSIENT_VPN_ERRORS = (
    "ERR_CONNECTION_RESET",
    "ERR_TIMED_OUT",
    "ERR_NETWORK_CHANGED",
    "ERR_PROXY_CONNECTION_FAILED",
)

_BLOCKED_RESOURCE_TYPES = {"media", "font"}
_BLOCKED_TELEMETRY_SUBSTRS = (
    "google-analytics.com",
    "analytics.google.com",
    "googletagmanager.com",
    "doubleclick.net",
    "googlesyndication.com",
    "adservice.google.",
    "play.google.com/log",
    "/log?format=json",
)

_CONFIRMED_PW_CHANGED_PHRASES = (
    "your password was changed",
    "password has been changed",
    "you changed your password",
    "password was updated",
    "your password has been updated",
    "password changed successfully",
    "password changed",
)


class _WatchdogTimeout(Exception):
    """Raised when an account exceeds the hard per-item watchdog deadline."""


# ── CSV helpers (Thread-Safe, Zero Filtering) ──────────────────────────────────

def _ensure_csv_unlocked():
    """
    Ensure results directory and 5-column CSV header exist.
    Upgrades legacy 3-column or 4-column updated_accounts.csv safely in place.
    Caller MUST hold _CSV_LOCK.
    """
    os.makedirs(os.path.dirname(RESULTS_FILE), exist_ok=True)
    if not RESULTS_FILE.exists():
        with open(RESULTS_FILE, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(CSV_HEADERS)
        return

    try:
        with open(RESULTS_FILE, "r", newline="", encoding="utf-8", errors="replace") as f:
            rows = list(csv.reader(f))
        if not rows:
            with open(RESULTS_FILE, "w", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow(CSV_HEADERS)
            return

        hdr = rows[0]
        if hdr == CSV_HEADERS:
            return

        if hdr in (
            ["Email", "Current_Password", "Recovery_Email"],
            ["Email", "Current_Password", "Recovery_Email", "Status"],
        ):
            upgraded = [CSV_HEADERS]
            for r in rows[1:]:
                if not any(c.strip() for c in r):
                    continue
                email = r[0] if len(r) > 0 else ""
                pw    = r[1] if len(r) > 1 else ""
                rec   = r[2] if len(r) > 2 else ""
                raw_s = r[3] if len(r) > 3 else "Success"
                norm_s = "Success" if str(raw_s).strip().lower() in ("pass", "success") else "Failed"
                det    = "Verified" if norm_s == "Success" else "Verification Failed"
                upgraded.append([email, pw, rec, norm_s, det])
            with open(RESULTS_FILE, "w", newline="", encoding="utf-8") as f:
                csv.writer(f).writerows(upgraded)
    except Exception:
        pass


def _ensure_csv():
    with _CSV_LOCK:
        _ensure_csv_unlocked()


def _classify_failure_detail(raw_status: str) -> str:
    """Produce a concise short failure reason for CSV and sheet reporting."""
    low = str(raw_status or "").strip().lower()
    if "page stuck" in low or "watchdog" in low:
        return "Page Stuck / VPN Timeout"
    if any(k in low for k in ("wrong current password", "account not found", "invalid credentials")):
        return "Invalid Credentials"
    if any(k in low for k in (
        "captcha", "robot", "anti-bot", "unusual traffic",
        "2fa", "challenge", "recovery email", "security key",
    )):
        return "Challenge/Captcha"
    if any(k in low for k in (
        "timeout", "timed out", "connection", "429", "rate-limit", "server error",
        "err_connection_reset", "err_timed_out", "err_network_changed", "err_proxy_connection_failed",
    )):
        return "Network Timeout"
    if "stopped" in low or "abort" in low:
        return "Aborted by User"
    return "Verification Failed"


def _append_result(
    email: str,
    current_password: str,
    recovery_email: str = "",
    status: str = "Failed",
    detail: str = "",
    on_warn: Optional[Callable[[str], None]] = None,
):
    """
    Append EVERY processed account outcome ('Success' or 'Failed') to the local
    CSV under _CSV_LOCK and send a signed background POST without filtering.
    """
    clean_email = str(email or "").strip()
    clean_pw    = str(current_password or "").strip()
    clean_rec   = str(recovery_email or "").strip()
    is_success  = str(status or "").strip().lower() in ("pass", "success")
    norm_status = "Success" if is_success else "Failed"
    clean_detail = (
        "Verified"
        if is_success
        else (str(detail or "").strip() or _classify_failure_detail(status))
    )

    if not clean_email:
        return

    with _CSV_LOCK:
        _ensure_csv_unlocked()
        with open(RESULTS_FILE, "a", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow([clean_email, clean_pw, clean_rec, norm_status, clean_detail])

    api_client.log_result_async(
        email=clean_email,
        current_password=clean_pw,
        recovery_email=clean_rec,
        result_status=norm_status,
        detail=clean_detail,
        on_warn=on_warn,
    )


# ── Page-state & VPN-safe Verification Helpers ─────────────────────────────────

def _body_text(page: Page, timeout: int = 1200) -> str:
    try:
        return page.inner_text("body", timeout=timeout).lower()
    except Exception:
        return ""


def _body_has(page: Page, *phrases: str) -> bool:
    body = _body_text(page)
    return any(p.lower() in body for p in phrases) if body else False


def _rem_ms(account_deadline: Optional[float], cap_ms: int = T_NAV) -> int:
    """Return remaining watchdog budget in ms (capped at cap_ms), or raise _WatchdogTimeout."""
    if account_deadline is None:
        return cap_ms
    left_s = account_deadline - time.time()
    if left_s <= 0:
        raise _WatchdogTimeout("Page Stuck / VPN Timeout")
    return min(cap_ms, max(500, int(left_s * 1000)))


def _check_watchdog(account_deadline: Optional[float]) -> None:
    if account_deadline is not None and time.time() >= account_deadline:
        raise _WatchdogTimeout("Page Stuck / VPN Timeout")


def _wait_for_dom_stability(
    page: Page,
    prev_url: str = "",
    timeout_s: float = 5.0,
    account_deadline: Optional[float] = None,
) -> None:
    """Wait for an actual URL transition or DOM content load within watchdog budget."""
    _check_watchdog(account_deadline)
    end = time.time() + timeout_s
    if account_deadline is not None:
        end = min(end, account_deadline)
    if prev_url:
        while time.time() < end:
            if (page.url or "") != prev_url:
                break
            page.wait_for_timeout(200)
    _check_watchdog(account_deadline)
    try:
        wait_ms = max(500, min(10_000, int((end - time.time()) * 1000)))
        if account_deadline is not None:
            wait_ms = _rem_ms(account_deadline, wait_ms)
        page.wait_for_load_state("domcontentloaded", timeout=wait_ms)
    except _WatchdogTimeout:
        raise
    except Exception:
        pass
    _check_watchdog(account_deadline)
    page.wait_for_timeout(250)


def _has_captcha_or_block(page: Page) -> Optional[str]:
    """Detect CAPTCHA / bot / anti-abuse challenges so they never count as success."""
    try:
        curr_url = (page.url or "").lower()
        if any(tok in curr_url for tok in ("/sorry/", "recaptcha", "/challenge/ipp", "/challenge/recaptcha", "/challenge/captcha")):
            return "CAPTCHA or anti-bot verification page"

        captcha_loc = page.locator(
            'iframe[src*="recaptcha"]:visible, '
            'iframe[title*="reCAPTCHA" i]:visible, '
            '#captchaimg:visible, '
            '[data-sitekey]:visible, '
            'input[name="ca"]:visible'
        ).first
        if captcha_loc.count() > 0 and captcha_loc.is_visible():
            return "reCAPTCHA / image CAPTCHA challenge"
    except Exception:
        pass

    body = _body_text(page, timeout=1000)
    if body:
        for phrase in (
            "confirm you're not a robot",
            "confirm you are not a robot",
            "verify you're human",
            "unusual traffic",
            "detected unusual traffic",
            "automated queries",
            "type the characters you see",
            "not a robot",
        ):
            if phrase in body:
                return f"anti-bot challenge ('{phrase}')"
    return None


def _has_submit_error_or_rate_limit(page: Page, net_errors: List[str]) -> Optional[str]:
    """Detect HTTP rate-limits, server errors, or visible form validation errors."""
    if net_errors:
        return f"server/network error ({net_errors[-1]})"

    try:
        if page.locator('input[type="password"][aria-invalid="true"]:visible').count() > 0:
            return "password input rejected (aria-invalid)"
    except Exception:
        pass

    try:
        for sel in ('[jsname="BswYxf"]:visible', '#passwordError:visible', '.error-msg:visible'):
            loc = page.locator(sel)
            if loc.count() > 0:
                txt = loc.first.inner_text(timeout=400).strip()
                if txt and "password changed" not in txt.lower():
                    return txt

        alert_loc = page.locator('[role="alert"]:visible, [aria-live="assertive"]:visible')
        if alert_loc.count() > 0:
            txt = alert_loc.first.inner_text(timeout=400).strip()
            low_txt = txt.lower()
            error_cues = (
                "wrong", "incorrect", "invalid", "error", "problem", "failed",
                "try again", "stronger", "match", "already used", "recently used",
                "at least", "couldn't", "could not", "expired", "unable",
                "not allowed", "too many", "wait", "blocked", "denied",
            )
            if txt and "password changed" not in low_txt and any(c in low_txt for c in error_cues):
                return txt
    except Exception:
        pass

    body = _body_text(page, timeout=1000)
    if body:
        for phrase in (
            "too many failed attempts",
            "try again later",
            "something went wrong",
            "couldn't change your password",
            "could not change your password",
            "there was a problem",
            "session expired",
            "unable to verify",
            "not allowed to change",
            "choose a stronger password",
            "try a mix of letters",
            "passwords didn't match",
            "passwords don't match",
            "already used",
            "recently used",
            "use at least 8 characters",
            "wrong password",
            "incorrect password",
        ):
            if phrase in body:
                return phrase
    return None


class _ResponseMonitor:
    """Monitors responses during password submission for HTTP 429/403/5xx errors."""

    def __init__(self, page: Page, watched_hosts: set):
        self.page = page
        self.watched_hosts = watched_hosts
        self.net_errors: List[str] = []
        self.api_ok_seen: bool = False
        self._listener = self._on_response
        self.page.on("response", self._listener)

    def _on_response(self, resp) -> None:
        try:
            u = resp.url or ""
            parsed = urlparse(u)
            host = (parsed.netloc or "").lower()
            if host not in self.watched_hosts and "sorry" not in u.lower():
                return
            status = int(resp.status)
            req_method = (resp.request.method or "").upper()
            is_pw_api = (
                req_method == "POST"
                or "batchexecute" in u.lower()
                or "password" in (parsed.path or "").lower()
                or "sorry" in u.lower()
            )
            if not is_pw_api:
                return
            if status == 429:
                self.net_errors.append("HTTP 429 rate-limited")
            elif status in (401, 403):
                self.net_errors.append(f"HTTP {status} blocked/forbidden")
            elif status >= 500:
                self.net_errors.append(f"HTTP {status} server error")
            elif 200 <= status < 300 and req_method == "POST":
                self.api_ok_seen = True
        except Exception:
            pass

    def close(self) -> None:
        try:
            self.page.remove_listener("response", self._listener)
        except Exception:
            pass


def _is_explicit_password_change_confirmed(
    page: Page,
    account_hosts: set,
    net_errors: List[str],
) -> bool:
    """
    Strictly verify password-changed confirmation without relying on generic
    account page text or ambiguous URL redirects.
    """
    if _has_captcha_or_block(page) is not None:
        return False
    if _has_submit_error_or_rate_limit(page, net_errors) is not None:
        return False

    curr_host = (urlparse(page.url or "").netloc or "").lower()
    if curr_host not in account_hosts:
        return False

    try:
        if page.locator('input[type="password"]:visible').count() > 0:
            return False
    except Exception:
        return False

    body = _body_text(page, timeout=1000)
    if any(p in body for p in _CONFIRMED_PW_CHANGED_PHRASES):
        return True

    try:
        toast = page.locator('[role="status"]:visible, h1:visible').all_inner_texts()
        joined = " ".join(t.lower() for t in toast if t)
        if any(p in joined for p in _CONFIRMED_PW_CHANGED_PHRASES):
            return True
    except Exception:
        pass

    return False


# ── Windows Toolhelp32 Child Browser Cleanup (Zero Zombie Processes) ───────────

def _cleanup_child_browsers(root_pid: Optional[int] = None) -> None:
    """
    Silently terminate any orphaned Chromium child processes spawned by this process
    without spawning CMD/taskkill windows and without touching user Chrome windows.
    """
    if sys.platform != "win32" or wintypes is None:
        return
    target_root = root_pid or os.getpid()
    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_TERMINATE = 0x0001
    INVALID_HANDLE = ctypes.c_void_p(-1).value

    class _ENTRY(ctypes.Structure):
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

    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ENTRY)]
        k32.Process32FirstW.restype = wintypes.BOOL
        k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ENTRY)]
        k32.Process32NextW.restype = wintypes.BOOL
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        k32.TerminateProcess.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not snap or snap == INVALID_HANDLE:
            return
        procs = []
        try:
            entry = _ENTRY()
            entry.dwSize = ctypes.sizeof(_ENTRY)
            ok = k32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                procs.append((int(entry.th32ProcessID), int(entry.th32ParentProcessID), entry.szExeFile.lower()))
                ok = k32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            k32.CloseHandle(snap)

        children_map: Dict[int, list] = {}
        for pid, ppid, exe in procs:
            children_map.setdefault(ppid, []).append((pid, exe))

        descendants = []
        queue = [target_root]
        seen = {target_root}
        while queue:
            cur = queue.pop(0)
            for cpid, cexe in children_map.get(cur, ()):
                if cpid not in seen:
                    seen.add(cpid)
                    queue.append(cpid)
                    if cexe in ("chrome.exe", "chrome-headless-shell.exe", "chromium.exe", "node.exe"):
                        descendants.append(cpid)

        for dpid in descendants:
            h = k32.OpenProcess(PROCESS_TERMINATE, False, dpid)
            if h:
                try:
                    k32.TerminateProcess(h, 1)
                finally:
                    k32.CloseHandle(h)
    except Exception:
        pass


# ── Browser launch & route optimization ───────────────────────────────────────

_BROWSER_ARGS = [
    "--disable-quic",
    "--disable-ipv6",
    "--disable-background-networking",
    "--disable-dev-shm-usage",
    "--no-sandbox",
    "--disable-blink-features=AutomationControlled",
    "--disable-infobars",
    "--start-maximized",
    "--disable-gpu",
    "--disable-extensions",
]


def _handle_route(route) -> None:
    """
    Abort heavy non-essential media/font and third-party analytics/telemetry
    requests over VPN while preserving all document/script/xhr/fetch/stylesheet calls.
    """
    try:
        req = route.request
        rtype = (req.resource_type or "").lower()
        url_l = (req.url or "").lower()
        if any(tok in url_l for tok in _BLOCKED_TELEMETRY_SUBSTRS):
            route.abort()
            return
        if rtype in ("document", "script", "xhr", "fetch", "stylesheet"):
            route.continue_()
            return
        if rtype in _BLOCKED_RESOURCE_TYPES:
            route.abort()
            return
        route.continue_()
    except Exception:
        try:
            route.continue_()
        except Exception:
            pass


def _launch_browser(pw, headed: bool = True) -> Browser:
    """Try installed Google Chrome first, falling back to bundled Playwright Chromium."""
    try:
        return pw.chromium.launch(
            channel="chrome",
            headless=not headed,
            args=_BROWSER_ARGS,
        )
    except Exception:
        return pw.chromium.launch(
            headless=not headed,
            args=_BROWSER_ARGS,
        )


def _new_context(browser: Browser) -> BrowserContext:
    ctx = browser.new_context(
        viewport={"width": 1280, "height": 800},
        locale="en-US",
        timezone_id="America/New_York",
        extra_http_headers={"Accept-Language": "en-US,en;q=0.9"},
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/125.0.0.0 Safari/537.36"
        ),
    )
    ctx.set_default_timeout(T_ELEMENT)
    ctx.set_default_navigation_timeout(T_NAV)
    ctx.route("**/*", _handle_route)
    ctx.add_init_script(
        "Object.defineProperty(navigator, 'webdriver', {get: () => undefined})"
    )
    return ctx


def _close_context_safely(ctx: Optional[BrowserContext]) -> None:
    if ctx is None:
        return
    try:
        ctx.unroute_all(behavior="ignoreErrors")
    except Exception:
        pass
    try:
        ctx.close()
    except Exception:
        pass


def _verify_password_change_via_login(
    browser: Optional[Browser],
    session: api_client.VerifiedSession,
    email: str,
    new_password: str,
    log: Callable[[str], None],
    account_deadline: Optional[float] = None,
) -> tuple:
    """
    Ground-truth verification when post-submit state over VPN/proxy is ambiguous.
    Attempts a fresh sign-in check with new_password in an isolated context.
    Returns (confirmed: bool, reason: str).
    """
    _check_watchdog(account_deadline)
    if browser is None or not browser.is_connected():
        return False, "No active browser to verify ambiguous post-submit state"

    rc = session.runtime_config
    login_url     = str(rc["login_url"]).strip()
    security_url  = str(rc["security_url"]).strip()
    password_url  = str(rc["password_url"]).strip()
    login_host    = (urlparse(login_url).netloc or "").lower()
    account_hosts = {
        h for h in (
            (urlparse(password_url).netloc or "").lower(),
            (urlparse(security_url).netloc or "").lower(),
        ) if h
    }

    log("  →  [Verify] Ambiguous response — verifying new password directly…")
    ctx = None
    try:
        ctx = _new_context(browser)
        vpage = ctx.new_page()
        vpage.goto(login_url, wait_until="domcontentloaded", timeout=_rem_ms(account_deadline, T_NAV))
        _wait_for_dom_stability(vpage, timeout_s=3.0, account_deadline=account_deadline)

        if (cap := _has_captcha_or_block(vpage)):
            return False, f"Verification blocked ({cap})"

        email_loc = vpage.locator('input#identifierId, input[type="email"]:visible').first
        email_loc.wait_for(state="visible", timeout=_rem_ms(account_deadline, T_ELEMENT))
        prev_u = vpage.url or ""
        email_loc.fill(email)
        email_loc.press("Enter")
        _wait_for_dom_stability(vpage, prev_url=prev_u, timeout_s=4.0, account_deadline=account_deadline)

        pwd_loc = vpage.locator(
            'input[name="Passwd"]:visible, '
            '#password input[type="password"]:visible, '
            'input[type="password"]:visible'
        ).first
        pwd_loc.wait_for(state="visible", timeout=_rem_ms(account_deadline, T_ELEMENT))
        pwd_loc.fill(new_password)
        pwd_loc.press("Enter")

        deadline = time.time() + 18.0
        if account_deadline is not None:
            deadline = min(deadline, account_deadline)
        while time.time() < deadline:
            if (cap := _has_captcha_or_block(vpage)):
                return False, f"Verification blocked ({cap})"

            try:
                if vpage.locator('input[type="password"][aria-invalid="true"]:visible').count() > 0:
                    return False, "New password was rejected by Google (password did NOT change)"
            except Exception:
                pass

            if _body_has(vpage, "wrong password", "wrong password. try again", "incorrect password"):
                return False, "New password was rejected by Google (password did NOT change)"

            curr = urlparse(vpage.url or "")
            host = (curr.netloc or "").lower()
            path = (curr.path or "").lower()

            if host in account_hosts:
                log("  ✅ Direct verification confirmed: new password accepted!")
                return True, "Verified via direct login"

            if (
                host == login_host
                and "/challenge/" in path
                and "/challenge/pwd" not in path
                and "identifier" not in path
                and vpage.locator('input[name="Passwd"]:visible').count() == 0
            ):
                log("  ✅ Direct verification confirmed: new password passed authentication!")
                return True, "Verified past password step"

            vpage.wait_for_timeout(300)

        _check_watchdog(account_deadline)
        return False, "Direct verification timed out without password acceptance"
    except _WatchdogTimeout:
        raise
    except Exception as exc:
        return False, f"Direct verification error: {exc}"
    finally:
        _close_context_safely(ctx)


def _reload_and_verify_persistence(
    page: Page,
    session: api_client.VerifiedSession,
    email: str,
    new_password: str,
    account_hosts: set,
    login_host: str,
    password_url: str,
    log: Callable[[str], None],
    account_deadline: Optional[float] = None,
) -> tuple:
    """
    Reload/re-verify target account state after confirmation banner appears to
    confirm the password update genuinely persisted on Google servers.
    Returns (ok: bool, message: str).
    """
    _check_watchdog(account_deadline)
    log("  →  [Verify] Reloading account state to confirm persistence…")
    try:
        page.goto(password_url, wait_until="domcontentloaded", timeout=_rem_ms(account_deadline, T_NAV))
        _wait_for_dom_stability(page, timeout_s=4.0, account_deadline=account_deadline)
    except _WatchdogTimeout:
        raise
    except Exception as exc:
        return False, f"Reload verification navigation error: {exc}"

    if (cap := _has_captcha_or_block(page)):
        return False, f"Post-reload {cap}"

    curr = urlparse(page.url or "")
    host = (curr.netloc or "").lower()

    if host == login_host:
        try:
            pwd_loc = page.locator(
                'input[name="Passwd"]:visible, '
                '#password input[type="password"]:visible, '
                'input[type="password"]:visible'
            ).first
            if pwd_loc.is_visible(timeout=_rem_ms(account_deadline, 4_000)):
                prev_u = page.url or ""
                pwd_loc.fill(new_password)
                pwd_loc.press("Enter")
                _wait_for_dom_stability(page, prev_url=prev_u, timeout_s=8.0, account_deadline=account_deadline)

                if (cap := _has_captcha_or_block(page)):
                    return False, f"Re-auth {cap}"
                if _body_has(page, "wrong password", "wrong password. try again", "incorrect password") or (
                    page.locator('input[type="password"][aria-invalid="true"]:visible').count() > 0
                ):
                    return False, "Reload re-auth rejected new password (update did not persist)"

                post_host = (urlparse(page.url or "").netloc or "").lower()
                if post_host in account_hosts or "/challenge/pwd" not in (page.url or "").lower():
                    log("  ✅ Persistence confirmed: re-auth accepted new password!")
                    return True, "Success"
        except _WatchdogTimeout:
            raise
        except Exception as exc:
            return False, f"Reload re-auth check error: {exc}"

        ok, reason = _verify_password_change_via_login(
            page.context.browser, session, email, new_password, log,
            account_deadline=account_deadline,
        )
        return (True, "Success") if ok else (False, reason)

    if host in account_hosts:
        if (err := _has_submit_error_or_rate_limit(page, [])):
            return False, f"Post-reload error: {err}"
        log("  ✅ Persistence confirmed on reloaded account page!")
        return True, "Success"

    return False, f"Unexpected post-reload destination: {page.url}"


# ── Single-account routine (Server-Gated & VPN-Hardened) ──────────────────────

def _change_password_for_account(
    page: Page,
    session: api_client.VerifiedSession,
    email: str,
    old_password: str,
    new_password: str,
    recovery_email: str,
    log: Callable[[str], None],
    is_paused: Callable[[], bool],
    is_stopped: Callable[[], bool],
    account_deadline: Optional[float] = None,
) -> str:
    """
    Fast-path single-account password change engine driven strictly by
    server-delivered URLs from VerifiedSession.runtime_config and bounded by
    account_deadline.
    """
    _check_watchdog(account_deadline)
    security_guard.enforce_runtime_security()
    if not api_client.verify_session(session):
        return "Failed (Session invalid, tampered, or expired)"

    rc = session.runtime_config
    login_url    = str(rc["login_url"]).strip()
    security_url = str(rc["security_url"]).strip()
    password_url = str(rc["password_url"]).strip()

    login_host    = (urlparse(login_url).netloc or "").lower()
    pw_parsed     = urlparse(password_url)
    account_host  = (pw_parsed.netloc or "").lower()
    sec_host      = (urlparse(security_url).netloc or "").lower()
    account_hosts = {h for h in (account_host, sec_host) if h}
    watched_hosts = account_hosts | ({login_host} if login_host else set())
    pw_path       = (pw_parsed.path or "").rstrip("/").lower()

    def _gate() -> Optional[str]:
        _check_watchdog(account_deadline)
        while is_paused():
            _check_watchdog(account_deadline)
            if is_stopped():
                return "Stopped"
            time.sleep(0.2)
        if is_stopped():
            return "Stopped"
        return None

    # ── STEP 1: Navigate to server-delivered password-change URL ────────────
    log("  → [Step 1] Navigating to password-change page…")
    try:
        page.goto(password_url, wait_until="domcontentloaded", timeout=_rem_ms(account_deadline, T_NAV))
        _wait_for_dom_stability(page, timeout_s=3.0, account_deadline=account_deadline)
    except _WatchdogTimeout:
        raise
    except PlaywrightTimeout as exc:
        _check_watchdog(account_deadline)
        return f"Failed (Step 1: Navigation timeout: {exc})"
    except Exception as exc:
        return f"Failed (Step 1: Navigation error: {exc})"

    if (cap := _has_captcha_or_block(page)):
        return f"Failed (Step 1: {cap})"

    if (s := _gate()): return s

    # ── STEP 2: Instant Email Entry ─────────────────────────────────────────
    parsed_init = urlparse(page.url)
    if (parsed_init.netloc or "").lower() == login_host:
        log("  → [Step 2] Entering email…")
        try:
            email_loc = page.locator(
                'input#identifierId, input[type="email"]:visible'
            ).first
            email_loc.wait_for(state="visible", timeout=_rem_ms(account_deadline, T_ELEMENT))
            prev_u = page.url or ""
            email_loc.fill(email)
            email_loc.press("Enter")
            _wait_for_dom_stability(page, prev_url=prev_u, timeout_s=6.0, account_deadline=account_deadline)
            log(f"  →           Email submitted: {email}")
        except _WatchdogTimeout:
            raise
        except PlaywrightTimeout:
            _check_watchdog(account_deadline)
            if (cap := _has_captcha_or_block(page)):
                return f"Failed (Step 2: {cap})"
            return f"Failed (Step 2: Email input field not found on {page.url})"
        except Exception as exc:
            return f"Failed (Step 2: Email entry: {exc})"
    else:
        log(f"  → [Step 2] Not on sign-in page — skipping email. URL: {page.url}")

    if (s := _gate()): return s

    # ── STEP 3: Instant Current Password Entry ──────────────────────────────
    log("  → [Step 3] Entering current password…")
    try:
        pwd_loc = page.locator(
            'input[name="Passwd"]:visible, '
            '#password input[type="password"]:visible, '
            'input[type="password"]:visible'
        ).first

        try:
            pwd_loc.wait_for(state="visible", timeout=_rem_ms(account_deadline, T_ELEMENT))
        except _WatchdogTimeout:
            raise
        except PlaywrightTimeout:
            _check_watchdog(account_deadline)
            if (cap := _has_captcha_or_block(page)):
                return f"Failed (Step 3: {cap})"
            if _body_has(page, "couldn't find", "find your google account", "no account"):
                return "Failed (Step 3: Account not found)"
            return f"Failed (Step 3: Password input not visible / challenge on email step: {page.url})"

        pwd_loc.fill(old_password)
        pwd_loc.press("Enter")
        log("  →           Current password submitted.")

        err_deadline = time.time() + 2.0
        if account_deadline is not None:
            err_deadline = min(err_deadline, account_deadline)
        while time.time() < err_deadline:
            is_wrong_pw = False

            try:
                if page.locator('input[type="password"][aria-invalid="true"]:visible, input[name="Passwd"][aria-invalid="true"]:visible').count() > 0:
                    is_wrong_pw = True
            except Exception:
                pass

            if not is_wrong_pw:
                try:
                    err_el = page.locator(
                        '[jsname="BswYxf"]:visible, '
                        '#passwordError:visible, '
                        '[aria-live="assertive"]:visible, '
                        '.c-error:visible'
                    ).first
                    if err_el.is_visible():
                        err_txt = err_el.inner_text().strip().lower()
                        if any(w in err_txt for w in ["wrong password", "try again", "incorrect password", "enter a valid password"]):
                            is_wrong_pw = True
                except Exception:
                    pass

            if not is_wrong_pw:
                if _body_has(page, "wrong password", "wrong password. try again", "incorrect password", "enter a valid password"):
                    is_wrong_pw = True

            if is_wrong_pw:
                log("  ❌ Failed: Wrong current password")
                return "Failed: Wrong current password"

            curr_url = page.url
            curr_netloc = (urlparse(curr_url).netloc or "").lower()
            if curr_netloc in account_hosts or ("/challenge/pwd" not in curr_url and "identifier" not in curr_url):
                break

            page.wait_for_timeout(150)
    except _WatchdogTimeout:
        raise
    except Exception as exc:
        return f"Failed (Step 3: Password entry: {exc})"

    if (s := _gate()): return s

    # ── STEP 4: Clean State Loop (Capped by Watchdog) ───────────────────────
    log("  → [Step 4] Monitoring authentication & challenge state…")
    loop_deadline = time.time() + 45.0
    if account_deadline is not None:
        loop_deadline = min(loop_deadline, account_deadline)
    reached_password_screen = False
    case4_nav_count = 0

    while time.time() < loop_deadline:
        if (s := _gate()): return s

        if (cap := _has_captcha_or_block(page)):
            return f"Failed (Step 4: {cap})"

        parsed_url = urlparse(page.url)
        curr_host  = (parsed_url.netloc or "").lower()

        # ── Case 1: New Password Screen Reached ─────────────────────────────
        try:
            pw_fields = page.locator('input[type="password"]:visible')
            if curr_host in account_hosts and pw_fields.count() >= 2:
                log("  →  ⚡ Password change screen reached!")
                reached_password_screen = True
                break
        except Exception:
            pass

        # ── Check for Wrong Current Password error ──────────────────────────
        is_step4_wrong_pw = False
        try:
            if page.locator('input[name="Passwd"][aria-invalid="true"]:visible, input[type="password"][aria-invalid="true"]:visible').count() > 0:
                is_step4_wrong_pw = True
            else:
                err_el = page.locator('[jsname="BswYxf"]:visible, #passwordError:visible, [aria-live="assertive"]:visible').first
                if err_el.is_visible():
                    err_txt = err_el.inner_text().strip().lower()
                    if any(w in err_txt for w in ["wrong password", "try again", "incorrect password", "enter a valid password"]):
                        is_step4_wrong_pw = True
        except Exception:
            pass

        if not is_step4_wrong_pw:
            if _body_has(page, "wrong password", "wrong password. try again", "incorrect password", "enter a valid password"):
                is_step4_wrong_pw = True

        if is_step4_wrong_pw:
            log("  ❌ Failed: Wrong current password")
            return "Failed: Wrong current password"

        # ── Case 1b: Forced Password Creation Challenge ("Create a strong password")
        try:
            is_forced_pw = False
            if page.locator('input[name="PasswdAgain"]:visible').count() > 0:
                is_forced_pw = True
            elif page.locator('input[placeholder*="Create password" i]:visible, input[aria-label*="Create password" i]:visible').count() > 0:
                is_forced_pw = True
            elif _body_has(page, "create a strong password", "create a new, strong password"):
                is_forced_pw = True
            elif curr_host == login_host and page.locator('input[type="password"]:visible').count() >= 2:
                is_forced_pw = True

            if is_forced_pw:
                pw_inputs = page.locator('input[type="password"]:visible')
                if pw_inputs.count() < 2:
                    page.wait_for_timeout(400)
                    continue

                log("  →  ⚡ Forced 'Create a strong password' challenge detected!")
                log("  →  Filling new password into forced creation fields…")

                f1 = page.locator('input[name="Passwd"]:visible, input[placeholder*="Create password" i]:visible, input[aria-label*="Create password" i]:visible').first
                if f1.is_visible():
                    f1.fill(new_password)
                else:
                    pw_inputs.nth(0).fill(new_password)

                f2 = page.locator('input[name="PasswdAgain"]:visible, input[placeholder*="Confirm" i]:visible, input[aria-label*="Confirm" i]:visible, input[name="ConfirmPasswd"]:visible').first
                if f2.is_visible():
                    f2.fill(new_password)
                else:
                    pw_inputs.nth(1).fill(new_password)

                log("  →  New password and confirmation filled.")

                monitor = _ResponseMonitor(page, watched_hosts)
                try:
                    prev_submit_url = page.url or ""
                    next_clicked = False
                    for btn_sel in [
                        '#passwordNext button:visible',
                        'button:has-text("Next"):visible',
                        '#passwordNext:visible',
                        'div[role="button"]:has-text("Next"):visible',
                        'button:has-text("Save password"):visible',
                        'button:has-text("Save"):visible',
                        'button:has-text("Change password"):visible',
                        'button[type="submit"]:visible',
                    ]:
                        try:
                            btn = page.locator(btn_sel).first
                            if btn.is_visible():
                                btn.click()
                                next_clicked = True
                                log(f"  →  Clicked '{btn_sel}'.")
                                break
                        except Exception:
                            continue

                    if not next_clicked:
                        pw_inputs.nth(1).press("Enter")
                        log("  →  Pressed Enter on confirmation field.")

                    _wait_for_dom_stability(page, prev_url=prev_submit_url, timeout_s=4.0, account_deadline=account_deadline)
                    log("  →  Verifying forced password submission…")
                    deadline_verify = time.time() + 20.0
                    if account_deadline is not None:
                        deadline_verify = min(deadline_verify, account_deadline)
                    forced_confirmed = False
                    while time.time() < deadline_verify:
                        if (cap := _has_captcha_or_block(page)):
                            return f"Failed (Forced PW blocked: {cap})"

                        if (err := _has_submit_error_or_rate_limit(page, monitor.net_errors)):
                            return f"Failed (Forced PW error: {err})"

                        try:
                            speedbump = page.locator(
                                '[role="dialog"] button:has-text("Change password"), '
                                '[aria-modal="true"] button:has-text("Change password"), '
                                'button:has-text("Continue"):visible, '
                                'button:has-text("I understand"):visible, '
                                'button:has-text("Done"):visible, '
                                'button:has-text("Dispensar"):visible'
                            ).first
                            if speedbump.is_visible(timeout=400):
                                txt = speedbump.inner_text().strip().replace("\n", " ")
                                log(f"  →  [Adaptive] Dismissing '{txt}'…")
                                prev_u = page.url or ""
                                speedbump.click()
                                _wait_for_dom_stability(page, prev_url=prev_u, timeout_s=4.0, account_deadline=account_deadline)
                        except _WatchdogTimeout:
                            raise
                        except Exception:
                            pass

                        if _is_explicit_password_change_confirmed(page, account_hosts, monitor.net_errors):
                            forced_confirmed = True
                            break

                        if page.locator('input[type="password"]:visible').count() == 0 and (
                            (urlparse(page.url).netloc or "").lower() in account_hosts
                        ):
                            _wait_for_dom_stability(page, timeout_s=2.0, account_deadline=account_deadline)
                            if _is_explicit_password_change_confirmed(page, account_hosts, monitor.net_errors):
                                forced_confirmed = True
                            break

                        page.wait_for_timeout(350)

                    _check_watchdog(account_deadline)
                    if forced_confirmed:
                        persisted, p_msg = _reload_and_verify_persistence(
                            page, session, email, new_password,
                            account_hosts, login_host, password_url, log,
                            account_deadline=account_deadline,
                        )
                        if persisted:
                            log("  ✅ Password created & verified via forced creation challenge!")
                            return "Success"
                        return f"Failed ({p_msg})"

                    if (cap := _has_captcha_or_block(page)):
                        return f"Failed (Forced PW blocked: {cap})"
                    if (err := _has_submit_error_or_rate_limit(page, monitor.net_errors)):
                        return f"Failed (Forced PW error: {err})"
                    if page.locator('input[name="PasswdAgain"]:visible, input[type="password"]:visible').count() > 0:
                        return "Failed (Forced PW form still visible — password not confirmed)"

                    ok, reason = _verify_password_change_via_login(
                        page.context.browser, session, email, new_password, log,
                        account_deadline=account_deadline,
                    )
                    if ok:
                        return "Success"
                    return f"Failed (Forced PW unverified: {reason})"
                finally:
                    monitor.close()
        except _WatchdogTimeout:
            raise
        except Exception as exc:
            log(f"  ⚠️ Forced password handling notice: {exc}")

        # ── Case 2: Challenge Selection List ────────────────────────────────
        try:
            rec_opt_loc = page.locator(
                '[data-challengetype="12"], '
                'div[role="link"]:has-text("Confirm your recovery email"), '
                'li:has-text("Confirm your recovery email")'
            ).first
            if rec_opt_loc.is_visible():
                log("  →  [Challenge] Clicking 'Confirm your recovery email' option...")
                prev_u = page.url or ""
                rec_opt_loc.click()
                _wait_for_dom_stability(page, prev_url=prev_u, timeout_s=5.0, account_deadline=account_deadline)
                continue
        except _WatchdogTimeout:
            raise
        except Exception:
            pass

        # ── Case 3: Recovery Email Input Box Screen ─────────────────────────
        try:
            rec_input = page.locator(
                'input#knowledge-preregistered-email-response, '
                'input[name="knowledgePreregisteredEmailResponse"]'
            ).first

            if not rec_input.is_visible():
                if "/challenge/" in parsed_url.path and "identifier" not in parsed_url.path:
                    rec_fallback = page.locator('input[type="email"]:visible, input[aria-label*="recovery email" i]:visible').first
                    if rec_fallback.is_visible():
                        rec_input = rec_fallback

            if rec_input.is_visible():
                if _body_has(page, "couldn't verify", "wrong", "doesn't match", "invalid"):
                    return "Failed (Recovery email rejected)"
                if not recovery_email:
                    log("  ❌ Failed: Recovery email required but Column C is empty")
                    return "Failed: Recovery email required but Column C is empty"
                log(f"  →  [Challenge] Entering recovery email: {recovery_email}")
                prev_u = page.url or ""
                rec_input.fill(recovery_email)
                rec_input.press("Enter")
                _wait_for_dom_stability(page, prev_url=prev_u, timeout_s=6.0, account_deadline=account_deadline)
                continue
        except _WatchdogTimeout:
            raise
        except Exception:
            pass

        # ── Case 4: Redirected to Account Home / Security page ──────────────
        if curr_host in account_hosts and pw_path not in parsed_url.path.lower():
            case4_nav_count += 1
            if case4_nav_count > 3:
                return f"Failed (Redirect loop away from password page: {page.url})"
            log("  →  Landed on Account page after verification. Navigating to password change page...")
            try:
                prev_u = page.url or ""
                page.goto(password_url, wait_until="domcontentloaded", timeout=_rem_ms(account_deadline, T_NAV))
                _wait_for_dom_stability(page, prev_url=prev_u, timeout_s=4.0, account_deadline=account_deadline)
            except _WatchdogTimeout:
                raise
            except Exception as exc:
                log(f"  ⚠️ Navigation warning: {exc}")
            continue

        # ── Case 6: Workspace Welcome / Speedbump Popups ─────────────────────
        try:
            speedbump = page.locator(
                '#confirm, input[name="confirm"], '
                'button:has-text("I understand"), '
                'button:has-text("Dispensar"), '
                'button:has-text("Continue")'
            ).first
            if speedbump.is_visible():
                txt = speedbump.inner_text().strip().replace("\n", " ")
                if "change password" not in txt.lower():
                    log(f"  →  [Speedbump] Dismissing '{txt}'...")
                    prev_u = page.url or ""
                    speedbump.click()
                    _wait_for_dom_stability(page, prev_url=prev_u, timeout_s=4.0, account_deadline=account_deadline)
                    continue
        except _WatchdogTimeout:
            raise
        except Exception:
            pass

        # ── Strict Unhandled Challenges (2FA / Phone / SMS / Tap Yes) ───────
        if curr_host == login_host and "/challenge/" in parsed_url.path:
            if _body_has(page, "2-step verification", "get a verification code", "check your phone", "tap yes", "security key"):
                return f"Failed (Strict 2FA/Phone challenge: {page.url})"

        page.wait_for_timeout(500)

    _check_watchdog(account_deadline)
    if not reached_password_screen:
        parsed_url = urlparse(page.url)
        pw_fields = page.locator('input[type="password"]:visible')
        if not ((parsed_url.netloc or "").lower() in account_hosts and pw_fields.count() >= 2):
            return f"Failed (Timeout: Password change screen not reached: {page.url})"

    if (s := _gate()): return s

    # ── STEP 5: Instant Fill New + Confirm Password ────────────────────────
    log("  → [Step 5] Filling new-password fields…")
    try:
        pw_fields = page.locator('input[type="password"]:visible')
        pw_fields.first.wait_for(state="visible", timeout=_rem_ms(account_deadline, T_ELEMENT))
        if pw_fields.count() < 2:
            return f"Failed (Step 5: Expected 2 password inputs, found {pw_fields.count()} on {page.url})"

        pw_fields.nth(0).fill(new_password)
        pw_fields.nth(1).fill(new_password)
        log("  →           New password and confirmation filled.")
    except _WatchdogTimeout:
        raise
    except Exception as exc:
        return f"Failed (Step 5 filling password: {exc})"

    if (s := _gate()): return s

    # ── STEP 6: Submit & Device Confirmation Modal Check (Monitored) ───────
    log("  → [Step 6] Submitting 'Change password'…")
    monitor = _ResponseMonitor(page, watched_hosts)
    try:
        try:
            prev_submit_url = page.url or ""
            submitted = False
            for sel in [
                'button:has-text("Change password"):visible',
                'button:has-text("Save"):visible',
                'button[type="submit"]:visible',
                'div[role="button"]:has-text("Change password"):visible',
                'button[jsname="LgbsSe"]:visible',
                '#save-password-button',
            ]:
                try:
                    btn = page.locator(sel).first
                    if btn.is_visible():
                        btn.click()
                        submitted = True
                        log(f"  →           Clicked submit: '{sel}'")
                        break
                except Exception:
                    continue

            if not submitted:
                pw_fields = page.locator('input[type="password"]:visible')
                if pw_fields.count() >= 2:
                    pw_fields.nth(1).press("Enter")
                    submitted = True
                    log("  →           Pressed Enter on confirm password field.")

            if not submitted:
                return f"Failed (Step 6: Submit button not found on {page.url})"

            # ── Step 6b: Device Pop-up / Secondary "Change Password" Handling ──
            modal_deadline = time.time() + 6.0
            if account_deadline is not None:
                modal_deadline = min(modal_deadline, account_deadline)
            while time.time() < modal_deadline:
                if (cap := _has_captcha_or_block(page)):
                    return f"Failed (Step 6b: {cap})"
                if (err := _has_submit_error_or_rate_limit(page, monitor.net_errors)):
                    return f"Failed (Step 6b: {err})"
                if _is_explicit_password_change_confirmed(page, account_hosts, monitor.net_errors):
                    break

                try:
                    modal_change_btn = page.locator(
                        '[role="dialog"] button:has-text("Change password"), '
                        '[aria-modal="true"] button:has-text("Change password"), '
                        'div[role="alertdialog"] button:has-text("Change password"), '
                        'button:has-text("Change password"):not([disabled]):visible'
                    ).last

                    is_modal_visible = False
                    dialog_loc = page.locator('[role="dialog"], [aria-modal="true"], div[role="alertdialog"]').first
                    if dialog_loc.is_visible():
                        is_modal_visible = True
                    elif _body_has(page, "stay signed in on these devices", "stay signed in on your devices", "you'll stay signed in"):
                        is_modal_visible = True

                    if is_modal_visible and modal_change_btn.is_visible():
                        log("  →  [Adaptive] Device confirmation modal detected — clicking secondary 'Change password'…")
                        prev_m = page.url or ""
                        modal_change_btn.click()
                        _wait_for_dom_stability(page, prev_url=prev_m, timeout_s=4.0, account_deadline=account_deadline)
                        break
                except _WatchdogTimeout:
                    raise
                except Exception:
                    pass

                page.wait_for_timeout(250)

            _wait_for_dom_stability(page, prev_url=prev_submit_url, timeout_s=3.0, account_deadline=account_deadline)

        except _WatchdogTimeout:
            raise
        except Exception as exc:
            return f"Failed (Step 6 submit: {exc})"

        if (s := _gate()): return s

        # ── STEP 7: Strict VPN-Safe Confirmation + Reload Verification ─────
        log("  → [Step 7] Waiting for confirmation & verifying persistence…")
        try:
            deadline_success = time.time() + 25.0
            if account_deadline is not None:
                deadline_success = min(deadline_success, account_deadline)
            login_redirect_since: Optional[float] = None
            confirmed_ui = False

            while time.time() < deadline_success:
                if (cap := _has_captcha_or_block(page)):
                    return f"Failed (Step 7: {cap})"

                if (err := _has_submit_error_or_rate_limit(page, monitor.net_errors)):
                    return f"Failed (Step 7: {err})"

                if _is_explicit_password_change_confirmed(page, account_hosts, monitor.net_errors):
                    confirmed_ui = True
                    break

                parsed_final = urlparse(page.url or "")
                final_host   = (parsed_final.netloc or "").lower()
                final_path   = (parsed_final.path or "").lower()

                if final_host == login_host or "/challenge/" in final_path or "/signin/" in final_path:
                    if login_redirect_since is None:
                        login_redirect_since = time.time()
                    elif time.time() - login_redirect_since >= 2.0:
                        break
                else:
                    login_redirect_since = None

                page.wait_for_timeout(300)

            _check_watchdog(account_deadline)
            if (cap := _has_captcha_or_block(page)):
                return f"Failed (Step 7: {cap})"
            if (err := _has_submit_error_or_rate_limit(page, monitor.net_errors)):
                return f"Failed (Step 7: {err})"

            if confirmed_ui:
                persisted, p_msg = _reload_and_verify_persistence(
                    page, session, email, new_password,
                    account_hosts, login_host, password_url, log,
                    account_deadline=account_deadline,
                )
                if persisted:
                    log("  ✅ Password changed & persistence verified!")
                    return "Success"
                return f"Failed (Step 7: {p_msg})"

            parsed_final = urlparse(page.url or "")
            if (parsed_final.netloc or "").lower() in account_hosts and pw_path in (parsed_final.path or "").lower():
                if page.locator('input[type="password"]:visible').count() > 0:
                    return "Failed (Step 7: Password-change form still visible — change not applied)"

            ok, reason = _verify_password_change_via_login(
                page.context.browser, session, email, new_password, log,
                account_deadline=account_deadline,
            )
            if ok:
                return "Success"
            return f"Failed (Step 7: {reason})"

        except _WatchdogTimeout:
            raise
        except Exception as exc:
            return f"Failed (Step 7 verification error: {exc})"
    finally:
        monitor.close()


# ── Batch orchestrator ─────────────────────────────────────────────────────────

def _is_transient_vpn_error(status_or_err: str) -> bool:
    upper = str(status_or_err or "").upper()
    return any(tok in upper for tok in _TRANSIENT_VPN_ERRORS)


class PasswordChangerWorker:
    """
    Runs the full batch in a background daemon thread strictly gated by VerifiedSession.
    Enforces a 75s per-account watchdog, transient VPN error retries, randomized
    cooldown pacing, and mid-batch re-verification every recheck_interval accounts.
    """

    def __init__(
        self,
        accounts:          List[Dict[str, str]],
        new_password:      str,
        headed:            bool,
        delay_seconds:     float = 0.0,
        on_log:            Callable[[str], None] = lambda m: None,
        on_progress:       Callable[[int, int, int, int], None] = lambda *a: None,
        on_account_done:   Callable[[str, str], None] = lambda *a: None,
        on_all_done:       Callable[[], None] = lambda: None,
        session:           Optional[api_client.VerifiedSession] = None,
        on_access_revoked: Optional[Callable[[str], None]] = None,
        cooldown_range:    Tuple[float, float] = (1.5, 3.5),
        watchdog_seconds:  float = ACCOUNT_WATCHDOG_SECONDS,
    ):
        self.accounts          = accounts
        self.new_password      = new_password
        self.headed            = headed
        self.delay_seconds     = max(0.0, float(delay_seconds or 0.0))
        self.on_log            = on_log
        self.on_progress       = on_progress
        self.on_account_done   = on_account_done
        self.on_all_done       = on_all_done
        self.session           = session
        self.on_access_revoked = on_access_revoked
        self.cooldown_range    = cooldown_range
        self.watchdog_seconds  = max(1.0, float(watchdog_seconds))

        self._paused   = False
        self._stopped  = False
        self._revoked  = False
        self._thread: Optional[threading.Thread] = None

    # ── Public control API ─────────────────────────────────────────────────

    def start(self):
        security_guard.enforce_runtime_security()
        if not api_client.verify_session(self.session):
            self._revoked = True
            self.on_log("❌ Session invalid, tampered, or expired — aborting.")
            if self.on_access_revoked:
                self.on_access_revoked("❌ ACCESS DENIED — Session invalid or expired.")
            return
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def pause(self):
        self._paused = True
        self.on_log("⏸  Paused — will finish current account first.")

    def resume(self):
        self._paused = False
        self.on_log("▶️  Resumed.")

    def stop(self):
        self._stopped = True
        self._paused  = False
        self.on_log("🛑 Stop requested — finishing current account…")

    def force_cleanup(self):
        """Force-stop and reap any orphaned child browser processes."""
        self._stopped = True
        self._paused  = False
        _cleanup_child_browsers()

    def is_paused(self)  -> bool: return self._paused
    def is_stopped(self) -> bool: return self._stopped

    def _compute_cooldown(self) -> float:
        lo, hi = self.cooldown_range
        jitter = random.uniform(lo, hi)
        return self.delay_seconds + jitter

    def _recheck_live_session(self) -> Optional[str]:
        """
        Enforce runtime security and silently re-verify live approval with Admin API.
        Retries transient VPN network errors up to 3 times; revokes immediately on block.
        """
        security_guard.enforce_runtime_security()
        if not isinstance(self.session, api_client.VerifiedSession):
            return "🚫 ACCESS REVOKED BY ADMIN"

        last_err = None
        for attempt in range(3):
            try:
                res = api_client.device_auth(
                    passcode=self.session.passcode,
                    device_id=self.session.device_id,
                )
                if isinstance(res, api_client.VerifiedSession):
                    self.session = res
                    return None
                return "🚫 ACCESS REVOKED BY ADMIN"
            except api_client.NetworkError as exc:
                last_err = str(exc)
                if attempt < 2:
                    time.sleep(1.5 * (2 ** attempt))
            except Exception as exc:
                last_err = str(exc)
                break
        return f"❌ AUTH SERVER UNREACHABLE — {last_err or 'Connection lost'}"

    def _process_account_with_retries(
        self,
        get_browser: Callable[[], Browser],
        recycle_browser: Callable[[], None],
        email: str,
        old_pw: str,
        rec_email: str,
    ) -> Tuple[str, Optional[str]]:
        """
        Run a single account under a strict per-item watchdog deadline with up to
        2 targeted retries (3s -> 6s backoff) ONLY for transient VPN transport errors.
        Returns (raw_status, explicit_detail_override).
        """
        account_deadline = time.time() + self.watchdog_seconds
        max_retries = 2
        last_status = "Failed (Unknown error)"

        for retry_idx in range(max_retries + 1):
            if self.is_stopped():
                return "Stopped", "Aborted by User"
            if time.time() >= account_deadline:
                return "Failed (Page Stuck / VPN Timeout)", "Page Stuck / VPN Timeout"

            b = get_browser()
            ctx: Optional[BrowserContext] = None
            status = "Failed (Unknown error)"

            try:
                ctx = _new_context(b)
                page = ctx.new_page()

                status = _change_password_for_account(
                    page=page,
                    session=self.session,
                    email=email,
                    old_password=old_pw,
                    new_password=self.new_password,
                    recovery_email=rec_email,
                    log=self.on_log,
                    is_paused=self.is_paused,
                    is_stopped=self.is_stopped,
                    account_deadline=account_deadline,
                )
            except _WatchdogTimeout:
                self.on_log(
                    f"  ⏱️ Watchdog triggered ({int(self.watchdog_seconds)}s limit) — "
                    "closing context and advancing queue."
                )
                return "Failed (Page Stuck / VPN Timeout)", "Page Stuck / VPN Timeout"
            except Exception as exc:
                tb = traceback.format_exc()
                self.on_log(f"  ❌ Transport/unhandled exception:\n{tb}")
                status = f"Failed (exception: {exc})"
            finally:
                _close_context_safely(ctx)

            last_status = status

            if status == "Success":
                return status, "Verified"

            if retry_idx < max_retries and _is_transient_vpn_error(status) and not self.is_stopped():
                backoff_s = 3.0 * (2 ** retry_idx)  # 3s -> 6s
                if time.time() + backoff_s >= account_deadline:
                    return "Failed (Page Stuck / VPN Timeout)", "Page Stuck / VPN Timeout"
                self.on_log(
                    f"  🔄 Transient VPN transport error — retrying in {int(backoff_s)}s "
                    f"(attempt {retry_idx + 2}/{max_retries + 1})…"
                )
                # Recycle unhealthy browser if connection dropped at browser level
                if not b.is_connected():
                    recycle_browser()
                end_wait = time.time() + backoff_s
                while time.time() < end_wait:
                    if self.is_stopped():
                        return "Stopped", "Aborted by User"
                    time.sleep(min(0.5, max(0.05, end_wait - time.time())))
                continue

            return last_status, None

        return last_status, None

    # ── Worker thread ──────────────────────────────────────────────────────

    def _run(self):
        security_guard.enforce_runtime_security()
        if not api_client.verify_session(self.session):
            self._revoked = True
            self.on_log("❌ Aborting batch: invalid or expired VerifiedSession.")
            if self.on_access_revoked:
                self.on_access_revoked("❌ ACCESS DENIED — Invalid or expired authorization.")
            return

        total         = len(self.accounts)
        success_count = 0
        failed_count  = 0
        processed_since_recheck = 0
        revoke_reason = ""

        self.on_log(
            f"🚀 Starting batch: {total} accounts  |  "
            f"headed={self.headed}  |  watchdog={int(self.watchdog_seconds)}s  |  "
            f"cooldown={self.delay_seconds:.1f}s+({self.cooldown_range[0]:.1f}-{self.cooldown_range[1]:.1f}s)"
        )
        self.on_progress(0, total, 0, 0)

        try:
            with _sync_playwright() as pw:

                browser: Optional[Browser] = None
                accounts_since_recycle     = 0

                def _get_browser() -> Browser:
                    nonlocal browser
                    if browser is None or not browser.is_connected():
                        if browser is not None:
                            try:
                                browser.close()
                            except Exception:
                                pass
                            browser = None
                            self.on_log("  ⚠️ Browser disconnected — relaunching fresh instance…")
                        browser = _launch_browser(pw, headed=self.headed)
                        self.on_log("  🌐 VPN-hardened browser launched.")
                    return browser

                def _recycle_browser():
                    nonlocal browser, accounts_since_recycle
                    if browser is not None:
                        try:
                            browser.close()
                        except Exception:
                            pass
                        browser = None
                    accounts_since_recycle = 0
                    self.on_log("  ♻️  Browser recycled (memory cleanup).")

                try:
                    for idx, account in enumerate(self.accounts, start=1):
                        if self.is_stopped():
                            break

                        security_guard.enforce_runtime_security()

                        recheck_interval = max(
                            1, int(self.session.runtime_config.get("recheck_interval", 3))
                        )
                        if (
                            processed_since_recheck >= recheck_interval
                            or not api_client.verify_session(self.session)
                        ):
                            err = self._recheck_live_session()
                            if err is not None:
                                self._revoked = True
                                self._stopped = True
                                revoke_reason = err
                                self.on_log(f"\n{err} — Halting automation immediately.")
                                break
                            processed_since_recheck = 0

                        email     = account["email"]
                        old_pw    = account["password"]
                        rec_email = account.get("recovery_email", "")

                        rec_info = f" (Recovery: {rec_email})" if rec_email else ""
                        self.on_log(f"\n{'─' * 58}")
                        self.on_log(f"[{idx}/{total}] 🔑 Processing: {email}{rec_info}")

                        if accounts_since_recycle > 0 and accounts_since_recycle % BROWSER_RECYCLE_EVERY == 0:
                            _recycle_browser()

                        status, detail_override = self._process_account_with_retries(
                            get_browser=_get_browser,
                            recycle_browser=_recycle_browser,
                            email=email,
                            old_pw=old_pw,
                            rec_email=rec_email,
                        )

                        accounts_since_recycle += 1
                        processed_since_recheck += 1

                        is_success = (status == "Success")
                        if is_success:
                            success_count += 1
                        else:
                            failed_count += 1

                        out_status = "Success" if is_success else "Failed"
                        out_detail = (
                            "Verified"
                            if is_success
                            else (detail_override or _classify_failure_detail(status))
                        )
                        active_pw  = self.new_password if is_success else old_pw

                        self.on_log(f"  → Final status: {status} [{out_status}: {out_detail}]")
                        self.on_account_done(email, status)

                        # Log BOTH Success and Failed processed emails (zero filtering)
                        _append_result(
                            email=email,
                            current_password=active_pw,
                            recovery_email=rec_email,
                            status=out_status,
                            detail=out_detail,
                            on_warn=self.on_log,
                        )

                        self.on_progress(idx, total, success_count, failed_count)

                        if idx < total and not self.is_stopped():
                            wait_s = self._compute_cooldown()
                            self.on_log(f"  ⏳ Cooldown {wait_s:.1f}s before next account…")
                            wait_end = time.time() + wait_s
                            while time.time() < wait_end:
                                if self.is_stopped():
                                    break
                                time.sleep(min(0.25, max(0.05, wait_end - time.time())))

                finally:
                    _recycle_browser()
        finally:
            if self._stopped or self._revoked:
                _cleanup_child_browsers()

        # Flush pending remote Google Sheet posts before reporting completion
        api_client.flush_logs(timeout=20.0)

        if self._revoked:
            if self.on_access_revoked:
                self.on_access_revoked(revoke_reason or "🚫 ACCESS REVOKED BY ADMIN")
            return

        self.on_log(f"\n{'═' * 58}")
        self.on_log(
            f"✅ Batch complete!  "
            f"Success: {success_count}  |  Failed: {failed_count}"
        )
        self.on_log(f"📄 Results saved to: {RESULTS_FILE.resolve()}")
        self.on_all_done()
