"""
ui.py  (v6.3 — ZetaCore changer Hardware Device Approval Edition)
--------------------------------------------------------------------------
Rugged, industrial-grade hardware control deck GUI for ZetaCore changer.
Features an authentic military/industrial computing aesthetic with box-drawing
ASCII art headers, dynamic non-blocking binary data bus streams, mechanical
keycap tactile switch controls, and recessed terminal consoles.

Strictly zero neon glowing animations or blurred lighting effects.
"""

import csv
import shutil
import sys
import threading
from datetime import datetime
from tkinter import filedialog, messagebox
from typing import List, Dict, Optional, Set

import customtkinter as ctk

import api_client
import security_guard
import sheet_loader
import updater
import version
from automation import PasswordChangerWorker, RESULTS_FILE


# ── Mechanical & Industrial Color Palette (NO NEON GLOWS) ─────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

BG_VOID        = "#0B0E11"       # Deep matte obsidian base window
BG_SURFACE     = "#0E1116"       # Header / command deck gunmetal chassis
BG_PANEL       = "#12161C"       # Mechanical module card panels
BG_FIELD       = "#080A0D"       # Recessed terminal log & input interiors

BORDER_STEEL   = "#2B323C"       # Structural titanium/steel borders
BORDER_KEYCAP  = "#3D444D"       # Mechanical keycap borders
BORDER_FOCUS   = "#485363"       # Highlighted / active border

TEXT_PRIMARY   = "#D0D7DE"       # Cool slate / silver (primary readable text)
TEXT_MUTED     = "#768390"       # Steel grey (labels, hex tags, ASCII art)
TEXT_DARK      = "#05070A"       # Dark text for high-contrast badge indicators

ACCENT_GREEN   = "#3FB950"       # Forest-slate green (success, armed, execute)
ACCENT_AMBER   = "#D29922"       # Tactical amber (throttle, halt, warnings)
ACCENT_RED     = "#F85149"       # Brick red (failed, abort, critical)
ACCENT_BLUE    = "#539BF5"       # Muted steel-blue (telemetry info, dump csv)

COLOR_SUCCESS  = ACCENT_GREEN
COLOR_FAIL     = ACCENT_RED
COLOR_WARN     = ACCENT_AMBER
COLOR_INFO     = ACCENT_BLUE
COLOR_MUTED    = TEXT_MUTED

# Monospaced Industrial Hardware Typography
FONT_ASCII      = ("Consolas", 8)
FONT_ASCII_LOCK = ("Consolas", 8)
FONT_HEAD_TITLE = ("Consolas", 13, "bold")
FONT_TITLE      = ("Consolas", 12, "bold")
FONT_SECTION    = ("Consolas", 10, "bold")
FONT_LABEL      = ("Consolas", 10)
FONT_LABEL_BOLD = ("Consolas", 10, "bold")
FONT_SMALL      = ("Consolas", 9)
FONT_MONO       = ("Consolas", 10)
FONT_BUTTON     = ("Consolas", 10, "bold")
FONT_BADGE      = ("Consolas", 8, "bold")


# ── Shifting 8-Bit Binary Bus Pool ─────────────────────────────────────────────
# Encoding 'Z', 'E', 'T', 'A', 'C', 'O', 'R', 'E', '/', '/' + registers
OCTETS_POOL = [
    "01011010",  # 'Z'
    "01000101",  # 'E'
    "01010100",  # 'T'
    "01000001",  # 'A'
    "01000011",  # 'C'
    "01001111",  # 'O'
    "01010010",  # 'R'
    "01000101",  # 'E'
    "00101111",  # '/'
    "00101111",  # '/'
    "01010000",  # 'P'
    "01010111",  # 'W'
    "00101101",  # '-'
    "00110000",  # '0'
    "00110001",  # '1'
]


# ── Mechanical Keycap Switch Helper ───────────────────────────────────────────

def make_mechanical_button(
    master,
    text: str,
    command=None,
    fg_color: str = "#1B2028",
    hover_color: str = "#262C36",
    border_color: str = BORDER_KEYCAP,
    text_color: str = TEXT_PRIMARY,
    width: int = 140,
    height: int = 38,
    font=FONT_BUTTON,
    state: str = "normal",
) -> ctk.CTkButton:
    """
    Creates a physical mechanical keyboard keycap button with sharp edges,
    matte dark finish, and tactile press-shift hover state.
    """
    return ctk.CTkButton(
        master,
        text=text,
        command=command,
        font=font,
        width=width,
        height=height,
        fg_color=fg_color,
        hover_color=hover_color,
        border_color=border_color,
        border_width=1,
        text_color=text_color,
        corner_radius=2,
        state=state,
    )


# ── Helper: load already-succeeded emails from results CSV ─────────────────────

def _load_already_succeeded() -> Set[str]:
    """
    Read updated_accounts.csv and return the set of email addresses whose
    LATEST recorded Status is 'Pass' (or legacy 'Success').
    Never skips 'Fail' rows.
    """
    latest_status: Dict[str, str] = {}
    has_status_col = True
    if not RESULTS_FILE.exists():
        return set()
    try:
        with open(RESULTS_FILE, newline="", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            fieldnames = reader.fieldnames or []
            has_status_col = "Status" in fieldnames
            for row in reader:
                email  = (row.get("Email") or row.get("Account") or "").strip().lower()
                status = (row.get("Status") or "").strip().lower()
                if email:
                    latest_status[email] = status
    except Exception:
        return set()

    if not has_status_col:
        return set(latest_status.keys())
    return {
        e for e, s in latest_status.items()
        if s in ("pass", "success") or s.startswith("success")
    }


# ── Security Lock Screen (Hardware Device Approval Gateway) ───────────────────

class SecurityLockWindow(ctk.CTkToplevel):
    """
    Industrial Security Clearance Gateway.
    Implements a strict Passcode + Hardware Device ID Approval System.
    NO Gmail input required — captures persistent Windows MachineGuid + MAC hash,
    displays Device ID with [ COPY ID ] button, and verifies via ADMIN_API_URL.
    """

    def __init__(self, master):
        super().__init__(master)
        self.master = master
        self.title("ZetaCore changer — Hardware Authorization")
        self.geometry("540x510")
        self.resizable(False, False)
        self.configure(fg_color=BG_VOID)

        self._device_id = api_client.get_device_id()
        self._pc_name   = api_client.get_pc_name()

        # Center on screen
        self.update_idletasks()
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        x = max(0, (sw - 540) // 2)
        y = max(0, (sh - 510) // 2)
        self.geometry(f"540x510+{x}+{y}")

        self.attributes("-topmost", True)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self._binary_offset = 0
        self._binary_stream_id = None

        self._build_ui()
        self._start_binary_stream()
        self.after(150, lambda: self._pw_entry.focus_set())

    def _build_ui(self):
        # Outer Gunmetal Chassis Panel
        container = ctk.CTkFrame(
            self,
            fg_color=BG_PANEL,
            border_color=BORDER_STEEL,
            border_width=1,
            corner_radius=2,
        )
        container.pack(fill="both", expand=True, padx=12, pady=12)

        # ASCII Art Banner
        lock_ascii = (
            "╔══════════════════════════════════════════════════════════════════════╗\n"
            "║  ███████╗███████╗████████╗ █████╗  ██████╗ ██████╗ ██████╗ ███████╗  ║\n"
            "║  ╚══███╔╝██╔════╝╚══██╔══╝██╔══██╗██╔════╝██╔═══██╗██╔══██╗██╔════╝  ║\n"
            "║    ███╔╝ █████╗     ██║   ███████║██║     ██║   ██║██████╔╝█████╗    ║\n"
            "║   ███╔╝  ██╔══╝     ██║   ██╔══██║██║     ██║   ██║██╔══██╗██╔══╝    ║\n"
            "║  ███████╗███████╗   ██║   ██║  ██║╚██████╗╚██████╔╝██║  ██║███████╗  ║\n"
            "║  ╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝  ║\n"
            "║  ZETACORE CHANGER // HARDWARE ACCESS CONTROL       [STATUS: LOCKED]  ║\n"
            "╚══════════════════════════════════════════════════════════════════════╝"
        )
        ctk.CTkLabel(
            container,
            text=lock_ascii,
            font=FONT_ASCII_LOCK,
            text_color=TEXT_MUTED,
            justify="left",
        ).pack(fill="x", padx=12, pady=(12, 4))

        # Real-time Live Non-Blocking Binary Bus Stream
        self._binary_stream_label = ctk.CTkLabel(
            container,
            text="BUS_SEC // 01011010 01000101 01010100 01000001 | RATE: 32-BIT | SEC_LVL: 4",
            font=FONT_SMALL,
            text_color=ACCENT_BLUE,
            anchor="w",
        )
        self._binary_stream_label.pack(fill="x", padx=14, pady=(2, 6))

        # Steel Structural Divider
        ctk.CTkFrame(container, height=1, fg_color=BORDER_STEEL).pack(fill="x", padx=12, pady=(2, 8))

        # ── Hardware Device ID Display Frame ────────────────────────────────
        ctk.CTkLabel(
            container,
            text="[0001] HARDWARE_IDENTITY :: PERSISTENT MACHINE TELEMETRY",
            font=FONT_SECTION,
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).pack(fill="x", padx=14, pady=(0, 4))

        dev_box = ctk.CTkFrame(
            container,
            fg_color=BG_FIELD,
            border_color=BORDER_STEEL,
            border_width=1,
            corner_radius=2,
        )
        dev_box.pack(fill="x", padx=14, pady=(0, 8))

        dev_inner = ctk.CTkFrame(dev_box, fg_color="transparent")
        dev_inner.pack(fill="x", padx=10, pady=8)

        dev_text_col = ctk.CTkFrame(dev_inner, fg_color="transparent")
        dev_text_col.pack(side="left", fill="x", expand=True)

        dev_id_row = ctk.CTkFrame(dev_text_col, fg_color="transparent")
        dev_id_row.pack(fill="x")

        ctk.CTkLabel(
            dev_id_row,
            text="Device ID:",
            font=FONT_LABEL_BOLD,
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).pack(side="left", padx=(0, 6))

        self._dev_id_var = ctk.StringVar(value=self._device_id)
        self._dev_id_entry = ctk.CTkEntry(
            dev_id_row,
            textvariable=self._dev_id_var,
            font=FONT_LABEL_BOLD,
            text_color=ACCENT_BLUE,
            fg_color=BG_FIELD,
            border_width=0,
            height=24,
            state="readonly",
        )
        self._dev_id_entry.pack(side="left", fill="x", expand=True)

        ctk.CTkLabel(
            dev_text_col,
            text=f"PC HOSTNAME: {self._pc_name} | HW-HASH: WINREG+MAC",
            font=FONT_SMALL,
            text_color=TEXT_MUTED,
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        self._copy_btn = make_mechanical_button(
            dev_inner,
            text="[ COPY ID ]",
            command=self._copy_id,
            width=96,
            height=32,
            font=FONT_BADGE,
            fg_color="#18222E",
            hover_color="#223244",
            border_color="#283D54",
            text_color=ACCENT_BLUE,
        )
        self._copy_btn.pack(side="right", padx=(8, 0))

        # ── Passcode Input Section ──────────────────────────────────────────
        ctk.CTkLabel(
            container,
            text="[0002] SECURITY_KEYPAD :: ENTER AUTHORIZATION PASSCODE",
            font=FONT_SECTION,
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).pack(fill="x", padx=14, pady=(0, 4))

        pw_row = ctk.CTkFrame(container, fg_color="transparent")
        pw_row.pack(fill="x", padx=14, pady=(0, 6))

        self._pw_var = ctk.StringVar()
        self._pw_entry = ctk.CTkEntry(
            pw_row,
            textvariable=self._pw_var,
            placeholder_text="Enter hardware authorization passcode...",
            placeholder_text_color=TEXT_MUTED,
            font=FONT_LABEL,
            height=38,
            show="•",
            fg_color=BG_FIELD,
            border_color=BORDER_STEEL,
            border_width=1,
            text_color=TEXT_PRIMARY,
            corner_radius=2,
        )
        self._pw_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self._pw_entry.bind("<Return>", lambda e: self._on_unlock())

        self._toggle_btn = make_mechanical_button(
            pw_row,
            text="[ SHOW ]",
            command=self._toggle_show,
            width=76,
            height=38,
            font=FONT_SMALL,
        )
        self._toggle_btn.pack(side="right")

        # Status label
        self.status_lbl = ctk.CTkLabel(
            container,
            text=">> STATUS: STANDBY // AWAITING PASSCODE INPUT",
            font=FONT_SMALL,
            text_color=TEXT_MUTED,
            anchor="w",
            wraplength=480,
            justify="left",
        )
        self.status_lbl.pack(fill="x", padx=14, pady=(2, 8))

        # Action Buttons
        self._unlock_btn = make_mechanical_button(
            container,
            text="[ UNLOCK / REQUEST ACCESS ]",
            command=self._on_unlock,
            fg_color="#18222E",
            hover_color="#223244",
            border_color="#283D54",
            text_color=ACCENT_BLUE,
            height=40,
            font=FONT_BUTTON,
        )
        self._unlock_btn.pack(fill="x", padx=14, pady=(0, 6))

        self._check_btn = make_mechanical_button(
            container,
            text="[ CHECK APPROVAL ]",
            command=self._on_check_approval,
            fg_color="#1B2028",
            hover_color="#262C36",
            border_color=BORDER_KEYCAP,
            text_color=TEXT_MUTED,
            height=34,
            font=FONT_SMALL,
        )
        self._check_btn.pack(fill="x", padx=14, pady=(0, 10))

    # ── Binary Stream ──────────────────────────────────────────────────────

    def _start_binary_stream(self):
        self._binary_offset = 0
        self._tick_binary_stream()

    def _tick_binary_stream(self):
        try:
            if not self.winfo_exists():
                return
            self._binary_offset = (self._binary_offset + 1) % len(OCTETS_POOL)
            window = [OCTETS_POOL[(self._binary_offset + i) % len(OCTETS_POOL)] for i in range(4)]
            self._binary_stream_label.configure(
                text=f"BUS_SEC // {' '.join(window)} | RATE: 32-BIT | SEC_LVL: 4"
            )
            self._binary_stream_id = self.after(400, self._tick_binary_stream)
        except Exception:
            self._binary_stream_id = None

    def _stop_binary_stream(self):
        if getattr(self, "_binary_stream_id", None) is not None:
            try:
                self.after_cancel(self._binary_stream_id)
            except Exception:
                pass
            self._binary_stream_id = None

    # ── UI Helpers ─────────────────────────────────────────────────────────

    def _copy_id(self):
        """Copies the Hardware Device ID to the system clipboard."""
        try:
            self.clipboard_clear()
            self.clipboard_append(self._device_id)
            self._copy_btn.configure(text="[ COPIED! ]")
            self.after(1500, lambda: self._copy_btn.configure(text="[ COPY ID ]"))
        except Exception:
            pass

    def _toggle_show(self):
        if self._pw_entry.cget("show") == "•":
            self._pw_entry.configure(show="")
            self._toggle_btn.configure(text="[ HIDE ]")
        else:
            self._pw_entry.configure(show="•")
            self._toggle_btn.configure(text="[ SHOW ]")

    def _set_busy(self, busy: bool):
        state = "disabled" if busy else "normal"
        self._unlock_btn.configure(state=state)
        self._check_btn.configure(state=state)
        self._pw_entry.configure(state=state)
        if busy:
            self.status_lbl.configure(
                text=">> STATUS: ⏳ CONTACTING AUTH SERVER...",
                text_color=ACCENT_BLUE,
            )

    # ── Authentication Handlers ────────────────────────────────────────────

    def _on_unlock(self):
        passcode = self._pw_var.get().strip()
        if not passcode:
            self.status_lbl.configure(
                text=">> STATUS: ⚠️ Passcode field is empty. Enter security key.",
                text_color=ACCENT_AMBER,
            )
            self._pw_entry.focus_set()
            return
        self._set_busy(True)
        threading.Thread(
            target=self._auth_thread,
            args=(passcode,),
            daemon=True,
        ).start()

    def _on_check_approval(self):
        passcode = self._pw_var.get().strip()
        if not passcode:
            self.status_lbl.configure(
                text=">> STATUS: ⚠️ Enter your passcode first to check approval status.",
                text_color=ACCENT_AMBER,
            )
            self._pw_entry.focus_set()
            return
        self._set_busy(True)
        threading.Thread(
            target=self._auth_thread,
            args=(passcode,),
            daemon=True,
        ).start()

    def _auth_thread(self, passcode: str):
        try:
            security_guard.enforce_runtime_security()
            result = api_client.device_auth(
                passcode=passcode,
                device_id=self._device_id,
                pc_name=self._pc_name,
            )
            self.after(0, lambda r=result: self._on_auth_result(r, passcode, ""))
        except api_client.NetworkError as exc:
            err_msg = str(exc)
            self.after(0, lambda m=err_msg: self._on_auth_result("networkerror", passcode, m))
        except Exception as exc:
            err_msg = str(exc)
            self.after(0, lambda m=err_msg: self._on_auth_result("networkerror", passcode, m))

    def _on_auth_result(self, result, passcode: str, detail: str):
        if not self.winfo_exists():
            return
        self._set_busy(False)

        if isinstance(result, api_client.VerifiedSession):
            self.status_lbl.configure(
                text=f">> STATUS: ✅ APPROVED — DEVICE {self._device_id} AUTHORIZED",
                text_color=ACCENT_GREEN,
            )
            self._on_approved(result)
            return

        status = str(result or "").strip().lower()

        if status == "pending":
            self.status_lbl.configure(
                text=(
                    f"⏳ REQUEST SENT — Waiting for Admin approval for {self._device_id}. "
                    f"Once approved in Google Sheet, click [ CHECK APPROVAL ]."
                ),
                text_color=ACCENT_AMBER,
            )

        elif status == "blocked":
            self.status_lbl.configure(
                text="🚫 THIS DEVICE HAS BEEN BLOCKED BY ADMIN.",
                text_color=ACCENT_RED,
            )

        elif status == "wrongpassword":
            self.status_lbl.configure(
                text="❌ ACCESS DENIED: INCORRECT PASSCODE.",
                text_color=ACCENT_RED,
            )
            self._pw_entry.delete(0, "end")
            self._pw_entry.focus_set()

        elif status == "tamperdetected":
            self.status_lbl.configure(
                text="❌ SECURITY VIOLATION — Server signature or response tampering detected.",
                text_color=ACCENT_RED,
            )

        else:  # networkerror
            self.status_lbl.configure(
                text="❌ AUTH SERVER UNREACHABLE — Check internet connection.",
                text_color=ACCENT_RED,
            )

    def _on_approved(self, session: api_client.VerifiedSession):
        self.master._session = session
        self.master._authorized = True
        self.master._device_id = session.device_id
        self.master._pc_name = self._pc_name
        self.master._last_passcode = session.passcode
        try:
            self.master._device_badge_label.configure(
                text=f"DEVICE: {self._device_id} [AUTHORIZED]",
                text_color=ACCENT_GREEN,
            )
        except Exception:
            pass
        self._stop_binary_stream()
        self.destroy()
        self.master.deiconify()
        self.master.lift()
        self.master.focus_force()
        self.master.after(200, self.master._schedule_startup_update_check)

    # ── Window Lifecycle ───────────────────────────────────────────────────

    def _on_close(self):
        self._stop_binary_stream()
        self.master.destroy()
        sys.exit(0)

    def destroy(self):
        self._stop_binary_stream()
        super().destroy()


# Compatibility aliases
AuthWindow = SecurityLockWindow
LockScreen = SecurityLockWindow


# ── Main Hardware Terminal Application ─────────────────────────────────────────

class App(ctk.CTk):

    def __init__(self):
        super().__init__()

        # Start hidden until security password unlocked
        self.withdraw()

        self.title(f"ZetaCore changer v{version.APP_VERSION}")
        self.geometry("940x880")
        self.minsize(860, 760)
        self.resizable(True, True)
        self.configure(fg_color=BG_VOID)

        # Center main window
        self.update_idletasks()
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        x = max(0, (sw - 940) // 2)
        y = max(0, (sh - 880) // 2)
        self.geometry(f"940x880+{x}+{y}")

        # State
        self._accounts: List[Dict[str, str]] = []
        self._worker:   Optional[PasswordChangerWorker] = None
        self._running   = False
        self._paused    = False
        self._total     = 0
        self._authorized: bool = False
        self._session:    Optional[api_client.VerifiedSession] = None
        self._device_id:  str = api_client.get_device_id()
        self._pc_name:    str = api_client.get_pc_name()
        self._last_passcode: str = ""
        self._update_checked: bool = False

        self._binary_offset = 0
        self._binary_stream_id = None

        self._build_ui()
        self._start_binary_stream()
        self.protocol("WM_DELETE_WINDOW", self._on_app_close)

        # Display centered security hardware lock window
        self.lock_window = SecurityLockWindow(self)

    def _on_app_close(self):
        """Ensure background worker & any browser child processes exit cleanly."""
        try:
            if self._worker is not None:
                self._worker.force_cleanup()
        except Exception:
            pass
        try:
            api_client.flush_logs(timeout=3.0)
        except Exception:
            pass
        self.destroy()

    # ══════════════════════════════════════════════════════════════════════
    # Automatic GitHub Release Updater (Post-Approval Only)
    # ══════════════════════════════════════════════════════════════════════

    def _schedule_startup_update_check(self):
        """Run non-blocking GitHub release check once right after Approved auth."""
        if self._update_checked or not self._authorized:
            return
        self._update_checked = True

        def _check():
            release = updater.check_latest_release()
            if release is not None and self.winfo_exists():
                self.after(0, lambda r=release: self._begin_auto_update(r))

        threading.Thread(target=_check, daemon=True).start()

    def _begin_auto_update(self, release: updater.ReleaseInfo):
        """Display download progress modal, download Setup, verify MZ, and apply update."""
        if not self.winfo_exists() or not self._authorized:
            return

        dlg = ctk.CTkToplevel(self)
        dlg.title(f"ZetaCore changer — Updating to {release.tag_name}")
        dlg.geometry("460x180")
        dlg.resizable(False, False)
        dlg.configure(fg_color=BG_VOID)
        dlg.transient(self)
        dlg.grab_set()
        dlg.protocol("WM_DELETE_WINDOW", lambda: None)

        self.update_idletasks()
        px = self.winfo_x() + max(0, (self.winfo_width() - 460) // 2)
        py = self.winfo_y() + max(0, (self.winfo_height() - 180) // 2)
        dlg.geometry(f"460x180+{px}+{py}")

        card = ctk.CTkFrame(
            dlg, fg_color=BG_PANEL, border_color=BORDER_STEEL, border_width=1, corner_radius=4
        )
        card.pack(fill="both", expand=True, padx=14, pady=14)

        title_lbl = ctk.CTkLabel(
            card,
            text=f"AUTO-UPDATE AVAILABLE: {release.tag_name}",
            font=FONT_SECTION,
            text_color=ACCENT_GREEN,
        )
        title_lbl.pack(anchor="w", padx=14, pady=(12, 4))

        status_lbl = ctk.CTkLabel(
            card,
            text=">> Downloading ZetaCore_changer_Setup.exe...",
            font=FONT_SMALL,
            text_color=TEXT_PRIMARY,
        )
        status_lbl.pack(anchor="w", padx=14, pady=(0, 8))

        pbar = ctk.CTkProgressBar(
            card, height=14, corner_radius=2,
            fg_color=BG_FIELD, progress_color=ACCENT_BLUE,
        )
        pbar.set(0.0)
        pbar.pack(fill="x", padx=14, pady=(0, 8))

        pct_lbl = ctk.CTkLabel(
            card,
            text="0%  (connecting to GitHub Releases...)",
            font=FONT_SMALL,
            text_color=TEXT_MUTED,
        )
        pct_lbl.pack(anchor="e", padx=14, pady=(0, 10))

        def _on_progress(downloaded: int, total: int):
            if not dlg.winfo_exists():
                return
            ratio = min(1.0, max(0.0, downloaded / max(1, total))) if total > 0 else 0.0
            mb_done = downloaded / (1024 * 1024)
            mb_tot = total / (1024 * 1024) if total > 0 else 0.0
            txt = (
                f"{int(ratio * 100)}%  ({mb_done:.1f} / {mb_tot:.1f} MB)"
                if total > 0
                else f"{mb_done:.1f} MB downloaded"
            )
            dlg.after(0, lambda r=ratio, t=txt: (pbar.set(r), pct_lbl.configure(text=t)))

        def _worker():
            try:
                setup_exe = updater.download_installer(release, progress_cb=_on_progress)
                if dlg.winfo_exists():
                    dlg.after(0, lambda: (
                        pbar.set(1.0),
                        status_lbl.configure(
                            text=">> Verified Windows PE ('MZ') signature. Installing update...",
                            text_color=ACCENT_GREEN,
                        ),
                    ))
                bat_path = updater.write_apply_update_bat(setup_exe)
                updater.launch_updater_and_exit(bat_path)
            except Exception as exc:
                err_txt = str(exc)
                if dlg.winfo_exists():
                    dlg.after(0, lambda m=err_txt: _on_update_failed(m))

        def _on_update_failed(err_msg: str):
            try:
                if dlg.winfo_exists():
                    dlg.grab_release()
                    dlg.destroy()
            except Exception:
                pass
            self._log(f"⚠️ Auto-update failed (continuing current version): {err_msg}")

        threading.Thread(target=_worker, daemon=True).start()

    # ══════════════════════════════════════════════════════════════════════
    # Hardware Terminal UI Construction
    # ══════════════════════════════════════════════════════════════════════

    def _build_ui(self):

        # ── Top Hardware Terminal Header & ASCII Circuit Deck ──────────────
        hdr = ctk.CTkFrame(self, fg_color=BG_SURFACE, corner_radius=0)
        hdr.pack(fill="x", padx=0, pady=0)

        # Top ASCII Banner (Clean, crisp Consolas block circuit)
        ver_tag = f"// ZETACORE CHANGER v{version.APP_VERSION}"[:25].ljust(25)
        main_ascii = (
            "╔════════════════════════════════════════════════════════════════════════════════════════════════╗\n"
            f"║  ███████╗███████╗████████╗ █████╗  ██████╗ ██████╗ ██████╗ ███████╗  {ver_tag} ║\n"
            "║  ╚══███╔╝██╔════╝╚══██╔══╝██╔══██╗██╔════╝██╔═══██╗██╔══██╗██╔════╝  // HARDWARE CONTROL DECK  ║\n"
            "║    ███╔╝ █████╗     ██║   ███████║██║     ██║   ██║██████╔╝█████╗    // PLAYWRIGHT ENGINE CORE ║\n"
            "║   ███╔╝  ██╔══╝     ██║   ██╔══██║██║     ██║   ██║██╔══██╗██╔══╝    // DEVICE AUTH :: SHA-256 ║\n"
            "║  ███████╗███████╗   ██║   ██║  ██║╚██████╗╚██████╔╝██║  ██║███████╗                            ║\n"
            "║  ╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝  [BUS:100MHz] [CORE:ARMED] ║\n"
            "╚════════════════════════════════════════════════════════════════════════════════════════════════╝"
        )
        self.main_ascii_lbl = ctk.CTkLabel(
            hdr,
            text=main_ascii,
            font=FONT_ASCII,
            text_color=TEXT_MUTED,
            justify="left",
        )
        self.main_ascii_lbl.pack(fill="x", padx=16, pady=(10, 4))

        # Hardware Subsystem Status & Live Binary Bus Bar
        hdr_bar = ctk.CTkFrame(hdr, fg_color="transparent")
        hdr_bar.pack(fill="x", padx=16, pady=(0, 8))

        # Left: Realtime Shifting Binary Bus Strip
        self._binary_stream_label = ctk.CTkLabel(
            hdr_bar,
            text="BUS_01 // 01011010 01001001 01001000 01000001 | 64-BIT | 0x3F80",
            font=FONT_SMALL,
            text_color=ACCENT_BLUE,
            anchor="w",
        )
        self._binary_stream_label.pack(side="left")

        # Right: Industrial Telemetry Indicators (Hardware Badges)
        pills_frame = ctk.CTkFrame(hdr_bar, fg_color="transparent")
        pills_frame.pack(side="right")

        # Badge 1: System Armed
        b1 = ctk.CTkFrame(pills_frame, fg_color="#12161C", border_color=BORDER_STEEL, border_width=1, corner_radius=2)
        b1.pack(side="left", padx=3)
        ctk.CTkLabel(b1, text="[SYS: ARMED]", font=FONT_BADGE, text_color=ACCENT_GREEN).pack(padx=6, pady=2)

        # Badge 2: Dynamic Thread Status
        self._thread_pill = ctk.CTkFrame(pills_frame, fg_color="#12161C", border_color=BORDER_STEEL, border_width=1, corner_radius=2)
        self._thread_pill.pack(side="left", padx=3)
        self._thread_badge = ctk.CTkLabel(self._thread_pill, text="[THREAD: IDLE]", font=FONT_BADGE, text_color=TEXT_MUTED)
        self._thread_badge.pack(padx=6, pady=2)

        # Badge 3: Node Secure
        b3 = ctk.CTkFrame(pills_frame, fg_color="#12161C", border_color=BORDER_STEEL, border_width=1, corner_radius=2)
        b3.pack(side="left", padx=3)
        ctk.CTkLabel(b3, text="[NODE: SECURE]", font=FONT_BADGE, text_color=ACCENT_BLUE).pack(padx=6, pady=2)

        # Badge 4: Hardware Device Telemetry Badge (dynamic — updated after auth)
        b4 = ctk.CTkFrame(pills_frame, fg_color="#12161C", border_color=BORDER_STEEL, border_width=1, corner_radius=2)
        b4.pack(side="left", padx=3)
        self._device_badge_label = ctk.CTkLabel(
            b4,
            text=f"DEVICE: {self._device_id} [LOCKED]",
            font=FONT_BADGE,
            text_color=TEXT_MUTED,
        )
        self._device_badge_label.pack(padx=6, pady=2)

        # Steel Structural Divider Line
        ctk.CTkFrame(self, height=1, fg_color=BORDER_STEEL).pack(fill="x", padx=0, pady=0)

        # ── Scrollable Command Matrix Body ─────────────────────────────────
        main = ctk.CTkScrollableFrame(self, fg_color=BG_VOID)
        main.pack(fill="both", expand=True, padx=14, pady=6)

        # ── Module 1: Google Sheet URL Target Stream ───────────────────────
        self._section_header(
            main,
            "[0100] MODULE_01 :: TARGET_STREAM",
            tag="[COL A: EMAIL | COL B: PASSWORD | COL C: RECOVERY]",
        )

        sec1_frame = ctk.CTkFrame(
            main,
            fg_color=BG_PANEL,
            border_color=BORDER_STEEL,
            border_width=1,
            corner_radius=2,
        )
        sec1_frame.pack(fill="x", pady=(0, 8))

        row1 = ctk.CTkFrame(sec1_frame, fg_color="transparent")
        row1.pack(fill="x", padx=12, pady=(10, 6))

        self._sheet_url_var = ctk.StringVar()
        self._sheet_entry = ctk.CTkEntry(
            row1,
            textvariable=self._sheet_url_var,
            placeholder_text="Paste Google Sheet public share link here...",
            placeholder_text_color=TEXT_MUTED,
            font=FONT_LABEL,
            height=38,
            fg_color=BG_FIELD,
            border_color=BORDER_STEEL,
            border_width=1,
            text_color=TEXT_PRIMARY,
            corner_radius=2,
        )
        self._sheet_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self._load_btn = make_mechanical_button(
            row1,
            text="[ ⟳ SYNC_SHEET ]",
            command=self._on_load_sheet,
            fg_color="#1B2028",
            hover_color="#262C36",
            border_color=BORDER_KEYCAP,
            text_color=TEXT_PRIMARY,
            width=140,
            height=38,
            font=FONT_BUTTON,
        )
        self._load_btn.pack(side="right")

        self._sheet_status_label = ctk.CTkLabel(
            sec1_frame,
            text=">> STATUS: STANDBY // No target feed loaded yet.",
            font=FONT_MONO,
            text_color=TEXT_MUTED,
            anchor="w",
        )
        self._sheet_status_label.pack(fill="x", padx=12, pady=(0, 8))

        # ── Module 2: Master Cipher Override ───────────────────────────────
        self._section_header(
            main,
            "[0101] MODULE_02 :: CIPHER_KEY",
            tag="[MASTER RE-AUTHENTICATION KEY]",
        )

        sec2_frame = ctk.CTkFrame(
            main,
            fg_color=BG_PANEL,
            border_color=BORDER_STEEL,
            border_width=1,
            corner_radius=2,
        )
        sec2_frame.pack(fill="x", pady=(0, 8))

        row2 = ctk.CTkFrame(sec2_frame, fg_color="transparent")
        row2.pack(fill="x", padx=12, pady=(10, 6))

        self._new_pw_var = ctk.StringVar()
        self._pw_entry = ctk.CTkEntry(
            row2,
            textvariable=self._new_pw_var,
            placeholder_text="Enter new master password (minimum 8 characters)...",
            placeholder_text_color=TEXT_MUTED,
            font=FONT_LABEL,
            height=38,
            show="●",
            fg_color=BG_FIELD,
            border_color=BORDER_STEEL,
            border_width=1,
            text_color=TEXT_PRIMARY,
            corner_radius=2,
        )
        self._pw_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        self._pw_toggle_btn = make_mechanical_button(
            row2,
            text="[ SHOW ]",
            command=self._toggle_password_visibility,
            width=80,
            height=38,
            font=FONT_SMALL,
        )
        self._pw_toggle_btn.pack(side="right")

        self._pw_strength_label = ctk.CTkLabel(
            sec2_frame,
            text=">> CIPHER ENTROPY: AWAITING INPUT",
            font=FONT_MONO,
            text_color=TEXT_MUTED,
            anchor="w",
        )
        self._pw_strength_label.pack(fill="x", padx=12, pady=(0, 8))
        self._new_pw_var.trace_add("write", self._on_password_typed)

        # ── Module 3: Hardware Timing & Heuristics ─────────────────────────
        self._section_header(
            main,
            "[0110] MODULE_03 :: HARDWARE_TIMING",
            tag="[RUNTIME CONFIGURATION]",
        )

        settings_frame = ctk.CTkFrame(
            main,
            fg_color=BG_PANEL,
            border_color=BORDER_STEEL,
            border_width=1,
            corner_radius=2,
        )
        settings_frame.pack(fill="x", pady=(0, 8))

        # Headed switch
        sw_row = ctk.CTkFrame(settings_frame, fg_color="transparent")
        sw_row.pack(fill="x", padx=14, pady=(10, 6))
        ctk.CTkLabel(
            sw_row,
            text="🖥️  Chromium Display Pipeline (Headed Mode)",
            font=FONT_LABEL,
            text_color=TEXT_PRIMARY,
        ).pack(side="left")

        self._headed_var = ctk.BooleanVar(value=True)
        ctk.CTkSwitch(
            sw_row,
            variable=self._headed_var,
            text="",
            onvalue=True,
            offvalue=False,
            width=50,
            progress_color=ACCENT_GREEN,
            button_color=TEXT_PRIMARY,
            button_hover_color="#FFFFFF",
            fg_color="#1B2028",
        ).pack(side="right")

        # Delay slider
        delay_row = ctk.CTkFrame(settings_frame, fg_color="transparent")
        delay_row.pack(fill="x", padx=14, pady=(2, 6))
        ctk.CTkLabel(
            delay_row,
            text="⏳  Account Switch Throttle (Cooldown Delay):",
            font=FONT_LABEL,
            text_color=TEXT_PRIMARY,
        ).pack(side="left")

        self._delay_label = ctk.CTkLabel(
            delay_row,
            text="[ 00s + JITTER ]",
            font=FONT_MONO,
            text_color=ACCENT_AMBER,
            width=115,
        )
        self._delay_label.pack(side="right")

        self._delay_var = ctk.IntVar(value=0)
        ctk.CTkSlider(
            delay_row,
            from_=0,
            to=30,
            number_of_steps=30,
            variable=self._delay_var,
            command=self._on_delay_change,
            progress_color=ACCENT_AMBER,
            button_color=TEXT_PRIMARY,
            button_hover_color="#FFFFFF",
            fg_color="#1B2028",
        ).pack(side="right", fill="x", expand=True, padx=(12, 8))

        # Skip-already-successful checkbox
        skip_row = ctk.CTkFrame(settings_frame, fg_color="transparent")
        skip_row.pack(fill="x", padx=14, pady=(4, 10))

        self._skip_done_var = ctk.BooleanVar(value=True)
        self._skip_checkbox = ctk.CTkCheckBox(
            skip_row,
            text=f"  ⏭️  Bypass Cached Succeeded Nodes (from {RESULTS_FILE.name})",
            variable=self._skip_done_var,
            font=FONT_LABEL,
            text_color=TEXT_PRIMARY,
            checkbox_width=18,
            checkbox_height=18,
            fg_color=ACCENT_GREEN,
            hover_color=ACCENT_GREEN,
            checkmark_color="#080A0D",
            border_color=BORDER_KEYCAP,
            border_width=1,
            corner_radius=2,
        )
        self._skip_checkbox.pack(side="left", anchor="w")

        # ── Module 4: Execution Telemetry ──────────────────────────────────
        self._section_header(
            main,
            "[0111] MODULE_04 :: EXECUTION_TELEMETRY",
            tag="[LIVE BATCH STATUS]",
        )

        prog_frame = ctk.CTkFrame(
            main,
            fg_color=BG_PANEL,
            border_color=BORDER_STEEL,
            border_width=1,
            corner_radius=2,
        )
        prog_frame.pack(fill="x", pady=(0, 8))

        self._progress_bar = ctk.CTkProgressBar(
            prog_frame,
            height=14,
            corner_radius=2,
            progress_color=ACCENT_GREEN,
            fg_color=BG_FIELD,
            border_color=BORDER_STEEL,
            border_width=1,
        )
        self._progress_bar.pack(fill="x", padx=14, pady=(12, 8))
        self._progress_bar.set(0)

        counters_row = ctk.CTkFrame(prog_frame, fg_color="transparent")
        counters_row.pack(fill="x", padx=14, pady=(0, 10))

        self._progress_text = ctk.CTkLabel(
            counters_row,
            text="[NODES: 0 / 0]",
            font=FONT_LABEL_BOLD,
            text_color=TEXT_PRIMARY,
        )
        self._progress_text.pack(side="left")

        self._success_label = ctk.CTkLabel(
            counters_row,
            text="[✅ SUCCESS: 0]",
            font=FONT_LABEL_BOLD,
            text_color=ACCENT_GREEN,
        )
        self._success_label.pack(side="left", padx=(18, 0))

        self._failed_label = ctk.CTkLabel(
            counters_row,
            text="[❌ FAILED: 0]",
            font=FONT_LABEL_BOLD,
            text_color=ACCENT_RED,
        )
        self._failed_label.pack(side="left", padx=(18, 0))

        self._skipped_label = ctk.CTkLabel(
            counters_row,
            text="[⏭️ BYPASSED: 0]",
            font=FONT_LABEL_BOLD,
            text_color=TEXT_MUTED,
        )
        self._skipped_label.pack(side="left", padx=(18, 0))

        # ── Module 5: Kernel Stdout Log Box ────────────────────────────────
        term_header = ctk.CTkFrame(main, fg_color="transparent")
        term_header.pack(fill="x", pady=(8, 4))

        ctk.CTkLabel(
            term_header,
            text="[1000] MODULE_05 :: KERNEL_STDOUT",
            font=FONT_SECTION,
            text_color=TEXT_PRIMARY,
        ).pack(side="left")

        clear_btn = make_mechanical_button(
            term_header,
            text="[ ⌧ PURGE_LOG ]",
            command=self._clear_log,
            fg_color="#1B2028",
            hover_color="#262C36",
            border_color=BORDER_KEYCAP,
            text_color=TEXT_MUTED,
            width=120,
            height=26,
            font=FONT_BADGE,
        )
        clear_btn.pack(side="right")

        log_frame = ctk.CTkFrame(
            main,
            fg_color=BG_FIELD,
            border_color=BORDER_STEEL,
            border_width=1,
            corner_radius=2,
        )
        log_frame.pack(fill="both", expand=True, pady=(0, 8))

        self._log_box = ctk.CTkTextbox(
            log_frame,
            font=FONT_MONO,
            height=220,
            wrap="word",
            state="disabled",
            fg_color=BG_FIELD,
            text_color=TEXT_PRIMARY,
            border_width=0,
            corner_radius=2,
        )
        self._log_box.pack(fill="both", expand=True, padx=8, pady=8)

        tb = self._log_box._textbox
        tb.tag_config("success", foreground=ACCENT_GREEN)
        tb.tag_config("fail",    foreground=ACCENT_RED)
        tb.tag_config("warn",    foreground=ACCENT_AMBER)
        tb.tag_config("info",    foreground=ACCENT_BLUE)
        tb.tag_config("muted",   foreground=TEXT_MUTED)

        # Print initial terminal banner
        self._print_terminal_banner()

        # ── Module 6: Action Command Deck (Physical Switch Style) ──────────
        btn_frame = ctk.CTkFrame(self, fg_color=BG_SURFACE, corner_radius=0)
        btn_frame.pack(fill="x", padx=0, pady=0)

        # Steel structural separator
        ctk.CTkFrame(btn_frame, height=1, fg_color=BORDER_STEEL).pack(fill="x", padx=0, pady=(0, 8))

        btn_inner = ctk.CTkFrame(btn_frame, fg_color="transparent")
        btn_inner.pack(fill="x", padx=14, pady=(0, 12))

        self._start_btn = make_mechanical_button(
            btn_inner,
            text="[ ▶ EXECUTE ]",
            command=self._on_start,
            fg_color="#161F1A",
            hover_color="#1E2B24",
            border_color="#2E4D38",
            text_color=ACCENT_GREEN,
            height=44,
            font=FONT_BUTTON,
        )
        self._start_btn.pack(side="left", fill="x", expand=True, padx=(0, 5))

        self._pause_btn = make_mechanical_button(
            btn_inner,
            text="[ ⏸ HALT ]",
            command=self._on_pause_resume,
            fg_color="#201D14",
            hover_color="#2C271C",
            border_color="#4D3E24",
            text_color=ACCENT_AMBER,
            height=44,
            font=FONT_BUTTON,
            state="disabled",
        )
        self._pause_btn.pack(side="left", fill="x", expand=True, padx=5)

        self._stop_btn = make_mechanical_button(
            btn_inner,
            text="[ ⏹ ABORT ]",
            command=self._on_stop,
            fg_color="#221618",
            hover_color="#301E22",
            border_color="#4D282C",
            text_color=ACCENT_RED,
            height=44,
            font=FONT_BUTTON,
            state="disabled",
        )
        self._stop_btn.pack(side="left", fill="x", expand=True, padx=5)

        self._export_btn = make_mechanical_button(
            btn_inner,
            text="[ 💾 DUMP CSV ]",
            command=self._on_export_csv,
            fg_color="#141C26",
            hover_color="#1C2736",
            border_color="#283D54",
            text_color=ACCENT_BLUE,
            height=44,
            font=FONT_BUTTON,
        )
        self._export_btn.pack(side="left", fill="x", expand=True, padx=(5, 0))

    # ══════════════════════════════════════════════════════════════════════
    # Non-Blocking Binary Bus Stream Controller
    # ══════════════════════════════════════════════════════════════════════

    def _start_binary_stream(self):
        self._binary_offset = 0
        self._tick_binary_stream()

    def _tick_binary_stream(self):
        try:
            if not self.winfo_exists():
                return
            self._binary_offset = (self._binary_offset + 1) % len(OCTETS_POOL)
            window = [
                OCTETS_POOL[(self._binary_offset + i) % len(OCTETS_POOL)]
                for i in range(4)
            ]
            addr = f"0x{(0x3F80 + (self._binary_offset * 0x18)):04X}"
            stream_text = f"BUS_01 // {' '.join(window)} | 64-BIT | {addr}"
            self._binary_stream_label.configure(text=stream_text)
            self._binary_stream_id = self.after(400, self._tick_binary_stream)
        except Exception:
            self._binary_stream_id = None

    def _stop_binary_stream(self):
        if getattr(self, "_binary_stream_id", None) is not None:
            try:
                self.after_cancel(self._binary_stream_id)
            except Exception:
                pass
            self._binary_stream_id = None

    def destroy(self):
        self._stop_binary_stream()
        super().destroy()

    # ══════════════════════════════════════════════════════════════════════
    # UI Helpers & Terminal Print
    # ══════════════════════════════════════════════════════════════════════

    def _print_terminal_banner(self):
        banner = (
            "╔═══════════════════════════════════════════════════════════════════════════════╗\n"
            "║  ZETACORE CHANGER // AUTOMATION TERMINAL INITIALIZED                          ║\n"
            "║  SUBSYSTEM: PLAYWRIGHT CHROMIUM // PROTOCOL: ENCRYPTED HTTPS                  ║\n"
            "║  READY FOR TARGET INGESTION: SUBMIT GOOGLE SHEET STREAM TO ARM ENGINE         ║\n"
            "╚═══════════════════════════════════════════════════════════════════════════════╝\n"
        )
        self._log_box.configure(state="normal")
        self._log_box._textbox.insert("end", banner, "info")
        self._log_box.configure(state="disabled")

    def _section_header(self, parent, title: str, tag: str = ""):
        hdr_row = ctk.CTkFrame(parent, fg_color="transparent")
        hdr_row.pack(fill="x", pady=(8, 3))

        ctk.CTkLabel(
            hdr_row,
            text=title,
            font=FONT_SECTION,
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).pack(side="left")

        if tag:
            ctk.CTkLabel(
                hdr_row,
                text=tag,
                font=FONT_BADGE,
                text_color=TEXT_MUTED,
                anchor="e",
            ).pack(side="right")

    def _log(self, message: str):
        """Thread-safe terminal log append with industrial status tagging."""
        def _append():
            if not self.winfo_exists():
                return
            tb = self._log_box._textbox
            self._log_box.configure(state="normal")
            ts   = datetime.now().strftime("%H:%M:%S")
            line = f"[{ts}] >> {message}\n"
            msg_l = message.lower()
            if "✅" in message or "success" in msg_l:
                tag = "success"
            elif "❌" in message or "failed" in msg_l or "error" in msg_l:
                tag = "fail"
            elif "⚠️" in message or "warn" in msg_l or "challenge" in msg_l or "skipped" in msg_l:
                tag = "warn"
            elif "🚀" in message or "→" in message or "navigat" in msg_l:
                tag = "info"
            elif "─" in message or "═" in message:
                tag = "muted"
            else:
                tag = None
            if tag:
                tb.insert("end", line, tag)
            else:
                tb.insert("end", line)
            self._log_box.configure(state="disabled")
            self._log_box._textbox.see("end")
        try:
            self.after(0, _append)
        except Exception:
            pass

    # Public alias
    def log(self, message: str):
        self._log(message)

    def _clear_log(self):
        self._log_box.configure(state="normal")
        self._log_box.delete("1.0", "end")
        self._log_box.configure(state="disabled")
        self._print_terminal_banner()

    def _toggle_password_visibility(self):
        if self._pw_entry.cget("show") == "●":
            self._pw_entry.configure(show="")
            self._pw_toggle_btn.configure(text="[ HIDE ]")
        else:
            self._pw_entry.configure(show="●")
            self._pw_toggle_btn.configure(text="[ SHOW ]")

    # Public alias
    def toggle_password_visibility(self):
        self._toggle_password_visibility()

    def _on_delay_change(self, value):
        val = int(value)
        self._delay_label.configure(text=f"[ {val:02d}s + JITTER ]")

    # Public alias
    def update_delay_label(self, value):
        self._on_delay_change(value)

    def _on_password_typed(self, *_):
        pw = self._new_pw_var.get()
        n  = len(pw)
        if n == 0:
            self._pw_strength_label.configure(
                text=">> CIPHER ENTROPY: AWAITING INPUT",
                text_color=TEXT_MUTED,
            )
        elif n < 8:
            self._pw_strength_label.configure(
                text=f">> CIPHER ENTROPY: ⚠️ CRITICAL INSUFFICIENT ({n}/8 MINIMUM CHARS)",
                text_color=ACCENT_RED,
            )
        elif n < 12:
            self._pw_strength_label.configure(
                text=f">> CIPHER ENTROPY: 🟡 MODERATE COMPLEXITY ({n} CHARS)",
                text_color=ACCENT_AMBER,
            )
        else:
            self._pw_strength_label.configure(
                text=f">> CIPHER ENTROPY: 🟢 HIGH-STRENGTH CIPHER ({n} CHARS)",
                text_color=ACCENT_GREEN,
            )

    def _set_buttons_running(self, running: bool):
        if running:
            self._start_btn.configure(state="disabled")
            self._pause_btn.configure(state="normal")
            self._stop_btn.configure(state="normal")
            self._load_btn.configure(state="disabled")
            self._sheet_entry.configure(state="disabled")
            self._pw_entry.configure(state="disabled")
            self._skip_checkbox.configure(state="disabled")
            self._thread_badge.configure(text="[THREAD: ACTIVE]", text_color=ACCENT_GREEN)
            self._thread_pill.configure(border_color="#2E4D38")
        else:
            self._start_btn.configure(state="normal")
            self._pause_btn.configure(state="disabled", text="[ ⏸ HALT ]")
            self._stop_btn.configure(state="disabled")
            self._load_btn.configure(state="normal")
            self._sheet_entry.configure(state="normal")
            self._pw_entry.configure(state="normal")
            self._skip_checkbox.configure(state="normal")
            self._thread_badge.configure(text="[THREAD: IDLE]", text_color=TEXT_MUTED)
            self._thread_pill.configure(border_color=BORDER_STEEL)

    # ══════════════════════════════════════════════════════════════════════
    # Event Handlers & Sheet Loading
    # ══════════════════════════════════════════════════════════════════════

    def _on_load_sheet(self):
        url = self._sheet_url_var.get().strip()
        if not url:
            messagebox.showwarning(
                "Missing Target URL",
                "Please paste a valid Google Sheet URL first.",
            )
            return

        self._load_btn.configure(text="[ ⏳ SYNCING... ]", state="disabled")
        self._sheet_status_label.configure(
            text=">> STATUS: ⏳ INGESTING GOOGLE SHEET STREAM...",
            text_color=ACCENT_BLUE,
        )
        self._log(f"Ingesting Google Sheet: {url[:80]}…")

        def _do_load():
            accounts = []
            csv_url  = None
            error    = None
            try:
                accounts, csv_url = sheet_loader.load_accounts(url)
            except Exception as exc:
                error = exc

            try:
                if error is not None:
                    err_msg = str(error) if error is not None else "Unknown error (no details)"
                    if not err_msg or err_msg.strip() == "None":
                        err_msg = (
                            "An unknown error occurred while loading the sheet.\n"
                            "Make sure the sheet is shared publicly and try again."
                        )
                    self.after(0, lambda m=err_msg: self._on_sheet_error(m))
                elif not accounts:
                    self.after(0, lambda: self._on_sheet_error(
                        "No valid accounts found in the sheet.\n"
                        "Make sure Column A = Email, Column B = Password, and Column C = Recovery Email (optional)."
                    ))
                else:
                    self._accounts = accounts
                    self.after(0, lambda acc=accounts, u=csv_url: self._on_sheet_loaded(acc, u))
            except Exception:
                pass

        threading.Thread(target=_do_load, daemon=True).start()

    def _on_sheet_loaded(self, accounts: list, csv_url: str):
        if not self.winfo_exists():
            return
        n = len(accounts)
        rec_count = sum(1 for a in accounts if a.get("recovery_email"))
        rec_stat = f" ({rec_count} with recovery email)" if rec_count else ""
        csv_display = (csv_url or "")[:70]
        self._sheet_status_label.configure(
            text=f">> STATUS: ✅ {n} TARGET NODE(S) SYNCHRONIZED{rec_stat} | CSV: {csv_display}…",
            text_color=ACCENT_GREEN,
        )
        self._load_btn.configure(text="[ ⟳ SYNC_SHEET ]", state="normal")
        self._log(f"✅ Target stream synchronized: {n} accounts verified{rec_stat}.")
        for a in accounts[:3]:
            rec_str = f" [Recovery: {a['recovery_email']}]" if a.get("recovery_email") else ""
            self._log(f"   Node >> {a['email']}{rec_str}")
        if n > 3:
            self._log(f"   ... and {n - 3} additional target nodes.")

    def _on_sheet_error(self, error: str):
        if not self.winfo_exists():
            return
        if not error or not isinstance(error, str) or error.strip() in ("", "None"):
            error = (
                "An unknown error occurred while loading the sheet.\n"
                "Make sure the sheet is shared publicly and try again."
            )
        short = error[:120].replace("\n", " ")
        self._sheet_status_label.configure(
            text=f">> STATUS: ❌ {short}",
            text_color=ACCENT_RED,
        )
        self._load_btn.configure(text="[ ⟳ SYNC_SHEET ]", state="normal")
        self._log(f"❌ Ingestion failure: {error}")
        messagebox.showerror("Sheet Synchronization Failed", error)

    def _on_start(self):
        security_guard.enforce_runtime_security()

        if not self._accounts:
            messagebox.showwarning(
                "No Targets Loaded",
                "Please load and parse a Google Sheet first.",
            )
            return

        new_pw = self._new_pw_var.get().strip()
        if len(new_pw) < 8:
            messagebox.showwarning(
                "Weak Cipher Detected",
                f"The new master password must be at least 8 characters.\n"
                f"(Current length: {len(new_pw)})",
            )
            return

        # ── Re-verify hardware device approval before every batch ───────────
        if not self._authorized or not isinstance(self._session, api_client.VerifiedSession):
            self._force_relock("❌ Hardware device is not authorized. Please unlock first.")
            return

        self._log("🔐 Silently verifying device approval & crypto signature with Admin API…")
        self._start_btn.configure(state="disabled", text="[ ⏳ VERIFYING... ]")
        self.update_idletasks()

        self._pending_new_pw = new_pw
        passcode = self._session.passcode

        def _reverify():
            try:
                security_guard.enforce_runtime_security()
                result = api_client.device_auth(
                    passcode=passcode,
                    device_id=self._device_id,
                    pc_name=self._pc_name,
                )
                self.after(0, lambda r=result: self._on_reverify_result(r, ""))
            except api_client.NetworkError as exc:
                err_msg = str(exc)
                self.after(0, lambda m=err_msg: self._on_reverify_result("networkerror", m))
            except Exception as exc:
                err_msg = str(exc)
                self.after(0, lambda m=err_msg: self._on_reverify_result("networkerror", m))

        threading.Thread(target=_reverify, daemon=True).start()

    def _on_reverify_result(self, result, detail: str):
        """Called on main thread after silent pre-batch re-verification completes."""
        if not self.winfo_exists():
            return
        self._start_btn.configure(state="normal", text="[ ▶ EXECUTE ]")

        if isinstance(result, api_client.VerifiedSession):
            self._session = result
            self._authorized = True
            self._log("✅ Signed device authorization confirmed — launching batch sequence.")
            self._launch_batch(self._pending_new_pw)
            return

        status = str(result or "").strip().lower()
        if status == "blocked":
            self._force_relock("🚫 THIS DEVICE HAS BEEN BLOCKED BY ADMIN.")
        elif status == "tamperdetected":
            self._force_relock("❌ SECURITY VIOLATION — Server signature tampering detected.")
        elif status == "pending":
            self._force_relock(
                f"⏳ REQUEST SENT — Waiting for Admin approval for {self._device_id}. "
                "Once approved in Google Sheet, click [ CHECK APPROVAL ]."
            )
        elif status == "wrongpassword":
            self._force_relock("❌ ACCESS DENIED: INCORRECT PASSCODE.")
        else:
            self._log(f"❌ AUTH SERVER UNREACHABLE — {detail[:100]}")
            messagebox.showerror(
                "Connection Error",
                "❌ AUTH SERVER UNREACHABLE — Check internet connection.",
            )

    def _handle_access_revoked(self, reason: str):
        """Thread-safe callback invoked by worker when mid-batch approval fails."""
        try:
            self.after(0, lambda r=reason: self._force_relock(r))
        except Exception:
            pass

    def _force_relock(self, reason: str):
        """Revoke local session state, stop UI execution, and return to Lock Screen."""
        if not self.winfo_exists():
            return
        self._running = False
        self._paused  = False
        self._authorized = False
        self._session = None
        self._last_passcode = ""
        self._worker = None
        self._set_buttons_running(False)
        self._device_badge_label.configure(
            text=f"DEVICE: {self._device_id} [REVOKED]",
            text_color=ACCENT_RED,
        )
        self._log(reason)
        messagebox.showerror("Access Revoked / Authorization Required", reason)

        self.withdraw()
        try:
            old_lock = getattr(self, "lock_window", None)
            if old_lock is not None and old_lock.winfo_exists():
                old_lock.destroy()
        except Exception:
            pass

        self.lock_window = SecurityLockWindow(self)
        try:
            self.lock_window.status_lbl.configure(text=reason, text_color=ACCENT_RED)
        except Exception:
            pass

    def _launch_batch(self, new_pw: str):
        """Start PasswordChangerWorker strictly with a valid VerifiedSession."""
        security_guard.enforce_runtime_security()
        if not api_client.verify_session(self._session):
            self._force_relock("❌ Session invalid, tampered, or expired.")
            return

        accounts_to_run = self._accounts
        skip_count      = 0

        if self._skip_done_var.get():
            already_done = _load_already_succeeded()
            if already_done:
                before = len(accounts_to_run)
                accounts_to_run = [
                    a for a in accounts_to_run
                    if a["email"].strip().lower() not in already_done
                ]
                skip_count = before - len(accounts_to_run)
                self._log(
                    f"⏭️ Cache filter: {skip_count} already-successful node(s) bypassed. "
                    f"{len(accounts_to_run)} active targets remaining."
                )

        if not accounts_to_run:
            messagebox.showinfo(
                "All Nodes Complete",
                f"All {len(self._accounts)} account(s) in the database already "
                f"succeeded in {RESULTS_FILE.name}.\n\n"
                "Uncheck 'Bypass Cached Succeeded Nodes' to force re-execution.",
            )
            return

        confirm = messagebox.askyesno(
            "Arm & Execute Batch Sequence",
            f"Ready to execute password override for {len(accounts_to_run)} target account(s)."
            + (f"\n({skip_count} already-successful account(s) bypassed)" if skip_count else "")
            + f"\n\nNew Master Cipher: {'●' * len(new_pw)}"
            + "\n\nThis operation will modify production credentials.\n\nExecute sequence now?",
        )
        if not confirm:
            return

        self._running = True
        self._paused  = False
        self._total   = len(accounts_to_run)
        self._set_buttons_running(True)
        self._progress_bar.set(0)
        self._progress_text.configure(text=f"[NODES: 0 / {self._total}]")
        self._success_label.configure(text="[✅ SUCCESS: 0]")
        self._failed_label.configure(text="[❌ FAILED: 0]")
        self._skipped_label.configure(text=f"[⏭️ BYPASSED: {skip_count}]")

        self._worker = PasswordChangerWorker(
            accounts=accounts_to_run,
            new_password=new_pw,
            headed=self._headed_var.get(),
            delay_seconds=int(self._delay_var.get()),
            on_log=self._log,
            on_progress=self._on_progress_update,
            on_account_done=self._on_account_done,
            on_all_done=self._on_all_done,
            session=self._session,
            on_access_revoked=self._handle_access_revoked,
        )
        self._worker.start()

    def _on_pause_resume(self):
        if self._worker is None:
            return
        if not self._paused:
            self._worker.pause()
            self._paused = True
            self._pause_btn.configure(text="[ ▶ RESUME ]")
            self._thread_badge.configure(text="[THREAD: HALTED]", text_color=ACCENT_AMBER)
            self._thread_pill.configure(border_color="#4D3E24")
        else:
            self._worker.resume()
            self._paused = False
            self._pause_btn.configure(text="[ ⏸ HALT ]")
            self._thread_badge.configure(text="[THREAD: ACTIVE]", text_color=ACCENT_GREEN)
            self._thread_pill.configure(border_color="#2E4D38")

    def _on_stop(self):
        if self._worker:
            self._worker.stop()
            self._thread_badge.configure(text="[THREAD: ABORTED]", text_color=ACCENT_RED)
            self._thread_pill.configure(border_color="#4D282C")

    def _on_export_csv(self):
        if not RESULTS_FILE.exists():
            messagebox.showinfo(
                "No Telemetry Data",
                "No results database found on disk.\nRun an automation sequence first.",
            )
            return
        dest = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            initialfile=f"updated_accounts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            title="Export Results CSV",
        )
        if dest:
            shutil.copy2(RESULTS_FILE, dest)
            self._log(f"📄 Results exported to: {dest}")
            messagebox.showinfo("Export Successful", f"Results exported to:\n{dest}")

    # ══════════════════════════════════════════════════════════════════════
    # Worker Callbacks (Always via self.after → Main UI Thread)
    # ══════════════════════════════════════════════════════════════════════

    def _on_progress_update(self, current: int, total: int,
                             success: int, failed: int):
        def _upd():
            if not self.winfo_exists():
                return
            frac = current / total if total > 0 else 0
            self._progress_bar.set(frac)
            self._progress_text.configure(text=f"[NODES: {current} / {total}]")
            self._success_label.configure(text=f"[✅ SUCCESS: {success}]")
            self._failed_label.configure(text=f"[❌ FAILED: {failed}]")
        try:
            self.after(0, _upd)
        except Exception:
            pass

    # Public alias
    def update_progress(self, current: int, total: int, success: int, failed: int):
        self._on_progress_update(current, total, success, failed)

    def _on_account_done(self, email: str, status: str):
        pass  # Real-time stdout logging is handled inside worker via on_log

    def _on_all_done(self):
        def _upd():
            if not self.winfo_exists():
                return
            self._running = False
            self._paused  = False
            self._set_buttons_running(False)
            self._log("⚡ BATCH SEQUENCE COMPLETE // ALL TARGET NODES PROCESSED.")
        try:
            self.after(0, _upd)
        except Exception:
            pass


MainWindow = App
