# ZetaCore changer — Setup Guide

## Project Structure

```
ZetaCore_changer/
├── main.py                  ← Entry point — enforces runtime security & launches GUI
├── security_guard.py        ← Native obfuscated signing key & anti-debug/anti-MitM guards
├── api_client.py            ← Two-way HMAC signed auth, multi-factor HWID & telemetry
├── ui.py                    ← CustomTkinter GUI & Hardware Approval Lock
├── automation.py            ← Server-gated Playwright automation engine
├── sheet_loader.py          ← Google Sheet URL → CSV parser
├── requirements.txt         ← Python dependencies
├── build_app.ps1            ← Native Nuitka C compilation + Inno Setup builder
├── installer.iss            ← Inno Setup script for ZetaCore_changer_Setup.exe
└── SETUP.md                 ← This file
```

---

## Standalone Installer

Run `ZetaCore_changer_Setup.exe` (installs to `%LOCALAPPDATA%\ZetaCore_changer` with bundled Chromium and Desktop / Start Menu shortcuts).

## Source Mode

```bash
pip install -r requirements.txt
playwright install chromium
python main.py
```

---

## Results CSV Format (`Desktop\ZetaCore_Results\updated_accounts.csv`, fallback `%LOCALAPPDATA%\ZetaCore_changer\updated_accounts.csv`)

Only **strictly successful** account updates are recorded:

| Column | Description |
|--------|-------------|
| `Email` | Account email address |
| `Current_Password` | Updated active password |
| `Recovery_Email` | Recovery email (included only when non-empty; otherwise 2-column row) |
