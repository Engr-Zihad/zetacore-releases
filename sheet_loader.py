"""
sheet_loader.py
---------------
Direct CSV export ingestion for Google Sheets with Column C recovery email support.
"""

import csv
import io
import re
import time
from typing import List, Dict, Tuple

import requests


def _extract_sheet_id(url: str) -> str:
    m = re.search(r"/spreadsheets/d/([a-zA-Z0-9_-]+)", url)
    if m:
        return m.group(1)
    raise ValueError(
        "Invalid Google Sheets URL.\n"
        "Expected format: https://docs.google.com/spreadsheets/d/SHEET_ID/edit?usp=sharing"
    )


def _extract_gid(url: str) -> str:
    m = re.search(r"[#&?]gid=(\d+)", url)
    return m.group(1) if m else "0"


def _build_csv_url(sheet_id: str, gid: str) -> str:
    ts = int(time.time())
    return f"https://docs.google.com/spreadsheets/d/{sheet_id}/export?format=csv&gid={gid}&t={ts}"


def load_accounts(sheet_url: str) -> Tuple[List[Dict[str, str]], str]:
    """
    Fetches and parses a public Google Sheet tab.
    Returns:
        accounts: List of dicts with 'email', 'password', 'recovery_email'
        csv_url: Direct CSV export endpoint URL
    """
    sheet_url = sheet_url.strip()
    sheet_id  = _extract_sheet_id(sheet_url)
    gid       = _extract_gid(sheet_url)
    csv_url   = _build_csv_url(sheet_id, gid)

    resp = None
    last_exc = None
    for attempt in range(3):
        try:
            resp = requests.get(
                csv_url,
                timeout=30,
                headers={"User-Agent": "Mozilla/5.0"},
                allow_redirects=True,
            )
            if resp.status_code in (429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(1.5 * (attempt + 1))
                continue
            break
        except requests.exceptions.ConnectionError as exc:
            last_exc = ValueError("Network unreachable. Check your internet connection.")
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
                continue
        except requests.exceptions.Timeout as exc:
            last_exc = ValueError("Connection timed out after 30 seconds.")
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
                continue
        except Exception as exc:
            raise ValueError(f"HTTP fetch failed: {exc}")

    if resp is None:
        raise last_exc or ValueError("Network unreachable. Check your internet connection.")

    content_type = resp.headers.get("Content-Type", "")
    raw_peek     = resp.content[:200].decode("utf-8-sig", errors="replace").lstrip()

    if "text/html" in content_type or raw_peek.startswith("<!DOCTYPE") or raw_peek.lower().startswith("<html"):
        raise ValueError(
            "Access restricted! Sheet is private.\n"
            "Set sharing permissions to 'Anyone with the link can view'."
        )

    if resp.status_code == 403:
        raise ValueError("Access denied (HTTP 403). Ensure public view permissions are enabled.")
    if resp.status_code != 200:
        raise ValueError(f"Server returned HTTP {resp.status_code}.")

    text = resp.content.decode("utf-8-sig", errors="replace").strip()
    if not text:
        raise ValueError("Sheet export returned empty content.")

    reader   = csv.reader(io.StringIO(text))
    accounts: List[Dict[str, str]] = []

    for row_num, row in enumerate(reader, start=1):
        if not any(cell.strip() for cell in row):
            continue

        # Skip header row if Column A does not contain '@'
        if row_num == 1:
            col_a = row[0].strip() if row else ""
            if "@" not in col_a:
                continue

        if len(row) < 2:
            continue

        email          = row[0].strip()
        password       = row[1].strip()
        recovery_email = str(row[2]).strip() if len(row) >= 3 and row[2] is not None else ""

        if not email or not password or "@" not in email:
            continue

        accounts.append({
            "email": email,
            "password": password,
            "recovery_email": recovery_email,
        })

    if not accounts:
        raise ValueError(
            "No valid account records found.\n"
            "Columns required: Col A = Email, Col B = Password, Col C = Recovery Email (optional)."
        )

    return accounts, csv_url
