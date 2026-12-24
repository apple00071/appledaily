"""Shop PC Sync Agent: reads Konica (LAN SNMP), Riso (USB Print Log), and Flex (RIP/Print Log)
and pushes live counters to Supabase so your online website stays up to date.
Uses only Python stdlib — zero pip installs required.
"""

import argparse
import datetime as dt
import json
import re
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "sync_config.json"

SUPABASE_URL = "https://grdsjeozqjklwoklftdz.supabase.co"
SUPABASE_KEY = "sb_publishable_-khzMM0nR-XLBeMqIolQ9A_JEgR6VTz"


# --- Minimal Pure-Python SNMP v2c GET (Integer/Counter32/Counter64) ---
def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(val)) + val


def _encode_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.strip(".").split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        if p == 0:
            out.append(0)
        else:
            buf = []
            while p:
                buf.append(p & 0x7F)
                p >>= 7
            for i in range(len(buf) - 1, -1, -1):
                out.append(buf[i] | (0x80 if i > 0 else 0))
    return _tlv(0x06, bytes(out))


def _read_len(data: bytes, idx: int) -> tuple[int, int]:
    first = data[idx]
    if first < 0x80:
        return first, idx + 1
    n = first & 0x7F
    return int.from_bytes(data[idx + 1 : idx + 1 + n], "big"), idx + 1 + n


def snmp_get_int(ip: str, oid: str, community: str = "public", timeout: float = 2.5) -> int | None:
    req_id = int(time.time() * 1000) & 0x7FFFFFFF
    varbind = _tlv(0x30, _encode_oid(oid) + b"\x05\x00")
    pdu = _tlv(
        0xA0,
        _tlv(0x02, req_id.to_bytes(4, "big"))
        + _tlv(0x02, b"\x00")
        + _tlv(0x02, b"\x00")
        + _tlv(0x30, varbind),
    )
    pkt = _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x04, community.encode()) + pdu)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (ip, 161))
        resp, _ = sock.recvfrom(4096)
    except OSError:
        return None
    finally:
        sock.close()

    # Walk TLV response to last integer/counter value
    idx = 0
    if resp[idx] != 0x30:
        return None
    _, idx = _read_len(resp, idx + 1)
    # Skip version, community
    for _ in range(2):
        l, idx = _read_len(resp, idx + 1)
        idx += l
    if resp[idx] != 0xA2:  # GetResponse-PDU
        return None
    _, idx = _read_len(resp, idx + 1)
    # Skip request-id, error-status, error-index
    for _ in range(3):
        l, idx = _read_len(resp, idx + 1)
        idx += l
    _, idx = _read_len(resp, idx + 1)  # VarBindList
    _, idx = _read_len(resp, idx + 1)  # VarBind
    l, idx = _read_len(resp, idx + 1)  # OID
    idx += l
    val_tag = resp[idx]
    val_len, val_start = _read_len(resp, idx + 1)
    if val_tag in (0x02, 0x41, 0x42, 0x46):  # INTEGER, Counter32, Gauge32, Counter64
        return int.from_bytes(resp[val_start : val_start + val_len], "big")
    return None


# --- Windows USB / Print Spooler Reader (Riso / Flex fallback) ---
def get_windows_printed_pages_today(printer_match: str) -> tuple[int, int] | None:
    """Returns (jobs_today, pages_today) from Windows PrintService Operational log."""
    if not printer_match:
        return None
    ps = (
        "$today = (Get-Date).Date; "
        "$ev = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PrintService/Operational'; Id=307; StartTime=$today} -ErrorAction SilentlyContinue; "
        "if (-not $ev) { Write-Output '0,0'; exit 0 }; "
        "$m = $ev | Where-Object { $_.Message -like '*" + printer_match.replace("'", "''") + "*' }; "
        "$jobs = ($m | Measure-Object).Count; "
        "$pages = 0; "
        "foreach ($e in $m) { if ($e.Message -match 'Pages printed:\\s*(\\d+)') { $pages += [int]$Matches[1] } }; "
        "Write-Output \"$jobs,$pages\""
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True,
            text=True,
            timeout=8,
        )
        out = res.stdout.strip().splitlines()
        if out:
            parts = out[-1].split(",")
            return int(parts[0]), int(parts[1])
    except Exception:
        pass
    return None


def list_windows_printers() -> list[str]:
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "Get-Printer | Select-Object -ExpandProperty Name"],
            capture_output=True,
            text=True,
            timeout=8,
        )
        return [line.strip() for line in res.stdout.splitlines() if line.strip()]
    except Exception:
        return []


# --- Flex RIP Log Folder Reader ---
def read_flex_rip_today(log_dir: str) -> tuple[int, float] | None:
    """Scans today's modified CSV/TXT/LOG files in RIP log folder for sq.ft or job counts."""
    p = Path(log_dir)
    if not log_dir or not p.exists():
        return None
    today = dt.date.today()
    jobs = 0
    sqft = 0.0
    for f in p.glob("*"):
        if not f.is_file() or f.suffix.lower() not in {".csv", ".txt", ".log"}:
            continue
        if dt.date.fromtimestamp(f.stat().st_mtime) != today:
            continue
        try:
            text = f.read_text(errors="ignore")
            for line in text.splitlines():
                if not line.strip():
                    continue
                jobs += 1
                m = re.search(r"(\d+(?:\.\d+)?)\s*(?:sq\.?\s*ft|sqft)", line, re.I)
                if m:
                    sqft += float(m.group(1))
        except OSError:
            continue
    return jobs, round(sqft, 2)


# --- Supabase Client ---
class SupabaseSync:
    def __init__(self, email: str, password: str):
        self.email = email
        self.password = password
        self.access_token = ""
        self.user_id = ""
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _req(self, path: str, method: str = "GET", body=None, headers=None):
        hdrs = {
            "apikey": SUPABASE_KEY,
            "Content-Type": "application/json",
            **(headers or {}),
        }
        if self.access_token:
            hdrs["Authorization"] = f"Bearer {self.access_token}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(f"{SUPABASE_URL}{path}", data=data, headers=hdrs, method=method)
        with self._opener.open(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else None

    def login(self) -> None:
        res = self._req(
            "/auth/v1/token?grant_type=password",
            "POST",
            {"email": self.email, "password": self.password},
        )
        self.access_token = res["access_token"]
        self.user_id = res["user"]["id"]

    def upsert_live(self, rows: list[dict]) -> None:
        if not rows:
            return
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        payload = [{**r, "user_id": self.user_id, "last_synced_at": now} for r in rows]
        try:
            self._req(
                "/rest/v1/machine_live_status?on_conflict=user_id,machine,metric",
                "POST",
                payload,
                {"Prefer": "resolution=merge-duplicates"},
            )
        except urllib.error.HTTPError as e:
            if e.code == 401:
                self.login()
                self._req(
                    "/rest/v1/machine_live_status?on_conflict=user_id,machine,metric",
                    "POST",
                    payload,
                    {"Prefer": "resolution=merge-duplicates"},
                )
            else:
                raise


def sync_once(cfg: dict, sb: SupabaseSync) -> None:
    rows = []

    # 1. Konica (LAN SNMP)
    konica = cfg.get("konica", {})
    if konica.get("enabled") and konica.get("ip"):
        ip = konica["ip"]
        comm = konica.get("community", "public")
        for metric, oid in konica.get("oids", {}).items():
            val = snmp_get_int(ip, oid, comm)
            if val is not None:
                rows.append({
                    "machine": "Konica",
                    "metric": metric,
                    "current_reading": val,
                    "today_usage": 0,
                    "source": f"SNMP {ip}",
                    "status": "online",
                })
        if not any(r["machine"] == "Konica" for r in rows):
            rows.append({
                "machine": "Konica",
                "metric": "Total Clicks",
                "current_reading": 0,
                "today_usage": 0,
                "source": f"SNMP {ip}",
                "status": "offline",
            })

    # 2. Riso (USB Windows Print Log)
    riso = cfg.get("riso", {})
    if riso.get("enabled") and riso.get("windows_printer_name"):
        res = get_windows_printed_pages_today(riso["windows_printer_name"])
        if res is not None:
            jobs_today, pages_today = res
            rows.append({
                "machine": "Riso",
                "metric": "Prints (USB Today)",
                "current_reading": pages_today,
                "today_usage": pages_today,
                "source": f"USB Spooler ({jobs_today} jobs)",
                "status": "online",
            })

    # 3. Flex (RIP Log or Windows Print Log)
    flex = cfg.get("flex", {})
    if flex.get("enabled"):
        if flex.get("rip_log_dir"):
            rip = read_flex_rip_today(flex["rip_log_dir"])
            if rip is not None:
                jobs_today, sqft = rip
                rows.append({
                    "machine": "Flex",
                    "metric": "Sq.Ft Printed (RIP)",
                    "current_reading": sqft,
                    "today_usage": sqft,
                    "source": f"RIP Logs ({jobs_today} jobs)",
                    "status": "online",
                })
        elif flex.get("windows_printer_name"):
            res = get_windows_printed_pages_today(flex["windows_printer_name"])
            if res is not None:
                jobs_today, pages_today = res
                rows.append({
                    "machine": "Flex",
                    "metric": "Jobs Today",
                    "current_reading": jobs_today,
                    "today_usage": pages_today,
                    "source": "Windows Spooler",
                    "status": "online",
                })

    sb.upsert_live(rows)
    print(f"[{dt.datetime.now().strftime('%H:%M:%S')}] Synced {len(rows)} machine metric(s).")


def main() -> None:
    parser = argparse.ArgumentParser(description="Print Shop Machine Sync Agent")
    parser.add_argument("--discover", action="store_true", help="List Windows printers & test Konica SNMP")
    parser.add_argument("--ip", help="Konica IP to test with --discover")
    parser.add_argument("--once", action="store_true", help="Run one sync and exit")
    args = parser.parse_args()

    if args.discover:
        print("Installed Windows Printers:")
        for p in list_windows_printers():
            print("  -", p)
        if args.ip:
            val = snmp_get_int(args.ip, "1.3.6.1.2.1.43.10.2.1.4.1.1")
            print(f"Konica SNMP ({args.ip}) Total Clicks:", val if val is not None else "No response (check IP / SNMP enabled)")
        return

    if not CONFIG_PATH.exists():
        print(f"Missing {CONFIG_PATH}. Copy sync_config.example.json to sync_config.json and fill your details.")
        return

    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    sb = SupabaseSync(cfg["supabase_email"], cfg["supabase_password"])
    sb.login()
    print(f"Signed in as {cfg['supabase_email']}. Starting machine sync...")

    if args.once:
        sync_once(cfg, sb)
        return

    interval = max(15, int(cfg.get("poll_interval_seconds", 60)))
    while True:
        try:
            sync_once(cfg, sb)
        except Exception as e:
            print(f"Sync error: {e}")
        time.sleep(interval)


if __name__ == "__main__":
    main()
