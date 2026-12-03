"""Read-only Windows endpoint MCP tools for a controlled SOC lab.

Run on the Windows endpoint; use stdio over a trusted remote MCP transport.
No arbitrary shell commands, scanning, or file contents are exposed.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
from datetime import datetime, timedelta, timezone

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("windows-exfil-endpoint")
LOG_NAME = "Microsoft-Windows-Sysmon/Operational"
GUID = re.compile(r"^\{[0-9a-fA-F-]{36}\}$")


def _invoke_ps(script: str, timeout: int = 30) -> dict:
    if platform.system() != "Windows":
        return {"status": "error", "reason": "Windows endpoint required"}
    ps = os.environ.get("POWERSHELL_PATH", "powershell.exe")
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    try:
        p = subprocess.run(
            [ps, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"status": "error", "reason": type(e).__name__}
    if p.returncode != 0:
        return {"status": "error", "reason": "PowerShell query failed", "details": p.stderr[-1200:]}
    try:
        return json.loads(p.stdout.strip())
    except json.JSONDecodeError:
        return {"status": "error", "reason": "Invalid PowerShell JSON", "details": p.stdout[-500:]}


@mcp.tool()
def query_sysmon(
    process_guid: str,
    minutes_back: int = 30,
    max_events: int = 100,
    event_time_utc: str | None = None,
) -> dict:
    """Read Sysmon 1/3/11 around the observed alert time.

    Correlate by ProcessGuid. Does not establish file upload
    or determine whether a transfer is authorized.
    """
    from datetime import datetime, timezone, timedelta

    if not GUID.fullmatch(process_guid):
        return {"status": "error", "reason": "Invalid ProcessGuid"}

    if not 1 <= minutes_back <= 120:
        return {"status": "error", "reason": "minutes_back must be 1..120"}

    if not 1 <= max_events <= 300:
        return {"status": "error", "reason": "max_events must be 1..300"}

    now = datetime.now(timezone.utc)

    if event_time_utc:
        try:
            anchor = datetime.fromisoformat(
                event_time_utc.replace("Z", "+00:00")
            )
            if anchor.tzinfo is None:
                raise ValueError("Timezone required")
            anchor = anchor.astimezone(timezone.utc)
        except (ValueError, TypeError, AttributeError):
            return {
                "status": "error",
                "reason": "Invalid event_time_utc"
            }
        if anchor > now + timedelta(minutes=5):
            return {"status": "error", "reason": "Future alert time"}
        if anchor < now - timedelta(days=30):
            return {"status": "error", "reason": "Alert too old"}
    else:
        anchor = now

    start_time = anchor - timedelta(minutes=minutes_back)
    end_time = anchor + timedelta(minutes=5)

    ps = r"""
$ErrorActionPreference = 'Stop'
$guid = '__GUID__'
$startTime = [datetime]::Parse(
    '__START__',
    [System.Globalization.CultureInfo]::InvariantCulture,
    [System.Globalization.DateTimeStyles]::RoundtripKind
).ToLocalTime()

$endTime = [datetime]::Parse(
    '__END__',
    [System.Globalization.CultureInfo]::InvariantCulture,
    [System.Globalization.DateTimeStyles]::RoundtripKind
).ToLocalTime()

$scanLimit = 10000
$maxResults = __MAX_RESULTS__

$events = @(
    Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-Sysmon/Operational'
        Id = 1,3,11
        StartTime = $startTime
        EndTime = $endTime
    } -ErrorAction SilentlyContinue |
    Select-Object -First ($scanLimit + 1)
)

$out = New-Object System.Collections.ArrayList
$scanned = 0

foreach ($event in $events) {
    if ($scanned -ge $scanLimit) { break }
    $scanned++

    [xml]$doc = $event.ToXml()
    $fields = @{}

    foreach ($element in @($doc.Event.EventData.Data)) {
        if ($null -ne $element -and $element.Name) {
            $fields[[string]$element.Name] =
                [string]$element.'#text'
        }
    }

    if ([string]$fields['ProcessGuid'] -ieq $guid) {
        [void]$out.Add([pscustomobject]@{
            event_id = [int]$event.Id
            record_id = [string]$event.RecordId
            timestamp_utc = $event.TimeCreated.ToUniversalTime().ToString('o')
            process_guid = [string]$fields['ProcessGuid']
            fields = $fields
            source = 'Microsoft-Windows-Sysmon/Operational'
        })
    }
}

$scanTruncated = ($events.Count -gt $scanLimit)
$matchedTruncated = ($out.Count -gt $maxResults)

$result = [pscustomobject]@{
    status = 'ok'
    process_guid = $guid
    window_start_utc = '__START__'
    window_end_utc = '__END__'
    scanned_events = $scanned
    matched_events = $out.Count
    scan_truncated = $scanTruncated
    matched_truncated = $matchedTruncated
    truncated = ($scanTruncated -or $matchedTruncated)
    events = @($out | Select-Object -First $maxResults)
}

ConvertTo-Json -InputObject $result -Depth 10 -Compress
"""

    ps = (
        ps.replace("__GUID__", process_guid)
          .replace("__START__", start_time.isoformat())
          .replace("__END__", end_time.isoformat())
          .replace("__MAX_RESULTS__", str(max_events))
    )

    result = _invoke_ps(ps, timeout=120)

    if result.get("status") == "ok":
        ids = {
            int(e["event_id"])
            for e in result.get("events", [])
        }
        result["event_coverage"] = {
            str(i): "found" if i in ids else "missing"
            for i in (1, 3, 11)
        }
        result["warning"] = (
            "Event 3 proves network connection, not file transfer. "
            "Event 11 proves file creation, not upload. "
            "If truncated, event coverage is incomplete."
        )

    return result


@mcp.tool()
def run_sigcheck(image_path: str) -> dict:
    """Read-only signature and SHA256 check of one local EXE binary with Sigcheck.

    Only paths beneath Windows or Program Files are allowed. Not a benignness verdict.
    Network/VT lookup is explicitly disabled by omitting -v.
    """
    if platform.system() != "Windows":
        return {"status": "error", "reason": "Windows endpoint required"}
    if not image_path or len(image_path) > 500 or '\\x00' in image_path:
        return {"status": "error", "reason": "Invalid path"}
    path = Path(image_path)
    try:
        path = path.resolve(strict=True)
        allowed = [Path(os.environ[k]).resolve() for k in ("WINDIR", "ProgramFiles", "ProgramFiles(x86)") if os.environ.get(k)]
        if not path.is_file() or path.suffix.lower() != ".exe" or not any(path.is_relative_to(root) for root in allowed):
            return {"status": "error", "reason": "Binary outside approved Windows/Program Files roots"}
        if path.stat().st_size > 250 * 1024 * 1024:
            return {"status": "error", "reason": "Binary over 250 MB limit"}
    except (OSError, ValueError):
        return {"status": "error", "reason": "Cannot resolve image path"}

    exe = Path(os.environ.get("SIGCHECK_PATH", r"C:\\Sysinternals\\sigcheck64.exe"))
    if not exe.is_file():
        return {"status": "error", "reason": "Set SIGCHECK_PATH to installed sigcheck64.exe"}
    try:
        p = subprocess.run([str(exe), "-accepteula", "-nobanner", "-c", "-h", str(path)],
                           capture_output=True, timeout=35,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"status": "error", "reason": type(e).__name__}
    # Decode Sigcheck output using BOM and UTF-16 detection.
    def decode_sigcheck(raw: bytes) -> str:
        if raw.startswith(bytes([255, 254])):
            return raw.decode("utf-16").lstrip(chr(0xfeff))

        if raw.startswith(bytes([254, 255])):
            return raw.decode("utf-16").lstrip(chr(0xfeff))

        sample = raw[:200]
        if sample.count(bytes([0])) > len(sample) // 5:
            return raw.decode("utf-16-le").lstrip(chr(0xfeff))

        return raw.decode("utf-8-sig", errors="replace")

    p.stdout = decode_sigcheck(p.stdout)
    p.stderr = decode_sigcheck(p.stderr)

    if p.returncode != 0:
        return {"status": "error", "reason": "Sigcheck failed", "details": p.stderr[-600:]}
    rows = list(csv.DictReader(io.StringIO(p.stdout)))
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return {"status": "ok", "image_path": str(path), "sha256": h.hexdigest(),
            "sigcheck_csv_row": rows[0] if rows else {},
            "warning": "Verified signature does not prove authorized or benign behavior."}


if __name__ == "__main__":
    mcp.run(transport="stdio")
