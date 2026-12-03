"""VirusTotal IP reputation MCP tool; public/global IPv4/IPv6 only.
Never sends private lab addresses to a cloud service.
"""
from __future__ import annotations
import ipaddress
import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("exfil-public-ip-reputation")

@mcp.tool()
def check_ip_reputation(ip: str) -> dict:
    """Read VirusTotal reputation for a globally routable IP, without declaring FP/TP."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"status": "error", "reason": "Invalid IP address"}
    if not addr.is_global:
        return {"status": "not_applicable", "ip": str(addr), "reason": "Non-global/private/lab IP; reputation not informative"}
    key = os.environ.get("VIRUSTOTAL_API_KEY")
    if not key:
        return {"status": "not_configured", "reason": "VIRUSTOTAL_API_KEY not set"}
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{addr.compressed}"
    request = Request(url, headers={"x-apikey": key, "Accept": "application/json"})
    try:
        with urlopen(request, timeout=12) as response:
            obj = json.load(response)
    except HTTPError as e:
        return {"status": "error", "http_status": e.code, "reason": "VirusTotal API error"}
    except (URLError, TimeoutError, ValueError):
        return {"status": "error", "reason": "VirusTotal lookup failed"}
    attrs = obj.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    return {"status": "ok", "ip": str(addr), "source": "VirusTotal",
            "last_analysis_stats": stats,
            "last_analysis_date": attrs.get("last_analysis_date"),
            "reputation_score": attrs.get("reputation"),
            "warning": "Reputation is supporting context, not proof of policy violation or benignness."}

if __name__ == "__main__":
    mcp.run(transport="stdio")
