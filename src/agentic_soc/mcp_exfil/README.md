# Windows EXFIL MCP Tools

## Tools

1. query_sysmon
   - Windows Sysmon Event IDs 1, 3, 11
   - Correlation using ProcessGuid
   - Returns process, network and file creation evidence

2. run_sigcheck
   - Windows PE signature inspection
   - SHA256 verification
   - Signature is not a benignness verdict

3. check_ip_reputation
   - VirusTotal IP reputation
   - Public IP addresses only
   - Disabled for private LAN IPs

## Architecture

Azure AI Agent:
  DeepSeek + Tool integration

Windows Endpoint:
  endpoint_mcp.py (stdio)
  query_sysmon + run_sigcheck

Azure:
  reputation_mcp.py (stdio)
  check_ip_reputation

## Windows EXFIL lab

EXFIL-01: 192.168.11.100:18081
EXFIL-02: 192.168.11.100:18082
EXFIL-03: 192.168.11.100:18083

Ports are lab destinations, not sufficient proof
of FP/TP classifications.

## Security

- Read-only endpoint tools
- No arbitrary PowerShell commands from the LLM
- Verify endpoint identity before querying
- No VirusTotal requests for private IP addresses
- An authenticated and encrypted MCP transport is
  required for remote Windows execution

## Status

Source files only. MCP transport and AI Agent
Tool registry integration are not configured yet.
