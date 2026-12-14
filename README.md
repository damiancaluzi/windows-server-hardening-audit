# windows-server-hardening-audit

A lightweight, read-only PowerShell auditing script designed to verify essential security baseline settings on Windows Server and Windows workstation hosts without modifying system state.

## Audited Controls

- **SMBv1 Protocol Status:** Verifies whether legacy SMBv1 is disabled (`EnableSMB1Protocol`).
- **Windows Defender Firewall:** Checks active state across Domain, Private, and Public profiles.
- **RDP Network Level Authentication (NLA):** Confirms whether RDP is disabled or enforces NLA (`UserAuthentication = 1`).
- **Legacy TLS Registry Configuration:** Checks SCHANNEL registry keys for explicitly enabled TLS 1.0 or TLS 1.1 server protocols.
- **Local Administrators Group:** Enumerates local privileged accounts for access review.

## Usage

Run in an elevated PowerShell session:

```powershell
.\Invoke-HardeningAudit.ps1
