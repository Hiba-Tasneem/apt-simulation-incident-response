# Mitigation plan for APT-2026-09

This is a **plan with example configuration**. Nothing here was applied to a real network. The IP `217.182.138.150` and domain `tunnel-exfil.net` are the indicators used in this lab; check any indicator before blocking it in production.

## Stage-by-stage controls

| Stage | Technique | Control to add | Owner |
|---|---|---|---|
| 1 Initial access | T1566.001 | Block or warn on `.iso` / `.img` attachments at the mail gateway; stop automatic ISO mounting for standard users (GPO); phishing awareness training | Mail / endpoint team |
| 2 Execution | T1059.001 | Enable PowerShell Script Block Logging; use Constrained Language Mode for non-admins; alert on `-EncodedCommand` and `-w hidden` (existing rule) | Endpoint team |
| 3 Privilege escalation | T1078 | Remove users from local Administrators; use LAPS for local admin passwords; alert on `net localgroup Administrators ... /add` (existing rule) | IAM team |
| 4 Persistence | T1053.005 | Alert on `schtasks /create` by non-admin users; restrict write access to `C:\ProgramData` for standard users; allow-list executables (AppLocker/WDAC) | Endpoint team |
| 5 Lateral movement | T1021.002 | Block SMB (445) between workstations; disable admin shares where possible; alert on `PsExec.exe` or `PSEXESVC` service creation | Network team |
| 6 Collection | T1560 | Alert on archives created in `C:\Users\Public`; DLP rules for large archives of finance data | Data protection |
| 7 Exfiltration | T1041 / T1071.004 | Block the C2 IP and domain (files below); force DNS through the internal resolver; alert on very long DNS labels | Network team |

## Files
- [`block-c2.sh`](block-c2.sh): Linux (iptables) egress block for the C2 IP.
- [`block-c2.ps1`](block-c2.ps1): Windows Firewall outbound block for the C2 IP.
- [`rpz.tunnel-exfil.net.zone`](rpz.tunnel-exfil.net.zone): BIND response-policy zone that sinkholes `tunnel-exfil.net` and all subdomains (answers NXDOMAIN).

## Verification once applied (not yet done)
1. From a test host: `nslookup test.tunnel-exfil.net` must return NXDOMAIN.
2. From a test host: connecting to `217.182.138.150` must time out or be refused.
3. Re-run the stage 7 test event and confirm the DNS rule still alerts, so detection continues after blocking.
