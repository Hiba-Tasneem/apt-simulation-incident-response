# Multi-Stage APT Simulation and Incident Response (Elastic Cloud)

A simulated 7-stage intrusion (`APT-2026-09`) injected into Elastic Cloud, detected with custom alert rules, investigated in Kibana (Discover and ES|QL), and followed up with YARA and Sigma rules, IoCs, and a mitigation plan.

| | |
|---|---|
| Incident ID | `APT-2026-09` (`attack_type: apt_simulation`) |
| Target | `apt-victim-01`, account `finance_analyst` |
| Platform | Elastic Cloud Serverless, index `soc-internship-logs` |
| Timeline | 7 stages in 12 minutes: 18:30Z to 18:42Z on 8 Dec 2026 (00:00 to 00:12 IST, 9 Dec) |
| C2 | `217.182.138.150`, `*.tunnel-exfil.net` |
| Quick read | [SIMPLE-REPORT.md](SIMPLE-REPORT.md) |

## What I used, and what I did not
This is a detection-engineering exercise on **synthetic telemetry**. Elastic Cloud (Kibana) was the only platform I ran. The brief names several other tools; here is exactly where each one stands.

| The brief asks for | What I did |
|---|---|
| Phishing, scheduled task, PsExec or Pass-the-Hash, DNS tunnelling | **Simulated as log events** written by hand and loaded with the Bulk API. Nothing was executed on a real network. |
| Security Onion and Wazuh alerts | **Not used.** Detection was done with three Elastic alert rules. |
| Hunt IoCs in Kibana and correlate logs | **Done** with KQL and ES\|QL, but on one index of synthetic events, not several real log sources. |
| TheHive and Cortex investigation | **Not used.** The investigation and timeline are written up in this README. |
| Share IoCs through MISP | **Not deployed.** The IoCs are in a MISP-format JSON file that I did not import into a MISP server. |
| YARA and Sigma rules | **Done**, and tested in online tools. |
| Mitigation plan and incident report | **Done** as documents. The block rules were not applied to a real network. |

Chaining the seven stages together was done by an ES|QL hunting query, not by an automated correlation rule.

## 1. Preparing the data
The earlier test events were stamped 7 Dec, outside the rules' 24-hour window. I deleted them (4 documents) and injected a fresh set stamped with current times.

![Delete old events](images/01-reset-old-apt-events.png)

The Bulk request loaded the 7 events with `"errors": false`.

![Bulk injection](images/02-bulk-injection-7-events.png)

## 2. The kill chain in Discover
Filtering `incident.id : "APT-2026-09"` returned 7 documents.

![Discover](images/03-discover-7-events.png)

| Stage | Time (UTC / IST) | ATT&CK | What the telemetry shows | Detected by |
|---|---|---|---|---|
| 1 Initial access | 18:30 / 00:00 | T1566.001 Spearphishing Attachment | `finance_analyst` opened `Q4_Audit_Invoice.iso` | None |
| 2 Execution | 18:32 / 00:02 | T1059.001 PowerShell | `powershell.exe -nop -w hidden -EncodedCommand ...` | PowerShell rule |
| 3 Privilege escalation | 18:34 / 00:04 | T1078 Valid Accounts | `runas /user:Administrator "net localgroup Administrators ..."` | Privilege Escalation rule |
| 4 Persistence | 18:36 / 00:06 | T1053.005 Scheduled Task | `schtasks.exe /create /tn "WindowsUpdateCheck" /tr "C:\ProgramData\updater.exe" /sc onlogon ...` | None |
| 5 Lateral movement | 18:38 / 00:08 | T1021.002 SMB/Admin Shares | `PsExec.exe \\10.0.15.88 -u CORP\Administrator -p *** -s cmd.exe` (simulated) | None |
| 6 Collection | 18:40 / 00:10 | T1560 Archive Collected Data | `finance_dump_2026.zip` created in `C:\Users\Public` | None |
| 7 C2 and exfiltration | 18:42 / 00:12 | T1041 Exfiltration Over C2 | `outbound_transfer` to `217.182.138.150`, DNS name `stage7-exfil-...tunnel-exfil.net` | DNS Tunnelling rule |

Expanded events for the stages where the detail matters:

| Stage 3, privilege escalation | Stage 4, persistence |
|---|---|
| ![Stage 3](images/04-stage3-privilege-escalation-event.png) | ![Stage 4](images/05-stage4-persistence-event.png) |

| Stage 5, lateral movement | Stage 7, exfiltration |
|---|---|
| ![Stage 5](images/06-stage5-lateral-movement-event.png) | ![Stage 7](images/07-stage7-exfiltration-event.png) |

## 3. Timeline and correlation (ES|QL)
Timeline, sorted by time (the screenshot is scrolled, so the first two rows are above the visible area):
```
FROM soc-internship-logs
| WHERE incident.id.keyword == "APT-2026-09"
| SORT @timestamp ASC
| KEEP @timestamp, incident.stage.keyword, event.action.keyword, threat.technique.id.keyword, host.name.keyword
| LIMIT 20
```
![Timeline](images/08-esql-timeline.png)

Correlation: all stages collapse onto one host.
```
FROM soc-internship-logs
| WHERE incident.id.keyword == "APT-2026-09"
| STATS stages = COUNT_DISTINCT(incident.stage.keyword), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name.keyword
```
Result: one group, `apt-victim-01`, with **7 distinct stages** (the "1 warning" is a Kibana notice on the query).

![Correlation](images/09-esql-correlation-one-host.png)

## 4. Detection rules
Four Index threshold rules run every minute on `soc-internship-logs`. Alert counts below come from the rule pages and cover the last 24 hours.

| Rule | Filter | Result in screenshots |
|---|---|---|
| Privilege Escalation Detection (new) | `process.command_line : *localgroup* and process.command_line : *Administrators*` | Created (Pending), then 1 alert, 1 active |
| PowerShell Exploitation Detection | `process.name : *powershell* and process.command_line : (*EncodedCommand* or *hidden* or *IEX*)` | 2 alerts in 24 h, 1 active |
| DNS Tunnelling Detection | `dns.question.name.keyword : *tunnel-exfil*` | 1 alert, 1 active |

![Privilege escalation rule created](images/10-rule-privilege-escalation-created.png)
![Privilege escalation alert](images/11-rule-privilege-escalation-alert.png)
![PowerShell alert](images/12-rule-powershell-alert.png)
![DNS alert](images/13-rule-dns-alert.png)

Notes:
- The DNS rule filter was loosened for this exercise. The stage 7 event carries the domain in an `outbound_transfer` event, so the version in the earlier [correlation-rules project](../elk-siem-detection-and-dashboards) (which also required `event.action : "dns_query"`) would not match it.
- The rule pages show how many alerts fired, not which document caused each one. The pairing of rule to stage follows from the filters.
- The PowerShell rule's second alert may come from the earlier test data.

## 5. YARA and Sigma rules
Files are in [`detections/`](detections/).

**YARA** ([`apt_2026_09.yar`](detections/apt_2026_09.yar)) matches when 2 of 3 strings are present: the ISO lure name, `EncodedCommand`, and `tunnel-exfil.net`. On the sample text, all three matched.

![YARA rule](images/14-yara-rule-and-sample.png)
![YARA match](images/15-yara-match-results.png)

**Sigma** ([`apt_2026_09_sigma.yml`](detections/apt_2026_09_sigma.yml)) was converted to a Lucene query with the Sigma converter.

![Sigma](images/16-sigma-rule-lucene-conversion.png)

The Sigma rule puts the PowerShell and DNS conditions in one rule joined by `or`. In production these should be two rules, because `QueryName` belongs to a DNS log source, not `process_creation`.

## 6. Indicators of compromise
- [`iocs/iocs.csv`](iocs/iocs.csv): plain list with the stage each indicator belongs to.
- [`iocs/misp_event.json`](iocs/misp_event.json): the same indicators in MISP event format (not imported anywhere).

## 7. Detection gaps
| Gap | Why it matters | Fix |
|---|---|---|
| No rule for stages 1, 4, 5, 6 | Half the chain is visible only to a human hunting | Add rules for `.iso` opened from email, `schtasks /create`, `PsExec.exe`, archives created in `C:\Users\Public` |
| No automated chaining | Each stage alone looks like low-severity admin noise | Build a rule that groups events by `host.name` and `user.name` in a 15-minute window and alerts at 3 or more stages |
| Rules use wildcard filters on text fields | Easy to evade with case or spacing changes | Move to a proper process and DNS data model (Elastic Defend/Sysmon + ECS) |
| No response automation | Alerts were seen by me, nobody was notified | Add a connector (email or webhook) to the rules |

## 8. Incident response plan
The full plan, with controls per stage and example block configuration, is in [`mitigation/`](mitigation/). In short:
1. **Contain:** isolate `apt-victim-01`, block `217.182.138.150` and sinkhole `tunnel-exfil.net`, disable `finance_analyst`.
2. **Eradicate:** delete the `WindowsUpdateCheck` task and `C:\ProgramData\updater.exe`, remove `finance_analyst` from local Administrators, quarantine `Q4_Audit_Invoice.iso`, delete `finance_dump_2026.zip`.
3. **Recover:** reset credentials for `finance_analyst` and `Administrator`, check `10.0.15.88` for PsExec service artefacts, re-image the host if integrity is in doubt.
4. **Lessons:** close the gaps in section 7.

## Repository layout
```
README.md          full report
SIMPLE-REPORT.md   one-page summary
images/            16 screenshots, numbered in the order the work was done
detections/        YARA and Sigma rules
iocs/              CSV and MISP-format indicators
mitigation/        block rules and control plan
```
