# Simple Report: APT-2026-09 Simulation

**Date:** 9 December 2026 | **Type:** Lab exercise with synthetic data | **Tools:** Elastic Cloud (Kibana)

## What I did
I made up a 12-minute cyber attack against one computer, `apt-victim-01`, and loaded it into a log system as test data. Then I checked whether my alert rules would notice it, and I wrote the files a security team would produce afterwards.

## The attack in seven steps
1. A fake phishing file (`Q4_Audit_Invoice.iso`) was opened by a finance user.
2. Hidden PowerShell code ran.
3. The user's account was given administrator rights.
4. A scheduled task was created so the attacker could come back after a restart.
5. The attacker moved to another computer (`10.0.15.88`) using PsExec.
6. Finance data was zipped into one file.
7. The file was sent out to `217.182.138.150` using a disguised DNS name.

## What the system caught
| Caught by an alert | Missed (no rule yet) |
|---|---|
| Step 2 (PowerShell) | Step 1 (phishing file) |
| Step 3 (admin rights) | Step 4 (scheduled task) |
| Step 7 (data leaving) | Step 5 (lateral movement) |
| | Step 6 (zipping data) |

I also showed with one search query that all seven steps belong to the same computer.

## What I produced
- Three working alert rules for this attack, one of them new.
- A YARA rule and a Sigma rule that describe the attack.
- A list of indicators (CSV and MISP format) and a plan to block the attacker.

## What I would do next
1. Write alert rules for the four missed steps.
2. Add one rule that raises a high-priority alarm when three or more steps hit the same computer within 15 minutes.
3. Connect the rules to email or chat so someone is told straight away.

## Honest limits
All data is simulated. Wazuh, Security Onion, TheHive, Cortex and a MISP server were not used.

Full details and screenshots: [README.md](README.md)
