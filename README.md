# RDP password guessing in an Azure lab

[Read the two-page case study (PDF)](report/azure-rdp-case-study.pdf)

**Did the repeated failures lead to unauthorized remote access?** No attacker-originated successful RDP logon was identified in the available Windows Security and Remote Desktop Services logs. All 11 recorded remote-interactive logons were consistent with authorized lab administration. The logs do not rule out activity outside their coverage.

[Executive summary](report/executive-summary.md) · [Technical timeline](report/technical-timeline.md) · [Indicators](report/iocs.md) · [Analyst playbook](playbooks/rdp-brute-force.md)

![Hourly Windows logon failures on both hosts from 8 to 13 September 2026, peaking at 1,411 on 10 September at 04:00 UTC](analysis/charts/failures-per-hour.png)

## What the records show

| Question | Finding | Review the data |
| --- | --- | --- |
| How many failures? | 35,712 Security 4625 events, all type 3. The client recorded 30,544 and the domain controller recorded 5,168. | [114 hourly bins](analysis/failures-per-hour.csv) |
| Where did they come from? | 61 source addresses. One confirmed administration address accounted for 15 failures. The other 60 accounted for 35,697. | [Failure-only sources](analysis/failure-only-sources.csv) |
| Which names were tried? | 684 distinct normalized names. The most frequent was `administrator` with 12,534 failures. Four events lacked a usable name. | [Name counts](analysis/failures-by-username.csv) |
| Was there a 95-second pattern? | One source had 637 of 2,077 intervals between 90 and 100 seconds (30.67%). Shorter intervals were common too. | [Interval distribution](analysis/cadence-bins.csv) |
| Did a session follow? | Six type 10 logons on the client and five on the DC. Review covered 27 groups of related events, not 27 distinct sessions. | [Access review](analysis/access-review.csv) |
| Did privileges change? | 14 events matched documented lab tests. Another 26 changes remain unconfirmed. | [Account and group review](analysis/account-group-changes.csv) |

A type 3 failure is a network authentication failure. It does not identify the application by itself. The RDP assessment relies on type 10 successes, session logs and administrator confirmation. [Group G14](report/technical-timeline.md#an-example-that-could-have-triggered-an-alert) is an example of a failure-then-success sequence that needed human review.

## How the case was investigated

The two Azure VMs were a Windows client and an Active Directory domain controller. The review used saved Windows event logs, KAPE triage artifacts, WinPmem captures and Azure activity records. EvtxECmd produced the combined event export. The investigation did not require reopening RDP. Both VMs were deallocated and the lab resource group was deleted on 24 November 2026.

[Selected SHA-256 records](evidence/hashes.txt) distinguish the earlier and later DC Security exports and the two DC memory files. The earlier DC memory analysis could not be linked to the verified acquisition, so it did not determine the access finding.

## Check the results

From the repository root with Python 3.11 or later, run:

```powershell
python scripts/verify-summary.py
```

This checks the published CSVs against each other and the reported totals. It requires no third-party packages or access to the lab. To redraw the figures into a **new** local folder, run:

```powershell
python -m pip install -r requirements.txt
python scripts/build-rdp-charts.py rebuilt-charts
```

The [correlation parser](scripts/rdp-correlation-analysis.py) and [account-change parser](scripts/build-account-group-changes.py) take a private EvtxECmd export. The [playbook](playbooks/rdp-brute-force.md) explains their inputs and review steps. The public tables cannot independently prove who controlled an account or reproduce every original log record.

## Scope of this edition

The public files use host and account aliases, show ten historical non-administration addresses and omit the administration address, full username list, raw logs, memory images, registry data and cloud identifiers. The selected hashes are references, not source evidence. Keep the private case files and any new parser output outside this repository.

**Related work:** [Build C: Detection as Code](https://github.com/sarkartanmay684/Detection-as-a-Code) covers detection development and testing. Its Linux/SSH work is related methodology, not a Windows rule validated against this incident. The [playbook](playbooks/rdp-brute-force.md#detection-handoff) describes the Windows detection to test.
