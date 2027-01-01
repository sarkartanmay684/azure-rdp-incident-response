# Technical timeline and evidence review

**Question:** Did the observed guessing activity lead to an unauthorized Remote Desktop logon?

**Finding:** No attacker-originated successful RDP logon was identified in the available Windows Security and RDP logs. Eleven Security 4624 type 10 events came from the confirmed administration source. The case review associated all eleven with expected accounts and activity. Source IP alone would not establish authorization.

## Scope and collection

The case covers a client and a domain controller (DC) in an Azure lab. A combined EvtxECmd export contains 127,969 rows from 12 saved logs: Security, System, Application, LocalSessionManager, RemoteConnectionManager and RdpCoreTS for each host. All times below are UTC in 2026. Table times are shortened for display. The linked CSVs retain the available precision.

KAPE triage, WinPmem images and Azure activity records provided context. The collection notes describe the `!SANS_Triage` target. The inventories include event logs, registry and task artifacts, and client Prefetch. Do not infer identical coverage on the DC or a complete snapshot of historical network connections.

### Which records were counted?

Use one export per host and channel. The [hash register](../evidence/hashes.txt) records two different DC Security exports. The later one informed the combined export. The earlier one was not appended. The smaller standalone list of failed logons is a partial extract and was not the denominator.

The export did not include timezone offsets. Two checks of the saved Security XML `SystemTime` matched the exported clock values: DC record 55736 at `2026-09-11T22:24:24.9517517Z` and Client record 86888 at `2026-09-11T22:11:17.7198463Z`. The analysis treats this export as UTC. These checks do not establish that the two system clocks were perfectly synchronized.

An early computer label occurs in both collections. Host totals use the acquisition filename prefix, not the computer string alone. This keeps the client and DC apart across name changes. The private parser retains the original computer field for comparison.

| Log | Client: first to last UTC | DC: first to last UTC |
| --- | --- | --- |
| Security | Sep 09 21:29:59 to Sep 12 06:31:22 | Aug 09 06:22:56 to Sep 13 09:23:25 |
| RemoteConnectionManager | Sep 11 19:13:44 to Sep 12 02:19:45 | Sep 11 10:22:07 to Sep 12 02:19:42 |
| LocalSessionManager | Aug 09 08:55:29 to Sep 12 02:19:45 | Aug 09 06:08:14 to Sep 12 02:19:42 |
| RdpCoreTS | Sep 12 00:02:48 to Sep 12 02:19:57 | Sep 11 23:39:45 to Sep 12 02:19:45 |

These are observed bounds, not proof of continuous logging. The client Security log begins during the overall failure window. A zero in an hourly bin means no matching record in the export, not proof that both hosts were online and quiet.

## Sequence of events

| Time (UTC) | Observation | Interpretation |
| --- | --- | --- |
| Sep 08 09:39:49 | First recorded DC type 10 success in the review, followed by LocalSessionManager 21. | Authorized activity predates the first observed failure. |
| Sep 08 14:33:15 | First retained 4625 in the combined series. | This is an observation boundary, not a proven start time. |
| Sep 09 21:30:02 | First failure from `80[.]66[.]83[.]43`, the highest-volume source. | 6,195 failures through Sep 10 06:39:02. |
| Sep 10 04:00 to 04:59 | Hourly peak: 1,319 client and 92 DC failures. | 1,411 combined. |
| Sep 10 16:00:36 | DC account and group changes include privileged groups. | The purpose was not confirmed. Keep these separate from the authorized tests. |
| Sep 11 21:26:34 to 21:26:38 | Three related access records on the client after earlier failures. | See G14 below. |
| Sep 11 22:00:35 to 22:01:37 | DC created three lab test accounts. | Authorized tests, not automatically attributable to an external source. |
| Sep 11 22:11:17 | Client added a member to Remote Desktop Users. | An entitlement changed. The event alone does not establish a logon. Authorization for this change remains unknown. |
| Sep 11 22:21:27 | Test-C was deleted. | Confirmed lab test. |
| Sep 11 22:24:24 to 22:24:54 | Test-B was added to and removed from the built-in Administrators group. | Matched membership change, lasting 29.28 seconds. |
| Sep 12 00:26:14 | Last observed 4625 from the 60 failure-only addresses. | No causal link to a firewall change established. |
| Sep 13 07:39:00 to 07:39:18 | Final failure and a DC type 10 success from the administration source. | Group G27 was reviewed as authorized. The RDS logs had already ended. |
| Sep 13 08:04 to 08:24 | Additional DC group membership tests and two unconfirmed events. | The similarly named third group was not covered by the confirmed test. |
| Nov 24 07:59 to 08:00 | Successful Azure deallocation operations for the client and DC. | Lab shutdown. |
| Nov 24 19:56:18 | Azure recorded successful deletion of the lab resource group. | Lab teardown, not production service recovery. |

## Failed logons

[Hourly counts](../analysis/failures-per-hour.csv) total 35,712 Security 4625 records, all type 3 (network). All had a null target SID, but all had a usable source address. A null SID is not a missing address. Type 3 alone does not establish RDP transport. Network flow records or overlapping RDP telemetry would be needed to tie an individual failure to a particular service.

| UTC date | Sep 08 | Sep 09 | Sep 10 | Sep 11 | Sep 12 | Sep 13 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Failures | 503 | 4,488 | 20,106 | 10,436 | 178 | 1 |

The known administration source accounts for 15 of the total. The remaining [60 sources](../analysis/failure-only-sources.csv) account for 35,697, with no associated type 10 event in this dataset. This is not a count of people. The attempted names were normalized by removing domain prefixes and suffixes, trimming whitespace and folding case. Four rows lacked a usable name. Of 684 distinct usable names, `administrator` appeared 12,534 times. [Indicators and cadence](iocs.md) documents the timing method and its limits.

## Successful-access review

| Record type | Client | DC | How it was used |
| --- | ---: | ---: | --- |
| Security 4624, type 10 | 6 | 5 | Remote-interactive logon evidence. |
| RemoteConnectionManager 1149 | 12 | 5 | Authentication context, not proof of a desktop on its own. |
| LocalSessionManager 21 | 11 | 6 | Session logon context. Two per host lacked a usable network address. |
| LocalSessionManager 25 | 7 | 5 | Reconnection context, not necessarily a new logon. |
| Security 4778 / 4779 | 0 / 0 | 6 / 7 | Reconnect and disconnect context. A disconnect cannot establish a new session. |

The [27 review groups](../analysis/access-review.csv) represent 16 client and 11 DC groups. They combine events for the same acquisition host, usable source address and normalized account, with at most 10 seconds between consecutive entries. A 4779 could provide adjacent context but did not open a group. Four event 21 records without a usable network address stayed outside this grouping.

For each group, the review counted failures on the same host, source and normalized account in the preceding 30 minutes. Counts can overlap between groups. They must not be summed to estimate total failures. Four of the eleven groups containing a type 10 success had at least one matching prior failure. The reported authorization rests on the lab owner's context as well as the logged source, accounts and times. The redacted tables cannot authenticate an operator by themselves.

### An example that could have triggered an alert

Group G14 on Sep 11 had three matching failures in the preceding 30 minutes. The client recorded 1149 at 21:26:34.610655, 4624 type 10 at 21:26:36.275708 and 21 at 21:26:38.993455. This is evidence of a successful logon. It is not, by itself, evidence of unauthorized access. The lab review identified authorized activity. An analyst without that confirmation should escalate for verification.

## Privilege and memory checks

The [account review](../analysis/account-group-changes.csv) covers 37 DC and three client events. They include five creations, one deletion, 28 additions and six removals. The confirmed set consists of three creations, one deletion, two temporary administrator membership events and eight membership tests in two lab groups. The remaining 26 are **Unknown**. This is a limit on attribution, not a finding that they are harmless.

DC records 55736 (4732) and 55745 (4733) share the same member and group identifiers. Test-B was a member of `BUILTIN\Administrators` for 29.2836042 seconds. This was not a Domain Admins change. Group aliases in the public CSV distinguish the two confirmed groups from a similarly named third group. The public member aliases apply only to recognized test names. Withheld values do not imply a shared identity.

### Why two hash comparisons gave opposite answers

| DC memory file | Bytes | Matches acquisition SHA-256 | Matches working baseline |
| --- | ---: | --- | --- |
| A: backup | 7,516,192,768 | Yes | No |
| B: working file | 19,692,257,280 | No | Yes |

PowerShell `Get-ChildItem` located candidates, `Get-Content` read the saved acquisition notes and `Get-FileHash -Algorithm SHA256` computed the actual file digests. `-eq` compared each digest with two independent reference fields. Changing the reference changes the question, not the file. The [full recorded hashes](../evidence/hashes.txt) show that the larger file was not an identical copy. The reason for the difference is not established.

Volatility 3 review material included process lists, command lines, network scans and suspicious memory region checks (`windows.pslist`, `windows.cmdline`, `windows.netscan` and `windows.malfind`). No malware diagnosis follows from a flagged region alone, and an empty scan does not demonstrate a clean machine. The earlier DC run could not be tied to image A. Its results were excluded from the access decision. The log finding does not depend on a clean-memory claim.

## Response and lessons

The following is a case mapping to [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) and its CSF 2.0 functions, not a claim of compliance.

| Function | Case action or limitation |
| --- | --- |
| Govern, Identify, Protect | Scope the lab systems and approved administration activity. Preserve separate evidence versions. Restricted inbound RDP rules were documented in the Azure review. The change time was not established. |
| Detect | Quantify failures, review actual remote logons, and check session evidence and privileged changes. Keep missing fields and differing retention windows visible. |
| Respond | Review access with the lab owner and document restrictions and shutdown. The available evidence did not establish unauthorized entry or a specific malicious artifact to eradicate. |
| Recover | The lab was retired, not restored. In a production incident, require the service owner to verify access controls, logging and service health before return. |
| Improvement | Centralize logs before rollover, record approved tests and hash the exact input alongside each memory-analysis command. Test the Windows correlation described in the [playbook](../playbooks/rdp-brute-force.md). |

### Reference points

- Microsoft: [4624 logon types](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624), [4625 failures](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625), [4732 membership additions](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732) and [4733 removals](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4733).
- [Volatility 3 Windows tutorial](https://volatility3.readthedocs.io/en/latest/getting-started-windows-tutorial.html) and [PowerShell Get-FileHash](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/get-filehash?view=powershell-5.1).

[Executive summary](executive-summary.md) · [Case overview](../README.md)
