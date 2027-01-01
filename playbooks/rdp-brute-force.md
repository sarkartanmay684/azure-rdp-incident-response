# Playbook: suspected RDP password guessing

**Trigger:** repeated failed Windows logons on an RDP-enabled asset, an unexpected remote session, or a remote logon after failures. **Goal:** determine whether unauthorized remote access occurred, limit exposure and preserve evidence. Work only on systems within the approved incident scope.

## 1. Open the case and set priority

Record the alert time in UTC, destination, owner, account, apparent source, access route (direct, VPN, gateway or jump host), and whether a live session might still be active. Start with the alert window plus 30 minutes on either side. Expand to the full retained period for successful remote logons and account changes.

| Observation | Immediate action |
| --- | --- |
| A user denies a session, an unexpected privileged logon appears, or a new administrator follows a suspicious session | Page the incident lead and the identity and network owners now. Preserve volatile evidence if safe. Do not delay approved emergency containment for collection. |
| Repeated failures and no verified success yet | Notify the asset owner. Confirm the exposure, preserve logs and check **all** remote logons. |
| Critical logs are unavailable or timestamps disagree | Record the gap, request alternate telemetry and keep the finding inconclusive for that window. |

## 2. Preserve the evidence

- Use existing exports first. Do not reopen a port or generate new attempts. If live acquisition is authorized and needed, have a qualified responder capture volatile state before nonessential changes.
- Save Security, TerminalServices-RemoteConnectionManager/Operational, TerminalServices-LocalSessionManager/Operational and RdpCoreTS/Operational. Obtain relevant gateway, identity, firewall or flow records, cloud control-plane changes and endpoint triage if available.
- Record collector, host, original path, tool version, collection time, byte length and SHA-256 per artifact. Preserve originals in restricted storage. Work on copies. Keep the hash from collection independent of any later working baseline.
- Use a separate case folder outside Git for raw files, command transcripts, accounts and results. Never attach memory or credential-bearing artifacts to a public ticket.

The following **read-only example** uses Windows PowerShell 5.1 on a trusted analysis machine. Set `$Case` to a private working directory and adjust the filename. Enter the original 64-character SHA-256 from the acquisition record. Repeat for each input.

```powershell
$Case = Read-Host 'Private working directory'
$Log = Join-Path $Case 'Client-01-Security.evtx'
$Expected = (Read-Host 'Original SHA-256').Trim()
if ($Expected -notmatch '^[0-9A-Fa-f]{64}$') { throw 'Invalid SHA-256' }
$Current = (Get-FileHash -LiteralPath $Log -Algorithm SHA256 -ErrorAction Stop).Hash
[pscustomobject]@{
    File = (Get-Item -LiteralPath $Log).Name
    Bytes = (Get-Item -LiteralPath $Log).Length
    SHA256 = $Current
    MatchesAcquisition = ($Current -eq $Expected)
}
```

If the values differ, stop treating the copy as acquisition-verified. Check for a second export or a documented derived file. Keep both versions and their separate hashes. A matching later baseline is not a substitute for an acquisition match.

## 3. Validate scope and time

Identify the earliest and latest retained times for each channel and note missing periods, rollovers and clock differences. For saved logs use `Get-WinEvent -Path`, not a query of the current workstation. For the working file selected above:

```powershell
$First = Get-WinEvent -Path $Log -Oldest -MaxEvents 1 -ErrorAction Stop
$Last = Get-WinEvent -Path $Log -MaxEvents 1 -ErrorAction Stop
@($First, $Last) | ForEach-Object {
    $Xml = [xml]$_.ToXml()
    [pscustomobject]@{
        Record = $_.RecordId
        UTC = $Xml.Event.System.TimeCreated.SystemTime
    }
}
```

Check a known record on each host against its parsed timestamp before assigning UTC to an export without offsets. Use one version of each host/channel export. Check whether hostnames were reused or changed. Do not concatenate backup folders into the input.

## 4. Review remote logons

This query lists **all** Security 4624 type 10 events in the selected copy, even if no address is present. Repeat for every destination. Record any read error separately from a valid no-match result.

```powershell
$Query = "*[System[EventID=4624] and EventData[Data[@Name='LogonType']='10']]"
Get-WinEvent -Path $Log -FilterXPath $Query -ErrorAction Stop |
    ForEach-Object {
        $Xml = [xml]$_.ToXml()
        $Data = @{}
        foreach ($Field in $Xml.Event.EventData.Data) {
            $Data[$Field.GetAttribute('Name')] = $Field.InnerText
        }
        [pscustomobject]@{
            UTC = $Xml.Event.System.TimeCreated.SystemTime
            Host = $_.MachineName
            Record = $_.RecordId
            Account = $Data['TargetUserName']
            Domain = $Data['TargetDomainName']
            Source = $Data['IpAddress']
            LogonId = $Data['TargetLogonId']
        }
    }
```

For larger cases, use EvtxECmd to export the selected logs to **one** CSV. Keep `TimeCreated`, `Computer`, `EventRecordId`, `EventId`, `Provider`, `Channel`, `SourceFile` and the JSON `Payload` column. The examples below run from the repository root with Python 3.11+ and create two fresh **private** folders. The two UTC switches apply only to verified UTC exports. Omit them when times already include offsets. Resolve unverified timestamps before drawing conclusions.

```powershell
$Csv = Join-Path $Case 'All-EVTX-Events.csv'
$Access = Join-Path $Case 'access-review-private'
$Changes = Join-Path $Case 'account-review-private'
python scripts/rdp-correlation-analysis.py $Csv $Access --naive-utc
if ($LASTEXITCODE -ne 0) { throw 'Check the access parser output' }
python scripts/build-account-group-changes.py $Csv $Changes --naive-zone UTC
if ($LASTEXITCODE -ne 0) { throw 'Check the changes parser output' }
```

The access parser recognizes the `Client-01-` and `Domain-Controller-01-` file prefixes for this case. For other filenames it uses `Computer`. Confirm these boundaries before running a new investigation. A normalized name can collapse separate domains. Check raw account, domain and session context in the private records.

## 5. Correlate and make a decision

1. Read `events.csv`. Count Security 4625 by host, UTC hour, source, account and logon type. Count missing names and addresses separately. A type 3 failure is not sufficient to attribute a protocol. A null SID is not an IP address. Preserve local and missing-address events for review.
2. Inspect `groups.csv`. The script groups 4624 type 10, 1149, 21, 25 and 4778 by host, usable address and normalized name with a 10-second maximum consecutive gap. It counts 4625s with that key in the previous 30 minutes. These are investigation windows, not a rule for declaring compromise. Review every type 10 event, including ungrouped ones. Check 4779 in `events.csv` for disconnects.
3. Confirm the account owner, approved window, source and gateway or VPN assignment. Check 1149 for authentication context, 21 for a session logon and 25/4778 for reconnection. Do not infer desktop use solely from 1149. A gateway address may represent multiple users. If the address is unavailable, use session IDs, gateway records, endpoint logs and flow data where available. Preserve unresolved cases.
4. Inspect `account-group-changes-review.csv` for 4720/4726 account creation/deletion, 4728/4729 global group changes, 4732/4733 local group changes and 4756/4757 universal group changes. Match actor logon ID on the same machine, member SID, group SID and UTC time. Confirm any test with its owner. Do not treat a group addition as proof of a logon.
5. Check related process, task, service, network and identity activity. For authorized memory work, record the exact image hash, tool version, plugin command and output. Review processes, command lines, connections and suspicious regions together. An empty scan or a plugin failure is not evidence of a clean system.

| Evidence | Decision |
| --- | --- |
| Confirmed unauthorized remote logon or corroborated malicious activity | Escalate as an incident. Scope affected identities and systems and proceed to containment. |
| Unexpected success or privilege change awaiting explanation | Keep open. Obtain independent owner confirmation and investigate related activity. |
| Approved session confirmed by independent context | Document the basis and close that alert only. Continue checking other accounts and sources. |
| Failures only in adequate coverage | Report attempted access with no observed unauthorized success in the stated window. Address exposure. |
| Coverage or identity is insufficient | State what remains unknown. Assign an owner to obtain the missing evidence or accept the documented limitation. |

**Worked example:** [G14](../analysis/access-review.csv) contains three preceding failures, then 1149, a type 10 success and 21. First classify this as a real remote logon requiring review. Only after confirming the expected administration source, account and time should it be closed as authorized. Do not put the administrator address on an unconditional allowlist.

## 6. Contain, recover and close

- **Network owner:** with incident-lead approval, restrict inbound RDP to a controlled path. Confirm alternate management access before changing rules. Preserve the previous configuration for rollback. Do not rely solely on individual IP blocks.
- **Identity owner:** for confirmed or suspected account misuse, follow the response policy to restrict the identity, revoke active access and rotate affected credentials. Review group memberships and dependent services. Coordinate changes to privileged or service accounts before disruption.
- **Endpoint owner:** preserve evidence, isolate affected systems as authorized, and investigate persistence. Remove confirmed unauthorized changes or rebuild from a trusted baseline if integrity cannot be established. Coordinate domain controller actions with the directory recovery lead.
- **Recovery owner:** validate expected access through the approved path, denial of unintended paths, centralized log ingestion and application health. Use a controlled test, not public exposure. Document approval, monitoring duration and rollback criteria. Reopen if unexpected logons or privileged changes recur.
- **Case owner:** record UTC scope, host names, log coverage, hashes, failure totals, distinct sources, type 10 count, reviewed exceptions, missing evidence, actions with owners and times, remaining risk and the final decision. Share only sanitized indicators. Obtain owner sign-off before closure.

## Detection handoff

[Build C](https://github.com/sarkartanmay684/Detection-as-a-Code) provides a related detection testing workflow. For Windows, a candidate rule is **at least three 4625 failures followed by a 4624 type 10 on the same host, account and source in 30 minutes**. Tune this starting threshold to the environment. Keep a second review path for a new or unexpected successful remote logon without preceding failures. Check for high-volume and distributed failures separately.

Replay the public review table as a **logic check**, not a SIEM test: G14 and G16 meet the first condition and require context. G27 has a single preceding failure, so the second path matters. No deployment or retroactive alert from Build C is claimed.

## References

[Microsoft Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1) · [4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) · [4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625) · [Azure Bastion](https://learn.microsoft.com/en-us/azure/bastion/bastion-overview) · [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)

[Case timeline](../report/technical-timeline.md) · [Indicators](../report/iocs.md) · [Case overview](../README.md)
