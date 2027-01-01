# Executive summary: Azure remote access investigation

**Decision:** No unauthorized Remote Desktop logon was identified in the retained records. The lab has been retired. Before deploying a similar environment, require a controlled route for administration and retain remote access logs centrally.

## What happened

Between 8 and 13 September 2026, two Windows systems in an Azure lab recorded 35,712 failed network logons. The pattern was consistent with automated password guessing. The busiest hour had 1,411 failures. The account names tried most often were administrator and admin.

Of the 61 source addresses, one belonged to authorized lab administration. The other 60 accounted for 35,697 failures. These are counts of log records, not individual people or confirmed Remote Desktop connections.

## Impact and confidence

The review found 11 successful Remote Desktop logon events. All were associated with authorized lab activity after comparison with the expected source, accounts and timing. None of the other 60 addresses appeared in the reviewed successful remote logons.

A brief addition to the Administrators group was a confirmed lab test. Another 26 account or group events could not be independently explained. They remain unclassified as to intent. There was no established link between those changes and an unauthorized RDP logon.

The finding is limited to the available logs. Some remote access records cover only the end of the period, and an earlier memory analysis could not be tied to the verified domain controller capture. The review does not establish that every form of compromise was absent.

## What changed

The lab review documented restricted inbound Remote Desktop access. On 24 November, Azure recorded both virtual machines being deallocated and the lab resource group being deleted. This was a lab teardown, not a recovery of a production service.

## Before the next deployment

- **Cloud owner:** use a managed access gateway or a private network path instead of opening Remote Desktop to the internet. Require multifactor authentication on the access path.
- **Security operations:** retain sign-in and session records centrally. Alert on repeated failures followed by a successful remote logon and verify each exception with the account owner.
- **Lab owner:** keep a dated change record for test accounts and privileged group membership. Keep raw evidence in restricted storage.

[Technical timeline](technical-timeline.md) · [Analyst playbook](../playbooks/rdp-brute-force.md) · [Case overview](../README.md)
