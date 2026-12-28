# Incident report: compromised VPN account leads to data theft

**This incident is simulated.** The logs come from `tools/generate.py`. No real company or person was involved.

| | |
|---|---|
| Severity | Critical |
| First account | m.khan |
| First host | WS-013 (10.0.1.13) |
| Other affected host | SRV-05 (10.0.2.5), plus 11 more servers reached by login |
| Data lost | 2.16 GB sent from SRV-05 to 203.0.113.88 |

## Summary

An attacker guessed the VPN password of m.khan, ran code on WS-013, collected more credentials and moved to 12 servers.
They added an account to Domain Admins, sent 2.16 GB out of the network, deleted shadow copies and cleared the security log on SRV-05.
There were 2 hours 46 minutes between the successful login and the start of the upload.

## Timeline

Times are hours and minutes after the first attack event.

| Time | What happened | Detection | ATT&CK |
|---|---|---|---|
| +00:00 | Password spray against 40 accounts on the VPN from 198.51.100.23. | SOC-002 | T1110.003 |
| +01:29 | 60 failed logins against m.khan from 198.51.100.77. | SOC-001 | T1110.001 |
| +01:34 | The same address logs in as m.khan. The account is compromised. | SOC-003 | T1078 |
| +02:07 | Word starts encoded PowerShell on WS-013. | SOC-004 | T1059.001 |
| +02:07 | 10.0.1.13 starts calling 203.0.113.50 about every 60 seconds. | SOC-015 | T1071.001 |
| +02:10 | A fake OneDrive task is created to survive a restart. | SOC-009 | T1053.005 |
| +02:39 | rundll32.exe opens LSASS memory, where passwords are held. | SOC-005 | T1003.001 |
| +03:02 | 200 ports on server 10.0.2.5 are scanned. | SOC-012 | T1046 |
| +03:24 | RC4 service tickets are requested for 14 service accounts. | SOC-010 | T1558.003 |
| +03:49 | m.khan logs in to 12 servers in under four minutes. | SOC-017 | T1021.002 |
| +03:59 | A service that runs from the Temp folder is installed on SRV-05. | SOC-008 | T1543.003 |
| +04:01 | helpdesk2 is added to Domain Admins. | SOC-006 | T1098 |
| +04:10 | 400 long, unique DNS names are sent to tunnel.example. | SOC-014 | T1071.004 |
| +04:20 | SRV-05 (10.0.2.5) sends 2.16 GB to 203.0.113.88. | SOC-013 | T1048 |
| +05:00 | Shadow copies are deleted on SRV-05. | SOC-018 | T1490 |
| +05:01 | The Windows security log is cleared on SRV-05. | SOC-007 | T1685.005 |

## Root cause

The VPN accepted a password alone, with no second factor and no lockout after 60 failures.

## Containment, in order

1. Disable m.khan and helpdesk2, and end their sessions.
2. Isolate WS-013 and SRV-05. Keep them powered on so memory can be collected.
3. Block 198.51.100.23, 198.51.100.77, 203.0.113.50, 203.0.113.88 and tunnel.example.
4. Remove helpdesk2 from Domain Admins, the WinHelperSvc service and the "OneDrive Sync" task.
5. Reset the 14 requested service accounts, and every account that logged in to WS-013.
6. Check the other 11 servers for the same service, task and network addresses.

## Prevention

- Require multi-factor authentication on the VPN and lock accounts after repeated failures.
- Use AES-only managed service accounts, which makes Kerberoasting far less useful.
- Block workstations from logging in to servers directly.
- Limit outbound traffic from servers to approved destinations.
- Keep one backup copy that domain accounts cannot delete.

## Separate activity, not linked to this incident

- On WS-021 a user opened a program from a USB drive, and it loaded an unknown file with regsvr32 (SOC-019, SOC-020).
- 198.51.100.90 tried 80 SSH passwords on lnx-web01 (SOC-011). No login from that address was seen.
- 198.51.100.61 sent 30 injection and path traversal requests to lnx-web01 (SOC-016). Some returned status 200, so the web application needs checking.
