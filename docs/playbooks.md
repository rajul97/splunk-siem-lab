# Response playbooks

Start every case on the **Investigate an Entity** dashboard with the user, host or IP address from the finding.
Record each step and its time. Close as a false positive only when you can name the approved activity.

## 1. Compromised account
Detections: SOC-001, 002, 003, 006, 010, 011, 017

1. Did any login succeed from the attacking address?
2. If yes, disable the account and end its sessions. If no, block the address and watch the targeted accounts.
3. List every host the account logged in to after the first suspicious login.
4. Check for new admin group members, services and scheduled tasks made by the account.
5. Reset passwords. For SOC-010, reset every service account that was requested.

**Escalate** at once for SOC-003, SOC-006 or any administrator account.

```spl
index=soc_lab "m.khan" EventCode=4624 | stats min(_time) AS first max(_time) AS last count by src_ip dest_host | convert ctime(first) ctime(last)
```

## 2. Compromised host
Detections: SOC-004, 005, 007, 008, 009, 012, 018

1. Read the command line, parent process and user.
2. Isolate the host from the network. Leave it powered on so memory can be collected.
3. Collect the file and its hash. Search for the same file on other hosts.
4. Remove the service or task only after collecting evidence.
5. Rebuild the host if LSASS was read or the log was cleared.

**Escalate** at once for SOC-005 or SOC-018. Shadow copy deletion often comes just before ransomware encryption.

```spl
index=soc_lab sourcetype="soc:sysmon" dest_host="WS-013" | table _time user parent_image image command_line
```

## 3. Command and control, or data theft
Detections: SOC-013, 014, 015

1. Who owns the destination? Is it an approved service?
2. If it is not approved, block the address or domain and isolate the source host.
3. Measure how much data left, and when it started.
4. Find out what the host stores. Tell the data protection lead if personal data may be involved.
5. Search all hosts for the same destination.

**Escalate** at once for SOC-013.

```spl
index=soc_lab sourcetype="soc:firewall" dest_ip="203.0.113.88" | stats sum(bytes_out) AS bytes min(_time) AS first max(_time) AS last by src_ip | convert ctime(first) ctime(last)
```

## 4. Web attack
Detection: SOC-016

1. Block the source address.
2. Look at the status codes. A 200 means the request may have worked.
3. Check the server for new files, processes and outbound connections after the first request.
4. Send the affected address and parameter to the application team to fix.

**Escalate** if any request worked.

```spl
index=soc_lab sourcetype="soc:web" src_ip="198.51.100.61" | stats count by status uri
```
