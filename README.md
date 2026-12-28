# Splunk SOC lab

A Splunk app that detects one full attack hidden in a day of normal office logs: a guessed VPN password, stolen credentials, movement to 12 servers, data theft and deleted backups.

All logs are **simulated** by a script in this repository. External addresses come from ranges reserved for documentation.

## Result

Run in Splunk Enterprise 10.9.0.3 on 28 December 2026, on 27,013 simulated events:

- 18 of 18 detections found exactly the planted attack and nothing else.
- 18 of 18 scheduled alerts fired.

![SOC overview dashboard](docs/screenshots/01_overview.png)

All 16 screenshots are in [docs/screenshots](docs/screenshots), and the raw test output is in [docs/live_results.json](docs/live_results.json).

## What is in it

| Part | Where |
|---|---|
| 18 scheduled detections mapped to MITRE ATT&CK | `soc_siem/default/savedsearches.conf` |
| 5 dashboards: overview, findings queue, investigation, authentication, network | `soc_siem/default/data/ui/views` |
| Allowlist for approved scanners, backups and admin workflows | `soc_siem/lookups/soc_allowlist.csv` |
| Log generator with six sources and look-alike normal activity | `tools/generate.py` |
| 7 Sigma rules for use in other SIEMs | `sigma/` |
| Incident report for the simulated attack | `docs/incident_report.md` |
| Response playbooks | `docs/playbooks.md` |
| ATT&CK Navigator layer | `docs/attack_layer.json` |
| Visual report | `report.html` |

## How a finding is made

```
sample logs -> index soc_lab -> 18 scheduled searches -> index soc_alerts -> dashboards
                                       |
                                 allowlist lookup
```

The overview dashboard adds up the severity scores for each user, host or address, so one entity with many findings rises to the top.

## Run it

You need Windows, Python 3.10 or later and [Splunk Enterprise](https://www.splunk.com/en_us/download/splunk-enterprise.html), which has a free 60-day trial.

To install Splunk and this lab in one go, download the Windows `.msi` and run `install.ps1 -Msi <path to the .msi>` as administrator. It accepts the Splunk licence terms for you, asks you to choose a password and runs every test.

If Splunk is already installed:

1. In PowerShell opened as administrator, from this folder: `powershell -ExecutionPolicy Bypass -File .\setup.ps1`
2. Check every detection inside Splunk: `python tools\verify_live.py`
3. Open http://localhost:8000/app/soc_siem/overview. The scheduled searches fill it within about five minutes.

Running `setup.ps1` again empties this lab's two indexes, `soc_lab` and `soc_alerts`, and loads fresh logs.

## How it is tested

- `python tools/test_offline.py` runs a Python version of each detection on 200 generated days. Each rule must find the attack and nothing else.
- `python tools/verify_live.py` runs the installed searches inside Splunk and compares them with the known attacks. It writes `results/live.json`. Then run `python tools/build_docs.py` to add the Splunk results to `report.html`.

The first limits were too low. Normal users set off "One account logging in to many hosts" and "Successful login after many failures". Over 200 generated days, a normal user reached at most 5 servers in 15 minutes and had at most 11 failed logins in 30 minutes. The limits are now 8 and 20, tested on a different 200 days.

## Limits

- The data was written for this lab, so the results do not predict the false positive rate in a real company.
- Field names are simplified. Real Windows, firewall or DNS logs would first need mapping to these names.
- Regular beacons are easy to find. An attacker who varies the timing a lot would get past SOC-015.
- Slow password guessing, below 20 failures in 10 minutes, would get past SOC-001.
