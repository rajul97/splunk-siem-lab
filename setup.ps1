# Installs the SOC app into an existing local Splunk Enterprise and loads fresh sample logs.
# Run from PowerShell opened as administrator, after Splunk Enterprise is installed.
# -AcceptLicense accepts the Splunk licence terms on first start.
param([string]$SplunkHome = "C:\Program Files\Splunk", [switch]$AcceptLicense)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$splunk = Join-Path $SplunkHome 'bin\splunk.exe'
$target = Join-Path $SplunkHome 'etc\apps\soc_siem'

function Invoke-Checked([string]$What, [string]$Exe, [string[]]$Arguments) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)" }
}

if (-not (Test-Path $splunk)) { throw "Splunk Enterprise was not found in $SplunkHome. Install it first." }
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open PowerShell with "Run as administrator" and run this script again.'
}

Invoke-Checked 'Building the app' 'python' @("$root\tools\build_app.py")
Invoke-Checked 'Creating sample logs' 'python' @("$root\tools\generate.py", '--out', "$root\soc_siem\samples")
if ((Get-Service Splunkd).Status -ne 'Stopped') { Invoke-Checked 'Stopping Splunk' $splunk @('stop') }
$repeat = Test-Path $target
New-Item -ItemType Directory -Force $target | Out-Null
Copy-Item "$root\soc_siem\*" $target -Recurse -Force
if ($repeat) {
    # Only this lab's own two indexes are emptied, so old sample logs are not counted twice.
    foreach ($index in 'soc_lab', 'soc_alerts') {
        Invoke-Checked "Emptying $index" $splunk @('clean', 'eventdata', '-index', $index, '-f')
    }
}
$start = @('start', '--answer-yes', '--no-prompt')
if ($AcceptLicense) { $start += '--accept-license' }
Invoke-Checked 'Starting Splunk' $splunk $start
& $splunk btool check
Write-Host "`nReady: http://localhost:8000/app/soc_siem/overview"
Write-Host "Next:  python `"$root\tools\verify_live.py`" --wait-alerts 360"
