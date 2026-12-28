# One run, start to finish: installs Splunk Enterprise, loads the SOC app and tests it.
# Needs administrator rights. You choose the Splunk admin password in this window.
param([Parameter(Mandatory)][string]$Msi)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$splunkHome = 'C:\Program Files\Splunk'
New-Item -ItemType Directory -Force "$root\results" | Out-Null
Start-Transcript -Path "$root\results\install.log" -Force | Out-Null
$outcome = 'FAILED'
try {
    $signature = Get-AuthenticodeSignature $Msi
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Splunk|Cisco') {
        throw "The installer signature is not valid: $($signature.Status) $($signature.SignerCertificate.Subject)"
    }
    if (Test-Path "$splunkHome\bin\splunk.exe") { throw 'Splunk is already installed. Run setup.ps1 instead.' }

    Write-Host "`nChoose a password for the local Splunk 'admin' login. It stays on this computer." -ForegroundColor Cyan
    Write-Host 'Use 8 or more letters, numbers or symbols, with no spaces and no backslash.'
    while ($true) {
        $pair = foreach ($label in 'New Splunk password', 'Type it again') {
            [Net.NetworkCredential]::new('', (Read-Host $label -AsSecureString)).Password
        }
        if ($pair[0] -cne $pair[1]) { Write-Host 'The two passwords do not match. Try again.' -ForegroundColor Yellow; continue }
        if ($pair[0] -notmatch '^[\x21-\x5B\x5D-\x7E]{8,}$') { Write-Host 'That password does not meet the rules above. Try again.' -ForegroundColor Yellow; continue }
        break
    }

    Write-Host "`nInstalling Splunk. This takes several minutes..."
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList '/i', "`"$Msi`"", 'AGREETOLICENSE=Yes', 'LAUNCHSPLUNK=0', '/quiet', '/norestart', '/l*v', "`"$root\results\msi.log`""
    if ($p.ExitCode -notin 0, 3010) { throw "The Splunk installer failed with code $($p.ExitCode). See results\msi.log" }

    # Splunk reads this file once on first start, creates the login and removes the file.
    $seed = "$splunkHome\etc\system\local\user-seed.conf"
    [IO.File]::WriteAllText($seed, "[user_info]`r`nUSERNAME = admin`r`nPASSWORD = $($pair[0])`r`n")
    # Listen on this computer only, not on the network.
    [IO.File]::AppendAllText("$splunkHome\etc\splunk-launch.conf", "`r`nSPLUNK_BINDIP=127.0.0.1`r`n")

    & "$root\setup.ps1" -AcceptLicense
    if (Test-Path $seed) { Remove-Item $seed -Force }

    $env:SPLUNK_PASSWORD = $pair[0]
    & python "$root\tools\verify_live.py" --url https://127.0.0.1:8089 --wait-alerts 480
    $verify = $LASTEXITCODE
    Remove-Item Env:SPLUNK_PASSWORD
    & python "$root\tools\build_docs.py"
    $outcome = if ($verify -eq 0) { 'ALL TESTS PASSED' } else { 'INSTALLED, BUT SOME TESTS FAILED' }
} catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
} finally {
    if ($seed -and (Test-Path $seed)) { Remove-Item $seed -Force }
    Remove-Item Env:SPLUNK_PASSWORD -ErrorAction SilentlyContinue
    Write-Host "`nRESULT: $outcome"
    Stop-Transcript | Out-Null
    Set-Content "$root\results\outcome.txt" $outcome -Encoding ascii
}
Read-Host 'Finished. Press Enter to close this window'
