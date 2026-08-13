# ==========================================================================
# SesamID Engine: ForensicsManifest unified manifest sign tool for Windows
#
# Copyright (c) 2002-2026 by Gunther Voet (GoWildchild) All Rights Reserved. 
# Released under strict Non-Commercial Open-Source License terms.
# ==========================================================================
#  v0.8
#
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false, Position = 0)]
    [string[]]$SelectedPaths,

    [Parameter(Mandatory = $false)]
    [ValidateSet('Y', 'N', 'M')]
    [string]$DefaultAction = 'M',

    [Parameter(Mandatory = $false)]
    [Switch]$AutoMode,

    [Parameter(Mandatory = $false)]
    [Switch]$Silent,

    [Parameter(Mandatory = $false)]
    [Switch]$DenyOnFail # Enforces instant quarantine isolation on hash mismatches
)

if (-not $SelectedPaths) {
    Clear-Host
    Write-Host "======================================================================" -BackgroundColor Red -ForegroundColor Yellow
    Write-Host " SesamID:Forensics:Manifest for Windows v0.8 by Gunther Voet          " -BackgroundColor Red -ForegroundColor Yellow
    Write-Host "======================================================================" -BackgroundColor Red -ForegroundColor Yellow
    Write-Host "USAGE MANUAL & COMMAND LINE OPTIONS:" -ForegroundColor Yellow -BackgroundColor Black
    Write-Host ""
    Write-Host "  -SelectedPaths <String[]>   Absolute path(s) to files or a .manifest file." -ForegroundColor White
    Write-Host "  -DefaultAction <Y/N/M>      Fallback choice for existing manifests. (Default = M)" -ForegroundColor White
    Write-Host "  -AutoMode                   Bypasses questions. Applies DefaultAction choice automatically." -ForegroundColor White
    Write-Host "  -Silent                     Suppresses all console screen text outputs entirely." -ForegroundColor White
    Write-Host "  -DenyOnFail                 Quarantines files and strips access if validation fails." -ForegroundColor White
    Write-Host ""
    Exit
}

$firstItem = Get-Item -LiteralPath $SelectedPaths
$currentDirectory = $firstItem.DirectoryName

if ($SelectedPaths.Count -eq 1 -and $firstItem.Extension -eq ".manifest") {
    $manifestFullPath = $firstItem.FullName
    $baseName = $firstItem.BaseName
    if ($baseName -match "_multiple_files$") {
        $searchPrefix = $baseName -replace "_multiple_files$", ""
        $SelectedPaths = Get-ChildItem -Path $currentDirectory -File | Where-Object { $_.Name -like "$searchPrefix*" -and $_.Extension -ne ".manifest" } | ForEach-Object { $_.FullName }
    } else {
        $SelectedPaths = Get-ChildItem -Path $currentDirectory -File | Where-Object { $_.BaseName -eq $baseName -and $_.Extension -ne ".manifest" } | ForEach-Object { $_.FullName }
    }
} else {
    $firstFileNameWithoutExt = $firstItem.BaseName
    if ($SelectedPaths.Count -eq 1) { $manifestFullPath = Join-Path $currentDirectory "$firstFileNameWithoutExt.manifest" }
    else { $manifestFullPath = Join-Path $currentDirectory "${firstFileNameWithoutExt}_multiple_files.manifest" }
}

function Out-Log ($Message, $Color = "White") {
    if (-not $Silent) { Write-Host $Message -ForegroundColor $Color }
}

Out-Log "======================================================================" "Red"
Out-Log " SesamID:Forensics:Manifest for Windows v0.8                          " "Red"
Out-Log "======================================================================" "Red"

$hashesMatch = $true
$manifestData = @{}

if (Test-Path -LiteralPath $manifestFullPath) {
    Out-Log "[*] Manifest file detected. Initiating verification pass..." "Yellow"
    
    Get-Content -LiteralPath $manifestFullPath | Where-Object { $_ -match "\|" } | ForEach-Object {
        $parts = $_.Split("|").Trim()
        if ($parts.Count -eq 3) { $manifestData[$parts] = @{ Hash = $parts; Size = $parts } }
    }

    foreach ($path in $SelectedPaths) {
        $file = Get-Item -LiteralPath $path
        if ($file.Extension -eq ".manifest") { continue }
        
        if ($manifestData.ContainsKey($file.Name)) {
            $currentHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLower()
            $expectedHash = $manifestData[$file.Name].Hash.ToLower()

            if ($currentHash -eq $expectedHash) {
                Out-Log "[ OK ]   | $($file.Name)" "Green"
            } else {
                Out-Log "[FAILED] | $($file.Name) (HASH MISMATCH DETECTED!)" "Red"
                $hashesMatch = $false
                
                # EXECUTE DENY-ON-FAIL QUARANTINE
                if ($DenyOnFail) {
                    Out-Log "[!] DENY-ON-FAIL: Isolating compromised file asset: $($file.Name)" "Red"
                    $quarantinePath = $file.FullName + ".QUARANTINE"
                    # Strip write permissions cleanly using native Access Control Lists (ACL)
                    $acl = Get-Acl -Path $file.FullName
                    $acl.SetAccessRuleProtection($true, $false)
                    Set-Acl -Path $file.FullName -AclObject $acl
                    Move-Item -LiteralPath $file.FullName -Destination $quarantinePath -Force
                }
            }
        }
    }

    if ($hashesMatch -and $manifestData.Count -gt 0) {
        Out-Log "`n[+] VERIFICATION SUCCESSFUL: Evidence package matches signature perfectly." "Green"
        if (-not $Silent) { Start-Sleep -Seconds 5 }
        Exit
    } else {
        Out-Log "`n[!]  WARNING: Local folder signatures differ from the manifest file!" "Red"
        if ($DenyOnFail) { Out-Log "[!] Package isolation completed. Access revoked." "Red"; Exit }
        
        while ($true) {
            if ($AutoMode) { $choice = $DefaultAction.ToLower() }
            else {
                $choice = Read-Host "Overwrite manifest file? (y = Yes / n = No / [M] = View Manifest)"
                if ([string]::IsNullOrWhiteSpace($choice)) { $choice = $DefaultAction.ToLower() }
                $choice = $choice.ToLower().Trim()
            }

            if ($choice -eq "m") {
                if (-not $Silent) { Get-Content -LiteralPath $manifestFullPath }
                if ($AutoMode) { exit }
                continue
            }
            elseif ($choice -eq "n") { Exit }
            elseif ($choice -eq "y") { break }
        }
    }
}

# FRESH SEALING LOGIC (Runs if manifest missing or if Overwrite is confirmed)
$header = "# Automatically Generated by SesamID:Forensics:Manifest for Windows via Context Menu`r`n" +
          "# Layout Format: SHA256_HASH | FILE_SIZE_BYTES | FILE_NAME"
Set-Content -Path $manifestFullPath -Value $header -Encoding utf8

foreach ($path in $SelectedPaths) {
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $file = Get-Item -LiteralPath $path
        if ($file.Extension -eq ".manifest") { continue }
        $hashString = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLower()
        "$hashString | $($file.Length) | $($file.Name)" | Add-Content -Path $manifestFullPath
        Out-Log "[SEALED] | $($file.Name)" "Green"
    }
}
