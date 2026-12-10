# Read-only local patch check for CVE-2026-142748 on Windows Server 2016-2025.
# Compare this output with the current Microsoft advisory before closing a ticket.
[CmdletBinding()]
param([switch]$Json)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-Net4Family {
    param([int]$Release)
    if ($Release -ge 533320) { return '4.8.1' }
    if ($Release -ge 528040) { return '4.8' }
    if ($Release -ge 394802) { return '4.6.2-4.7.2' }
    return 'outside-advisory-table'
}

function Get-FixedBuild {
    param([string]$OsBuild, [string]$Component)
    $fixed = @{
        '14393' = @{ '3.5' = '2.0.50727.8990'; '4.6.2-4.7.2' = '4.7.4152.0'; '4.8' = '4.8.4813.0' }
        '17763' = @{ '3.5' = '2.0.50727.9077'; '4.6.2-4.7.2' = '4.7.4152.0'; '4.8' = '4.8.4813.0' }
        '20348' = @{ '3.5' = '2.0.50727.9192'; '4.8' = '4.8.4813.0'; '4.8.1' = '4.8.9366.0' }
        '26100' = @{ '3.5' = '2.0.50727.9192'; '4.8.1' = '4.8.9366.0' }
    }
    if ($fixed.ContainsKey($OsBuild) -and $fixed[$OsBuild].ContainsKey($Component)) {
        return $fixed[$OsBuild][$Component]
    }
    return $null
}

function Get-DllResult {
    param([string]$Component, [string]$Architecture, [string]$Path, [string]$Fixed)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return [pscustomobject]@{ Component = $Component; Architecture = $Architecture; Path = $Path; Installed = $null; ParsedVersion = $null; FirstFixed = $Fixed; Status = 'NOT_FOUND' }
    }
    $installed = (Get-Item -LiteralPath $Path).VersionInfo.FileVersion
    $numericVersion = if ($installed -match '^\d+\.\d+\.\d+\.\d+') { $Matches[0] } else { $null }
    $status = 'MANUAL_REVIEW'
    if ($Fixed -and $numericVersion) {
        try {
            if ([version]$numericVersion -lt [version]$Fixed) { $status = 'BELOW_FIXED_BUILD' }
            else { $status = 'AT_OR_ABOVE_FIXED_BUILD' }
        } catch {
            $status = 'MANUAL_REVIEW'
        }
    }
    return [pscustomobject]@{ Component = $Component; Architecture = $Architecture; Path = $Path; Installed = $installed; ParsedVersion = $numericVersion; FirstFixed = $Fixed; Status = $status }
}

$os = Get-CimInstance Win32_OperatingSystem
$build = [string]$os.BuildNumber
$serverBuilds = @('14393', '17763', '20348', '26100')
$supportedServer = ($os.ProductType -ne 1) -and ($build -in $serverBuilds)

$iis = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
$iisState = if ($iis) { [string]$iis.Status } else { 'NOT_INSTALLED' }

$release = $null
try { $release = [int](Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release) } catch {}
$family = if ($null -ne $release) { Get-Net4Family -Release $release } else { 'NOT_DETECTED' }

$net35 = $false
try { $net35 = (Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -Name Install) -eq 1 } catch {}

$architectures = @('Framework')
if ([Environment]::Is64BitOperatingSystem) { $architectures += 'Framework64' }
$components = @()
foreach ($architecture in $architectures) {
    if ($net35) {
        $fixed35 = if ($supportedServer) { Get-FixedBuild -OsBuild $build -Component '3.5' } else { $null }
        $path35 = Join-Path $env:WINDIR "Microsoft.NET\$architecture\v2.0.50727\System.Web.dll"
        $components += Get-DllResult -Component '3.5' -Architecture $architecture -Path $path35 -Fixed $fixed35
    }
    if ($null -ne $release) {
        $fixed4 = if ($supportedServer) { Get-FixedBuild -OsBuild $build -Component $family } else { $null }
        $path4 = Join-Path $env:WINDIR "Microsoft.NET\$architecture\v4.0.30319\System.Web.dll"
        $components += Get-DllResult -Component $family -Architecture $architecture -Path $path4 -Fixed $fixed4
    }
}

$pendingReboot = (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')

$statuses = @($components | ForEach-Object { $_.Status })
$verdict = if (-not $supportedServer) { 'UNASSESSED_OS' }
    elseif ($statuses -contains 'BELOW_FIXED_BUILD') { 'PATCH_REQUIRED' }
    elseif ($components.Count -eq 0) { 'NO_FRAMEWORK_COMPONENT_DETECTED' }
    elseif ($statuses -contains 'MANUAL_REVIEW' -or $statuses -contains 'NOT_FOUND') { 'MANUAL_REVIEW' }
    elseif ($pendingReboot) { 'RESTART_PENDING' }
    else { 'FIXED_BUILD_PRESENT' }

$report = [pscustomobject]@{
    CVE = 'CVE-2026-142748'
    Computer = $env:COMPUTERNAME
    OperatingSystem = $os.Caption
    OsBuild = $build
    IisService = $iisState
    Net35Installed = $net35
    Net4Release = $release
    Net4Family = $family
    PendingReboot = $pendingReboot
    Components = $components
    Verdict = $verdict
    Note = 'Local patch evidence only. Confirm IIS/ASP.NET exposure, restart state, and the current MSRC advisory.'
}

if ($Json) {
    $report | ConvertTo-Json -Depth 5
} else {
    Write-Output "$($report.CVE)  $($report.Computer)  $($report.OperatingSystem) (build $build)"
    Write-Output "IIS: $iisState  .NET v4 release: $release ($family)  .NET 3.5 installed: $net35"
    $components | Format-Table Component, Architecture, Installed, FirstFixed, Status -AutoSize | Out-String | Write-Output
    Write-Output "Verdict: $verdict"
    Write-Output $report.Note
}
