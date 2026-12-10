<#
.SYNOPSIS
    NemesIIS (CVE-2026-142748) host checker: audit, remediation guidance, and post-patch verification.

.DESCRIPTION
    Read-only. Sends no exploit traffic and changes nothing on the target.

    Phase 1 (-Mode Check, the default)
        Audits each host, prints a verdict with tailored patching and workaround
        guidance, and saves a baseline to -StatePath.

    Phase 2 (-Mode Verify)
        Re-audits the same hosts after remediation, compares against the baseline,
        and reports before -> after for every item.

    What is checked
      * IIS installed, W3SVC state, ASP.NET registered in IIS
      * File version of every System.Web.dll (Framework folders and GAC) against
        the fixed builds published for CVE-2026-142748
      * Pending reboot, and IIS worker processes started before the last update
      * Per-application httpRuntime targetFramework (legacy path handling is active
        when it is undeclared or below 4.6.2, which the published chain needs)
      * Optional (-Hunt): indicators of compromise in IIS logs and C:\Windows\Temp

    What is NOT checked
      * WAF or reverse-proxy rules in front of the server
      * Third-party products that bundle their own ASP.NET pipeline
      * Variants of the attack that do not use the published chain

    Fixed builds are taken from Tenable's FAQ of 2026-12-09. Microsoft's Security
    Update Guide entry for CVE-2026-142748 is authoritative; confirm there, in
    particular for .NET Framework 3.5, where the fixed revision depends on the
    Windows version and this script infers the servicing branch.

.PARAMETER Mode
    Check (default) or Verify.

.PARAMETER ComputerName
    Remote hosts to audit over WinRM (PowerShell remoting). Omit for the local host.

.PARAMETER Credential
    Credential for remote hosts.

.PARAMETER StatePath
    Baseline file written by Check and read by Verify. Default: .\NemesIIS-state.json

.PARAMETER Hunt
    Also look for exploitation indicators in IIS logs and the Windows Temp folder.

.PARAMETER LogDays
    How many days of IIS logs -Hunt reads. Default 7.

.PARAMETER Json
    Emit results as JSON instead of the console report.

.PARAMETER FromCollectedJson
    Evaluate raw data collected earlier (the "Raw" entries of a state file) instead
    of querying hosts. For offline review.

.EXAMPLE
    .\Test-NemesIIS.ps1
    Audit the local server and save a baseline.

.EXAMPLE
    .\Test-NemesIIS.ps1 -ComputerName web01,web02 -Hunt -LogDays 14
    Audit two servers over WinRM and hunt through two weeks of IIS logs.

.EXAMPLE
    .\Test-NemesIIS.ps1 -Mode Verify -ComputerName web01,web02
    After patching and restarting, confirm the fix and compare with the baseline.

.NOTES
    Run elevated, in Windows PowerShell 5.1 or later.
    Exit codes: 0 protected / not applicable, 1 vulnerable, 2 action still needed, 3 unknown.
#>
[CmdletBinding()]
param(
    [ValidateSet('Check', 'Verify')]
    [string]$Mode = 'Check',
    [string[]]$ComputerName,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$StatePath = '.\NemesIIS-state.json',
    [switch]$Hunt,
    [ValidateRange(1, 365)]
    [int]$LogDays = 7,
    [switch]$Json,
    [string]$FromCollectedJson
)

$ScriptVersion = '1.0.0'
$CveId = 'CVE-2026-142748'
$MsrcUrl = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'

# ---------------------------------------------------------------------------
# Collector: runs on the target host. Gathers facts only; no judgement here.
# ---------------------------------------------------------------------------
$Collector = {
    param([bool]$Hunt, [int]$LogDays)
    $ErrorActionPreference = 'SilentlyContinue'

    function Get-NumericFileVersion([string]$Path) {
        # The FileVersion string carries trailing text; build it from the numeric parts.
        $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
        '{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart
    }

    function Get-Attr($Node, [string]$Name, $Default) {
        # XML nodes without attributes surface as strings in PowerShell; guard for that.
        if ($Node -is [System.Xml.XmlElement] -and $Node.HasAttribute($Name)) { return $Node.GetAttribute($Name) }
        return $Default
    }

    $r = [ordered]@{}
    $r.ComputerName = $env:COMPUTERNAME
    $r.CollectedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
    $r.Elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)

    $os = Get-CimInstance Win32_OperatingSystem
    $r.OsCaption = [string]$os.Caption
    $r.OsBuild = [string]$os.BuildNumber
    $r.LastBootUtc = if ($os.LastBootUpTime) { $os.LastBootUpTime.ToUniversalTime().ToString('o') } else { $null }

    # --- .NET Framework -----------------------------------------------------
    $ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
    $r.NetFx4Release = if ($ndp) { [string]$ndp.Release } else { $null }
    $r.NetFx4Version = if ($ndp) { [string]$ndp.Version } else { $null }

    $win = $env:windir
    $candidates = @(
        "$win\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
        "$win\Microsoft.NET\Framework\v4.0.30319\System.Web.dll",
        "$win\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll",
        "$win\Microsoft.NET\Framework\v2.0.50727\System.Web.dll"
    )
    # GAC copies are the ones the runtime actually loads.
    $candidates += @(Get-ChildItem "$win\Microsoft.NET\assembly\GAC_64\System.Web", "$win\Microsoft.NET\assembly\GAC_32\System.Web",
            "$win\assembly\GAC_64\System.Web", "$win\assembly\GAC_32\System.Web" -Recurse -Filter 'System.Web.dll' |
            ForEach-Object { $_.FullName })
    $r.SystemWeb = @($candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique | ForEach-Object {
            [pscustomobject]@{ Path = $_; Version = (Get-NumericFileVersion $_) }
        })

    # --- IIS ----------------------------------------------------------------
    $inetStp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp'
    $r.IisInstalled = [bool]$inetStp
    $r.IisVersion = if ($inetStp) { '{0}.{1}' -f $inetStp.MajorVersion, $inetStp.MinorVersion } else { $null }
    $svc = Get-CimInstance Win32_Service -Filter "Name='W3SVC'"
    $r.W3svcState = if ($svc) { [string]$svc.State } else { 'NotInstalled' }
    $r.W3svcStartMode = if ($svc) { [string]$svc.StartMode } else { $null }

    $inetsrv = "$win\System32\inetsrv"
    if (Test-Path "$win\Sysnative\inetsrv") { $inetsrv = "$win\Sysnative\inetsrv" }   # 32-bit shell on 64-bit OS
    $ahc = "$inetsrv\config\applicationHost.config"
    $r.AppHostConfigReadable = $false
    $r.AspNetRegistered = $false
    $r.Applications = @()
    $logDirs = @()

    if (Test-Path -LiteralPath $ahc) {
        try {
            $raw = Get-Content -LiteralPath $ahc -Raw -ErrorAction Stop
            [xml]$x = $raw
            $r.AppHostConfigReadable = $true
            $r.AspNetRegistered = [bool]($raw -match 'aspnet_isapi\.dll|aspnet_filter\.dll|ManagedEngine')
            $sah = $x.configuration.'system.applicationHost'

            # Application pool runtime versions ("" = No Managed Code).
            $poolDefault = Get-Attr $sah.applicationPools.applicationPoolDefaults 'managedRuntimeVersion' 'v4.0'
            $pools = @{}
            foreach ($p in @($sah.applicationPools.add)) {
                if (-not $p) { continue }
                $pools[[string]$p.name] = Get-Attr $p 'managedRuntimeVersion' $poolDefault
            }
            $defaultPool = Get-Attr $sah.sites.applicationDefaults 'applicationPool' 'DefaultAppPool'
            $defLog = Get-Attr $sah.sites.siteDefaults.logFile 'directory' '%SystemDrive%\inetpub\logs\LogFiles'
            $logDirs += [Environment]::ExpandEnvironmentVariables($defLog)

            $apps = @()
            foreach ($site in @($sah.sites.site)) {
                if (-not $site) { continue }
                $bindings = (@($site.bindings.binding) | Where-Object { $_ } | ForEach-Object { '{0} {1}' -f $_.protocol, $_.bindingInformation }) -join '; '
                $siteLog = Get-Attr $site.logFile 'directory' $null
                if ($siteLog) { $logDirs += [Environment]::ExpandEnvironmentVariables($siteLog) }
                foreach ($app in @($site.application)) {
                    if (-not $app) { continue }
                    $vdir = @($app.virtualDirectory) | Where-Object { $_ -and $_.path -eq '/' } | Select-Object -First 1
                    $phys = if ($vdir) { [Environment]::ExpandEnvironmentVariables([string]$vdir.physicalPath) } else { $null }
                    $pool = Get-Attr $app 'applicationPool' $defaultPool
                    $poolRt = if ($pools.ContainsKey($pool)) { $pools[$pool] } else { $poolDefault }

                    $tf = $null; $switches = $null; $hasWc = $false; $parseError = $false
                    if ($phys) {
                        $wc = Join-Path $phys 'web.config'
                        if (Test-Path -LiteralPath $wc) {
                            $hasWc = $true
                            try {
                                [xml]$w = Get-Content -LiteralPath $wc -Raw -ErrorAction Stop
                                $n = $w.SelectSingleNode("//*[local-name()='httpRuntime']")
                                $tf = Get-Attr $n 'targetFramework' $null
                                $s = $w.SelectSingleNode("//*[local-name()='AppContextSwitchOverrides']")
                                $switches = Get-Attr $s 'value' $null
                            } catch { $parseError = $true }
                        }
                    }
                    $apps += [pscustomobject]@{
                        Site = [string]$site.name; AppPath = [string]$app.path; PhysicalPath = $phys
                        AppPool = $pool; PoolRuntime = $poolRt; Bindings = $bindings
                        HasWebConfig = $hasWc; TargetFramework = $tf; SwitchOverrides = $switches; WebConfigParseError = $parseError
                    }
                }
            }
            $r.Applications = @($apps)
        } catch { $r.AppHostConfigReadable = $false }
    }

    # --- Restart state ------------------------------------------------------
    $r.RebootPending = [bool]((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
        (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'))
    $hf = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1)
    $r.LatestHotfixId = if ($hf.Count) { [string]$hf[0].HotFixID } else { $null }
    $r.LatestHotfixDate = if ($hf.Count) { $hf[0].InstalledOn.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { $null }
    $r.WorkerProcesses = @(Get-Process w3wp | ForEach-Object {
            [pscustomobject]@{ Id = $_.Id; StartDate = if ($_.StartTime) { $_.StartTime.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { $null } }
        })

    # --- Optional hunt for exploitation indicators --------------------------
    $r.HuntRan = $Hunt
    if ($Hunt) {
        $r.TempDropFiles = @(Get-ChildItem "$win\Temp" -Filter 'o_*.txt' -File |
                Where-Object { $_.Name -match '^o_[a-z0-9]{6}\.txt$' } |
                ForEach-Object { '{0} (modified {1} UTC)' -f $_.FullName, $_.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm') })

        $patterns = [ordered]@{
            'Request for an .aspx file under WinSxS' = 'WinSxS.{0,200}\.aspx'
            'Three or more /.../ path segments'      = '(/\.\.\.){3,}'
            'Unicode right double quote in the URL'  = ('%E2%80%9D|%u201D|' + [char]0x201D)
            'Fetch of an o_xxxxxx.txt output file'   = '/o_[a-z0-9]{6}\.txt'
            'NEMESIIS marker string'                 = 'NEMESIIS-'
        }
        $since = (Get-Date).AddDays(-$LogDays)
        $logFiles = @($logDirs | Select-Object -Unique | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | ForEach-Object {
                Get-ChildItem -LiteralPath $_ -Recurse -Filter '*.log' -File | Where-Object { $_.LastWriteTime -ge $since }
            })
        $r.LogFilesScanned = $logFiles.Count
        $hits = @()
        if ($logFiles.Count) {
            foreach ($name in $patterns.Keys) {
                $m = @(Select-String -LiteralPath ($logFiles | ForEach-Object { $_.FullName }) -Pattern $patterns[$name])
                if ($m.Count) {
                    $hits += [pscustomobject]@{
                        Indicator = $name; Count = $m.Count
                        Samples = @($m | Select-Object -First 3 | ForEach-Object {
                                $line = $_.Line; if ($line.Length -gt 300) { $line = $line.Substring(0, 300) + '...' }
                                '{0}:{1}: {2}' -f (Split-Path $_.Path -Leaf), $_.LineNumber, $line
                            })
                    }
                }
            }
        }
        $r.LogHits = @($hits)
    }

    [pscustomobject]$r
}

# ---------------------------------------------------------------------------
# Evaluation: runs where the script was launched.
# ---------------------------------------------------------------------------
function Test-SystemWebBuild {
    param([string]$VersionString)
    $out = [ordered]@{ Line = $null; FixedBuild = $null; Status = 'Unknown'; Note = $null }
    $v = $null
    if (-not [version]::TryParse($VersionString, [ref]$v)) { $out.Note = 'Could not read the file version.'; return [pscustomobject]$out }

    if ($v.Major -eq 4) {
        if ($v.Minor -ge 8 -and $v.Build -ge 10000) { $out.Line = '.NET Framework 4.8.1 (Windows 11 26H2)'; $fixed = [version]'4.8.10011.0' }
        elseif ($v.Minor -ge 8 -and $v.Build -ge 9000) { $out.Line = '.NET Framework 4.8.1'; $fixed = [version]'4.8.9366.0' }
        elseif ($v.Minor -ge 8) { $out.Line = '.NET Framework 4.8'; $fixed = [version]'4.8.4813.0' }
        else {
            $out.Line = '.NET Framework 4.6.2 - 4.7.2'; $fixed = [version]'4.7.4152.0'
            if ($v -lt [version]'4.6.1586.0') {
                $out.Line = '.NET Framework below 4.6.2 (out of support)'
                $out.Note = 'No fix exists for this release. Upgrade to .NET Framework 4.8 or 4.8.1, then apply the December 2026 update.'
            }
        }
        $out.FixedBuild = $fixed.ToString()
        $out.Status = if ($v -ge $fixed) { 'Patched' } else { 'Vulnerable' }
    }
    elseif ($v.Major -eq 2 -and $v.Build -eq 50727) {
        # Fixed revision depends on the Windows version: 8990, 9077 or 9192. Infer the branch from the revision.
        $out.Line = '.NET Framework 3.5 (CLR 2.0)'
        $rev = $v.Revision
        $need = $null
        if ($rev -ge 9100) { $need = 9192 }
        elseif ($rev -ge 9000) { $need = 9077 }
        elseif ($rev -ge 8990) { $need = 8990 }
        if ($need) {
            $out.FixedBuild = "2.0.50727.$need"
            $out.Status = if ($rev -ge $need) { 'Patched' } else { 'Vulnerable' }
            $out.Note = 'Servicing branch inferred from the revision; confirm the fixed build for this Windows version in the MSRC entry.'
        } else {
            $out.FixedBuild = '2.0.50727.8990 / .9077 / .9192 (by Windows version)'
            $out.Status = 'Vulnerable'
        }
    }
    else { $out.Note = 'Unrecognised System.Web.dll version line.' }
    [pscustomobject]$out
}

function Test-LegacyTarget {
    param([string]$TargetFramework)
    # Legacy path handling is active when targetFramework is undeclared or below 4.6.2.
    if ([string]::IsNullOrWhiteSpace($TargetFramework)) { return $true }
    $v = $null
    if (-not [version]::TryParse($TargetFramework, [ref]$v)) { return $true }
    return ($v -lt [version]'4.6.2')
}

function Get-HostAssessment {
    param($Data)
    $findings = New-Object System.Collections.Generic.List[string]

    # System.Web.dll builds
    $dlls = @(foreach ($d in @($Data.SystemWeb)) {
            if (-not $d) { continue }
            $t = Test-SystemWebBuild $d.Version
            [pscustomobject]@{ Path = $d.Path; Version = $d.Version; Line = $t.Line; FixedBuild = $t.FixedBuild; Status = $t.Status; Note = $t.Note }
        })
    $anyVulnerable = [bool](@($dlls | Where-Object { $_.Status -eq 'Vulnerable' }).Count)
    $anyUnknown = [bool](@($dlls | Where-Object { $_.Status -eq 'Unknown' }).Count)

    # Applications and legacy path handling
    $apps = @(foreach ($a in @($Data.Applications)) {
            if (-not $a) { continue }
            $effective = $a.TargetFramework; $source = 'declared'
            if ([string]::IsNullOrWhiteSpace($effective)) {
                $root = @($Data.Applications | Where-Object { $_.Site -eq $a.Site -and $_.AppPath -eq '/' }) | Select-Object -First 1
                if ($a.AppPath -ne '/' -and $root -and -not [string]::IsNullOrWhiteSpace($root.TargetFramework)) {
                    $effective = $root.TargetFramework; $source = 'inherited from site root'
                } else { $effective = $null; $source = 'undeclared' }
            }
            $managed = -not [string]::IsNullOrEmpty([string]$a.PoolRuntime)
            [pscustomobject]@{
                Site = $a.Site; AppPath = $a.AppPath; PhysicalPath = $a.PhysicalPath; AppPool = $a.AppPool
                PoolRuntime = if ($managed) { $a.PoolRuntime } else { 'No Managed Code' }
                Bindings = $a.Bindings; TargetFramework = $effective; TargetSource = $source
                LegacyPathHandling = (Test-LegacyTarget $effective); Managed = $managed
                WebConfigParseError = [bool]$a.WebConfigParseError
            }
        })
    $managedApps = @($apps | Where-Object { $_.Managed })
    $legacyApps = @($managedApps | Where-Object { $_.LegacyPathHandling })
    $allTargetsModern = ($managedApps.Count -gt 0 -and $legacyApps.Count -eq 0)

    # Restart state
    $staleWorkers = @(); $sameDayWorkers = @()
    if ($Data.LatestHotfixDate) {
        foreach ($w in @($Data.WorkerProcesses)) {
            if (-not $w -or -not $w.StartDate) { continue }
            if ([string]$w.StartDate -lt [string]$Data.LatestHotfixDate) { $staleWorkers += $w.Id }
            elseif ([string]$w.StartDate -eq [string]$Data.LatestHotfixDate) { $sameDayWorkers += $w.Id }
        }
    }
    $restartNeeded = [bool]$Data.RebootPending -or ($staleWorkers.Count -gt 0)

    $iis = [bool]$Data.IisInstalled
    $aspnet = [bool]$Data.AspNetRegistered
    $iisOff = ($Data.W3svcState -ne 'Running' -and $Data.W3svcStartMode -eq 'Disabled')

    # Verdict
    if (-not $iis -and $dlls.Count -eq 0) { $verdict = 'NOT_APPLICABLE'; $code = 0 }
    elseif ($anyVulnerable) {
        if (-not $iis) { $verdict = 'UNPATCHED_NO_IIS'; $code = 2 }
        elseif ($iisOff) { $verdict = 'UNPATCHED_IIS_DISABLED'; $code = 2 }
        elseif (-not $aspnet -and $Data.AppHostConfigReadable) { $verdict = 'UNPATCHED_ASPNET_NOT_REGISTERED'; $code = 2 }
        elseif ($allTargetsModern) { $verdict = 'UNPATCHED_PARTIALLY_MITIGATED'; $code = 1 }
        else { $verdict = 'VULNERABLE'; $code = 1 }
    }
    elseif ($anyUnknown -or $dlls.Count -eq 0) { $verdict = 'UNKNOWN'; $code = 3 }
    elseif ($restartNeeded) { $verdict = 'PATCHED_RESTART_REQUIRED'; $code = 2 }
    else { $verdict = 'PROTECTED'; $code = 0 }

    # Findings
    if (-not $Data.Elevated) { $findings.Add('Not run elevated: some checks may be incomplete. Re-run as Administrator.') }
    if ($iis -and -not $Data.AppHostConfigReadable) { $findings.Add('applicationHost.config could not be read: site and ASP.NET registration checks were skipped.') }
    foreach ($d in $dlls) {
        if ($d.Status -eq 'Vulnerable') { $findings.Add(('{0} is {1}; fixed build is {2}.' -f $d.Path, $d.Version, $d.FixedBuild)) }
        if ($d.Note -and $d.Status -ne 'Patched') { $findings.Add($d.Note) }
    }
    if ($Data.RebootPending) { $findings.Add('A reboot is pending. The fix is not active until the server restarts.') }
    if ($staleWorkers.Count) { $findings.Add(('IIS worker process(es) {0} started before the latest update ({1}) and still run old code.' -f ($staleWorkers -join ', '), $Data.LatestHotfixId)) }
    if ($sameDayWorkers.Count -and -not $restartNeeded -and -not $anyVulnerable) {
        $findings.Add(('Worker process(es) {0} started on the same day as the latest update. If the server was not restarted afterwards, restart it.' -f ($sameDayWorkers -join ', ')))
    }
    if ($legacyApps.Count) { $findings.Add(('{0} of {1} managed application(s) use legacy path handling (targetFramework undeclared or below 4.6.2).' -f $legacyApps.Count, $managedApps.Count)) }
    foreach ($a in @($apps | Where-Object { $_.WebConfigParseError })) { $findings.Add(('web.config for {0}{1} could not be parsed; treated as legacy.' -f $a.Site, $a.AppPath)) }
    if ($Data.OsCaption -match 'Server 2012') { $findings.Add('Windows Server 2012 / 2012 R2 is reported vulnerable but is not in Microsoft''s advisory and is out of extended support. Isolate this server and plan migration.') }

    $huntHits = 0
    if ($Data.HuntRan) {
        $huntHits = @($Data.TempDropFiles).Count + @($Data.LogHits).Count
        if ($huntHits) { $findings.Add('POSSIBLE COMPROMISE: exploitation indicators were found. See the hunt section.') }
    }

    [pscustomobject]@{
        ComputerName = $Data.ComputerName; CollectedAtUtc = $Data.CollectedAtUtc; Os = ('{0} (build {1})' -f $Data.OsCaption, $Data.OsBuild)
        Verdict = $verdict; ExitCode = $code
        IisInstalled = $iis; IisVersion = $Data.IisVersion; W3svcState = $Data.W3svcState; W3svcStartMode = $Data.W3svcStartMode
        AspNetRegistered = $aspnet; NetFx4Version = $Data.NetFx4Version
        SystemWeb = $dlls; Applications = $apps
        RebootPending = [bool]$Data.RebootPending; RestartNeeded = $restartNeeded
        LatestHotfix = ('{0} ({1})' -f $Data.LatestHotfixId, $Data.LatestHotfixDate)
        HuntRan = [bool]$Data.HuntRan; HuntIndicators = $huntHits
        TempDropFiles = @($Data.TempDropFiles); LogHits = @($Data.LogHits); LogFilesScanned = $Data.LogFilesScanned
        Findings = @($findings)
    }
}

# ---------------------------------------------------------------------------
# Guidance
# ---------------------------------------------------------------------------
function Get-Guidance {
    param($A)
    $patch = @(
        "PATCH (the only fix)",
        "  1. Install the December 8, 2026 .NET Framework security update for this Windows and",
        "     .NET Framework combination. KB numbers: $MsrcUrl",
        "  2. Install the December 2026 cumulative update too (it fixes the separate http.sys",
        "     flaw CVE-2026-145705, which can leak the ASP.NET machine key).",
        "  3. Restart the whole server. Worker processes keep old code until they restart.",
        "  4. Re-run:  .\Test-NemesIIS.ps1 -Mode Verify"
    )
    $interim = @(
        "IF YOU CANNOT PATCH TODAY (these reduce risk; they do not fix the flaw)",
        "  a. Remove internet exposure: VPN or IP allowlist in front of the site.",
        "  b. Deploy your WAF vendor's NemesIIS rules (Azure WAF, Cloudflare and Akamai have them).",
        "  c. In each site's web.config set <httpRuntime targetFramework=`"4.8`" /> (4.6.2 or later).",
        "     This turns off legacy path handling, which the published chain needs. Test first:",
        "     some applications depend on legacy behaviour.",
        "  d. Do NOT rely on Switch.System.IO.UseLegacyPathHandling=false alone. Lab testing",
        "     found it has no effect on sites with no declared targetFramework.",
        "  e. If the server hosts no web applications, stop and disable IIS:",
        "       Stop-Service W3SVC,WAS -Force; Set-Service W3SVC -StartupType Disabled"
    )
    $hunt = @(
        "CHECK FOR COMPROMISE (this server was exposed while unpatched)",
        "  Re-run with -Hunt, and review: w3wp.exe spawning vbc.exe, cmd.exe or powershell.exe;",
        "  new local accounts, scheduled tasks and IIS modules; new files in web directories.",
        "  On any match: isolate before rebooting, preserve IIS logs and C:\Windows\Temp\o_*.txt,",
        "  rotate secrets readable by the app pool identity, and regenerate ASP.NET machine keys."
    )
    switch ($A.Verdict) {
        'VULNERABLE' { return @("ACTION REQUIRED NOW: this server is exploitable with a single unauthenticated request.", "") + $patch + "" + $interim + "" + $hunt }
        'UNPATCHED_PARTIALLY_MITIGATED' {
            return @("UNPATCHED. Every managed application declares targetFramework 4.6.2 or later, which blocks",
                "the published chain only. Default WinSxS pages and attack variants are not covered. Patch now.", "") + $patch + "" + $interim + "" + $hunt
        }
        'UNPATCHED_IIS_DISABLED' { return @("UNPATCHED, but IIS is stopped and disabled, so the flaw is not reachable over HTTP.", "Patch before IIS is ever re-enabled.", "") + $patch }
        'UNPATCHED_ASPNET_NOT_REGISTERED' { return @("UNPATCHED. IIS is installed but ASP.NET does not appear to be registered in it.", "Exposure is lower, not zero: patch so that enabling ASP.NET later does not open the hole.", "") + $patch }
        'UNPATCHED_NO_IIS' { return @("UNPATCHED .NET Framework. IIS is not installed, so the IIS attack path is absent.", "Patch anyway: other software can host the ASP.NET compilation pipeline.", "") + $patch }
        'PATCHED_RESTART_REQUIRED' {
            return @("PATCHED ON DISK, NOT YET ACTIVE.",
                "  1. Restart the whole server (not only IIS).",
                "  2. Re-run:  .\Test-NemesIIS.ps1 -Mode Verify", "") + $hunt
        }
        'PROTECTED' {
            return @("PROTECTED: every System.Web.dll is at or above its fixed build and no restart is pending.",
                "  * Confirm the December 2026 cumulative update is also installed (CVE-2026-145705).",
                "  * If this server was internet-facing and unpatched after December 8, run with -Hunt.",
                "  * Keep WAF rules in place and keep monitoring for several weeks.")
        }
        'NOT_APPLICABLE' { return @("NOT APPLICABLE: neither IIS nor ASP.NET (.NET Framework) was found on this host.") }
        default { return @("UNKNOWN: the patch state could not be determined. Run elevated, and compare the", "System.Web.dll versions below with the fixed builds at $MsrcUrl") }
    }
}

# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
function Write-HostReport {
    param($A, $Baseline)
    $colour = switch ($A.ExitCode) { 0 { 'Green' } 1 { 'Red' } 2 { 'Yellow' } default { 'Magenta' } }
    Write-Host ''
    Write-Host ('=' * 78)
    Write-Host (' {0}   {1}' -f $A.ComputerName, $A.Os)
    Write-Host ('=' * 78)
    Write-Host (' VERDICT: {0}' -f $A.Verdict) -ForegroundColor $colour
    if ($Baseline) {
        $bc = switch ($Baseline.ExitCode) { 0 { 'Green' } 1 { 'Red' } 2 { 'Yellow' } default { 'Magenta' } }
        Write-Host (' BEFORE : {0}  (checked {1})' -f $Baseline.Verdict, $Baseline.CollectedAtUtc) -ForegroundColor $bc
    }
    Write-Host ''
    $iisText = 'not installed'
    if ($A.IisInstalled) { $iisText = 'v' + $A.IisVersion }
    Write-Host (' IIS: {0}   W3SVC: {1}/{2}   ASP.NET registered: {3}   .NET 4.x: {4}' -f $iisText, $A.W3svcState, $A.W3svcStartMode, $A.AspNetRegistered, $A.NetFx4Version)
    Write-Host (' Latest update: {0}   Reboot pending: {1}' -f $A.LatestHotfix, $A.RebootPending)

    Write-Host ''
    Write-Host ' System.Web.dll'
    foreach ($d in @($A.SystemWeb)) {
        $c = switch ($d.Status) { 'Patched' { 'Green' } 'Vulnerable' { 'Red' } default { 'Magenta' } }
        $before = ''
        if ($Baseline) {
            $b = @($Baseline.SystemWeb | Where-Object { $_.Path -eq $d.Path }) | Select-Object -First 1
            if ($b -and $b.Version -ne $d.Version) { $before = '   (was {0})' -f $b.Version }
        }
        Write-Host ('   [{0,-10}] {1}  needs >= {2}{3}' -f $d.Status, $d.Version, $d.FixedBuild, $before) -ForegroundColor $c
        Write-Host ('                {0}' -f $d.Path) -ForegroundColor DarkGray
    }
    if (-not @($A.SystemWeb).Count) { Write-Host '   none found' }

    if (@($A.Applications).Count) {
        Write-Host ''
        Write-Host ' IIS applications'
        foreach ($a in @($A.Applications)) {
            if (-not $a.Managed) { $state = 'no managed code'; $c = 'DarkGray' }
            elseif ($a.LegacyPathHandling) { $state = 'LEGACY path handling'; $c = 'Yellow' }
            else { $state = 'modern path handling'; $c = 'Green' }
            $tf = if ($a.TargetFramework) { $a.TargetFramework } else { 'undeclared' }
            Write-Host ('   {0}{1}  targetFramework={2} ({3})  -> {4}' -f $a.Site, $a.AppPath, $tf, $a.TargetSource, $state) -ForegroundColor $c
            Write-Host ('                pool={0} [{1}]  bindings: {2}' -f $a.AppPool, $a.PoolRuntime, $a.Bindings) -ForegroundColor DarkGray
        }
    }

    if (@($A.Findings).Count) {
        Write-Host ''
        Write-Host ' Findings'
        foreach ($f in @($A.Findings)) { Write-Host ('   - {0}' -f $f) }
    }

    if ($A.HuntRan) {
        Write-Host ''
        Write-Host (' Hunt ({0} IIS log file(s) read)' -f $A.LogFilesScanned)
        if (-not $A.HuntIndicators) { Write-Host '   No indicators found. This does not prove the server is clean.' -ForegroundColor Green }
        foreach ($t in @($A.TempDropFiles)) { if ($t) { Write-Host ('   [TEMP FILE] {0}' -f $t) -ForegroundColor Red } }
        foreach ($h in @($A.LogHits)) {
            if (-not $h) { continue }
            Write-Host ('   [IIS LOG] {0}: {1} hit(s)' -f $h.Indicator, $h.Count) -ForegroundColor Red
            foreach ($s in @($h.Samples)) { Write-Host ('        {0}' -f $s) -ForegroundColor DarkGray }
        }
    }

    Write-Host ''
    Write-Host ' Guidance' -ForegroundColor Cyan
    foreach ($line in (Get-Guidance $A)) { Write-Host ('   {0}' -f $line) }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
$rawData = @()
if ($FromCollectedJson) {
    $loaded = Get-Content -LiteralPath $FromCollectedJson -Raw | ConvertFrom-Json
    if ($loaded.PSObject.Properties.Name -contains 'Raw') { $loaded = $loaded.Raw }   # a state file was passed
    $rawData = @($loaded | ForEach-Object { $_ })
}
elseif ($ComputerName) {
    foreach ($c in $ComputerName) {
        $icm = @{ ComputerName = $c; ScriptBlock = $Collector; ArgumentList = @([bool]$Hunt, $LogDays); ErrorAction = 'Stop' }
        if ($Credential) { $icm.Credential = $Credential }
        try { $rawData += Invoke-Command @icm }
        catch { Write-Warning ('{0}: could not collect ({1})' -f $c, $_.Exception.Message) }
    }
}
else {
    $rawData = @(& $Collector ([bool]$Hunt) $LogDays)
}

$assessments = @($rawData | Where-Object { $_ } | ForEach-Object { Get-HostAssessment $_ })

$baseline = @{}
if ($Mode -eq 'Verify') {
    if (Test-Path -LiteralPath $StatePath) {
        $state = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
        foreach ($h in @($state.Hosts)) { if ($h) { $baseline[[string]$h.ComputerName] = $h } }
    } else {
        Write-Warning ('No baseline at {0}. Run -Mode Check first to get a before/after comparison.' -f $StatePath)
    }
}

if ($Json) {
    $assessments | ConvertTo-Json -Depth 8
}
else {
    Write-Host ('NemesIIS ({0}) checker v{1}  -  mode: {2}' -f $CveId, $ScriptVersion, $Mode) -ForegroundColor Cyan
    foreach ($a in $assessments) {
        $before = $baseline[[string]$a.ComputerName]
        Write-HostReport -A $a -Baseline $before
    }

    Write-Host ''
    Write-Host ('=' * 78)
    Write-Host (' SUMMARY ({0})' -f $Mode)
    Write-Host ('=' * 78)
    foreach ($a in $assessments) {
        $colour = switch ($a.ExitCode) { 0 { 'Green' } 1 { 'Red' } 2 { 'Yellow' } default { 'Magenta' } }
        $b = $baseline[[string]$a.ComputerName]
        if ($b) { Write-Host (' {0,-20} {1}  ->  {2}' -f $a.ComputerName, $b.Verdict, $a.Verdict) -ForegroundColor $colour }
        else { Write-Host (' {0,-20} {1}' -f $a.ComputerName, $a.Verdict) -ForegroundColor $colour }
    }
    if ($Mode -eq 'Verify' -and $assessments.Count) {
        $open = @($assessments | Where-Object { $_.ExitCode -ne 0 })
        Write-Host ''
        if ($open.Count) { Write-Host (' {0} of {1} host(s) still need action.' -f $open.Count, $assessments.Count) -ForegroundColor Yellow }
        else { Write-Host (' All {0} host(s) verified as protected.' -f $assessments.Count) -ForegroundColor Green }
    }
}

# Save state: Check writes the baseline; Verify writes alongside it and keeps the baseline.
if (-not $FromCollectedJson -and $assessments.Count) {
    $outPath = $StatePath
    if ($Mode -eq 'Verify') { $outPath = [System.IO.Path]::ChangeExtension($StatePath, '.verify.json') }
    try {
        [pscustomobject]@{
            Tool = 'Test-NemesIIS.ps1'; Version = $ScriptVersion; Cve = $CveId; Mode = $Mode
            GeneratedAtUtc = (Get-Date).ToUniversalTime().ToString('o')
            Hosts = $assessments; Raw = $rawData
        } | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $outPath -Encoding UTF8
        if (-not $Json) { Write-Host (' Results saved to {0}' -f $outPath) -ForegroundColor DarkGray }
    } catch { Write-Warning ('Could not write {0}: {1}' -f $outPath, $_.Exception.Message) }
}

$exit = 0
if ($assessments.Count) { $exit = ($assessments | Measure-Object -Property ExitCode -Maximum).Maximum }
elseif (-not $FromCollectedJson) { $exit = 3 }
exit [int]$exit
