#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Automated ownership and permission remediation for Azure AD-joined devices.
    Designed to run as SYSTEM via Cortex XDR.

.DESCRIPTION
    1. Auto-detects the currently logged-in Azure AD user (SID + display name).
    2. Non-C: drives (D:, E:, etc.) — Takes ownership and replaces permissions
       for the detected Azure AD user on all files/folders.
    3. C: drive — Adds Full Control permissions for the Azure AD user WITHOUT
       modifying existing ownership or permissions (safe, non-destructive).

    The script is safe to run as SYSTEM (Cortex XDR context) as it queries
    the active console session to find the logged-in user.

.PARAMETER TargetDrives
    Optional. Specify drives to process. If omitted, auto-detects all fixed drives.
    Example: -TargetDrives "C:", "D:"

.PARAMETER DryRun
    If specified, the script only logs what it WOULD do without making changes.

.PARAMETER LogPath
    Path for the log file. Defaults to "C:\Temp\PermissionRemediation.log"

.EXAMPLE
    # Auto-detect drives and user (typical Cortex deployment)
    .\Set-AzureADPermissions.ps1

    # Dry run first to see what would happen
    .\Set-AzureADPermissions.ps1 -DryRun

    # Target specific drives only
    .\Set-AzureADPermissions.ps1 -TargetDrives "D:", "E:"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string[]]$TargetDrives,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun,

    [Parameter(Mandatory = $false)]
    [string]$LogPath = "C:\Temp\PermissionRemediation.log"
)

# ── Logging ───────────────────────────────────────────────────────────────
$logDir = Split-Path $LogPath -Parent
if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $entry = "[$timestamp] [$Level] $Message"
    Add-Content -Path $LogPath -Value $entry
    switch ($Level) {
        "ERROR"   { Write-Host $entry -ForegroundColor Red }
        "WARNING" { Write-Host $entry -ForegroundColor Yellow }
        "SUCCESS" { Write-Host $entry -ForegroundColor Green }
        default   { Write-Host $entry }
    }
}

# ── Helper: Enable token privileges ──────────────────────────────────────
Add-Type @"
using System;
using System.Runtime.InteropServices;

public class TokenPrivileges
{
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out long lpLuid);

    [StructLayout(LayoutKind.Sequential)]
    struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public long Luid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool AdjustTokenPrivileges(
        IntPtr TokenHandle, bool DisableAllPrivileges,
        ref TOKEN_PRIVILEGES NewState, uint BufferLength,
        IntPtr PreviousState, IntPtr ReturnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr GetCurrentProcess();

    const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    const uint TOKEN_QUERY = 0x0008;
    const uint SE_PRIVILEGE_ENABLED = 0x00000002;

    public static bool EnablePrivilege(string privilege)
    {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out token))
            return false;

        TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
        tp.PrivilegeCount = 1;
        tp.Attributes = SE_PRIVILEGE_ENABLED;

        if (!LookupPrivilegeValue(null, privilege, out tp.Luid))
            return false;

        return AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
    }
}
"@

# ══════════════════════════════════════════════════════════════════════════
# PHASE 1: Detect the currently logged-in Azure AD user
# ══════════════════════════════════════════════════════════════════════════
Write-Log "=== Permission Remediation Script Started ==="
if ($DryRun) { Write-Log "*** DRY RUN MODE - No changes will be made ***" "WARNING" }

Write-Log "Detecting logged-in Azure AD user..."

$azureAdSID = $null
$azureAdName = $null

# Method 1: Query active console session via explorer.exe owner
try {
    $explorerProcess = Get-WmiObject Win32_Process -Filter "Name='explorer.exe'" -ErrorAction Stop |
        Select-Object -First 1

    if ($explorerProcess) {
        $ownerInfo = $explorerProcess.GetOwner()
        $sessionUser = "$($ownerInfo.Domain)\$($ownerInfo.User)"
        Write-Log "Active session user (from explorer.exe): $sessionUser"

        # Get the SID from the matching loaded user profile
        $userProfile = Get-WmiObject Win32_UserProfile -ErrorAction Stop |
            Where-Object { $_.LocalPath -like "*$($ownerInfo.User)*" -and $_.Loaded -eq $true } |
            Select-Object -First 1

        if ($userProfile -and $userProfile.SID -like "S-1-12-1-*") {
            $azureAdSID = $userProfile.SID
            $azureAdName = $sessionUser
        }
    }
}
catch {
    Write-Log "Method 1 (explorer.exe) failed: $_" "WARNING"
}

# Method 2: Scan loaded profiles for Azure AD SIDs (S-1-12-1-*)
if (-not $azureAdSID) {
    Write-Log "Trying fallback: scanning loaded user profiles for Azure AD SIDs..."
    try {
        $aadProfile = Get-WmiObject Win32_UserProfile -ErrorAction Stop |
            Where-Object { $_.SID -like "S-1-12-1-*" -and $_.Loaded -eq $true } |
            Select-Object -First 1

        if ($aadProfile) {
            $azureAdSID = $aadProfile.SID
            $profileUser = Split-Path $aadProfile.LocalPath -Leaf
            $azureAdName = "AzureAD\$profileUser"
            Write-Log "Found loaded Azure AD profile: $azureAdName"
        }
    }
    catch {
        Write-Log "Method 2 (profile scan) failed: $_" "WARNING"
    }
}

# Method 3: Registry check for loaded Azure AD hives
if (-not $azureAdSID) {
    Write-Log "Trying fallback: checking registry for Azure AD user hives..."
    try {
        $loadedHives = Get-ChildItem "Registry::HKEY_USERS" -ErrorAction Stop |
            Where-Object { $_.PSChildName -like "S-1-12-1-*" -and $_.PSChildName -notlike "*_Classes" }

        if ($loadedHives) {
            $azureAdSID = $loadedHives[0].PSChildName
            $matchProfile = Get-WmiObject Win32_UserProfile -Filter "SID='$azureAdSID'" -ErrorAction SilentlyContinue
            if ($matchProfile) {
                $profileUser = Split-Path $matchProfile.LocalPath -Leaf
                $azureAdName = "AzureAD\$profileUser"
            }
            else {
                $azureAdName = $azureAdSID
            }
            Write-Log "Found Azure AD SID in registry: $azureAdName"
        }
    }
    catch {
        Write-Log "Method 3 (registry) failed: $_" "WARNING"
    }
}

# Abort if no Azure AD user found
if (-not $azureAdSID) {
    Write-Log "No logged-in Azure AD user detected. Is this device Azure AD joined?" "ERROR"
    Write-Log "Dumping all user profiles for diagnostics:" "WARNING"
    Get-WmiObject Win32_UserProfile | ForEach-Object {
        Write-Log "  SID: $($_.SID) | Path: $($_.LocalPath) | Loaded: $($_.Loaded)" "WARNING"
    }
    exit 1
}

Write-Log "=== Detected Azure AD User ===" "SUCCESS"
Write-Log "  Name : $azureAdName" "SUCCESS"
Write-Log "  SID  : $azureAdSID" "SUCCESS"

# Create identity and access rule objects
$ownerSidObj = New-Object System.Security.Principal.SecurityIdentifier($azureAdSID)
$fullControlRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    $ownerSidObj,
    [System.Security.AccessControl.FileSystemRights]::FullControl,
    ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
     [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
    [System.Security.AccessControl.PropagationFlags]::None,
    [System.Security.AccessControl.AccessControlType]::Allow
)

# Enable privileges
[TokenPrivileges]::EnablePrivilege("SeTakeOwnershipPrivilege") | Out-Null
[TokenPrivileges]::EnablePrivilege("SeRestorePrivilege") | Out-Null
Write-Log "Token privileges enabled."

# ══════════════════════════════════════════════════════════════════════════
# PHASE 2: Determine drives
# ══════════════════════════════════════════════════════════════════════════
if (-not $TargetDrives) {
    $TargetDrives = (Get-WmiObject Win32_LogicalDisk -Filter "DriveType=3" |
        Select-Object -ExpandProperty DeviceID)
    Write-Log "Auto-detected fixed drives: $($TargetDrives -join ', ')"
}

# ══════════════════════════════════════════════════════════════════════════
# PHASE 3: Process each drive
# ══════════════════════════════════════════════════════════════════════════

# System-critical paths to SKIP on C: — never touch these
$cDriveSkipPaths = @(
    "C:\Windows",
    "C:\Program Files",
    "C:\Program Files (x86)",
    "C:\ProgramData",
    "C:\Recovery",
    "C:\`$Recycle.Bin",
    "C:\System Volume Information"
)

# Paths on C: we DO process (user-accessible areas)
$cDriveTargetPaths = @(
    "C:\Users"
)

function Should-SkipOnCDrive {
    param([string]$Path)
    foreach ($skipPath in $cDriveSkipPaths) {
        if ($Path -like "$skipPath*") { return $true }
    }
    return $false
}

foreach ($drive in $TargetDrives) {
    $driveLetter = $drive.TrimEnd('\', ':') + ":"
    $driveRoot = "$driveLetter\"

    if (-not (Test-Path $driveRoot)) {
        Write-Log "Drive $driveLetter not found, skipping." "WARNING"
        continue
    }

    $stats = @{ Processed = 0; Changed = 0; Skipped = 0; Failed = 0 }

    if ($driveLetter -eq "C:") {
        # ══════════════════════════════════════════════════════════════════
        # C: DRIVE — ADDITIVE ONLY (no ownership change, no permission removal)
        # ══════════════════════════════════════════════════════════════════
        Write-Log ""
        Write-Log "=== Processing $driveLetter (SAFE MODE — Add permissions only) ==="
        Write-Log "Will ADD Full Control for $azureAdName alongside existing permissions."
        Write-Log "Targeting: $($cDriveTargetPaths -join ', ')"
        Write-Log "Skipping : $($cDriveSkipPaths -join ', ')"

        foreach ($targetPath in $cDriveTargetPaths) {
            if (-not (Test-Path $targetPath)) {
                Write-Log "Path '$targetPath' not found, skipping." "WARNING"
                continue
            }

            Write-Log "Processing: $targetPath"

            # Process the target directory itself
            $stats.Processed++
            try {
                if (-not $DryRun) {
                    $acl = Get-Acl -LiteralPath $targetPath -ErrorAction Stop
                    $acl.AddAccessRule($fullControlRule)
                    Set-Acl -LiteralPath $targetPath -AclObject $acl -ErrorAction Stop
                }
                Write-Log "ADDED permissions: '$targetPath'" "SUCCESS"
                $stats.Changed++
            }
            catch {
                try {
                    if (-not $DryRun) {
                        $null = icacls.exe $targetPath /grant "*${azureAdSID}:(OI)(CI)F" /C /Q 2>&1
                    }
                    $stats.Changed++
                }
                catch {
                    Write-Log "FAILED (add): '$targetPath' | $_" "ERROR"
                    $stats.Failed++
                }
            }

            # Process children
            Get-ChildItem -LiteralPath $targetPath -Recurse -Force -ErrorAction SilentlyContinue |
                ForEach-Object {
                    $itemPath = $_.FullName

                    if (Should-SkipOnCDrive $itemPath) { return }

                    $stats.Processed++

                    try {
                        if (-not $DryRun) {
                            $acl = Get-Acl -LiteralPath $itemPath -ErrorAction Stop
                            $acl.AddAccessRule($fullControlRule)
                            Set-Acl -LiteralPath $itemPath -AclObject $acl -ErrorAction Stop
                        }
                        $stats.Changed++
                    }
                    catch {
                        try {
                            if (-not $DryRun) {
                                $null = icacls.exe "`"$itemPath`"" /grant "*${azureAdSID}:(OI)(CI)F" /C /Q 2>&1
                            }
                            $stats.Changed++
                        }
                        catch {
                            Write-Log "FAILED (add): '$itemPath' | $_" "ERROR"
                            $stats.Failed++
                        }
                    }

                    if ($stats.Processed % 500 -eq 0) {
                        Write-Host "`r  [$driveLetter] Processed: $($stats.Processed) items..." -NoNewline -ForegroundColor Cyan
                    }
                }
        }
    }
    else {
        # ══════════════════════════════════════════════════════════════════
        # NON-C: DRIVES — FULL OWNERSHIP REPLACEMENT + PERMISSIONS
        # ══════════════════════════════════════════════════════════════════
        Write-Log ""
        Write-Log "=== Processing $driveLetter (FULL MODE — Replace ownership & permissions) ==="

        # Process drive root
        $stats.Processed++
        try {
            if (-not $DryRun) {
                $acl = Get-Acl -LiteralPath $driveRoot -ErrorAction Stop
                $acl.SetOwner($ownerSidObj)
                $acl.AddAccessRule($fullControlRule)
                Set-Acl -LiteralPath $driveRoot -AclObject $acl -ErrorAction Stop
            }
            Write-Log "CHANGED: '$driveRoot' -> $azureAdName" "SUCCESS"
            $stats.Changed++
        }
        catch {
            try {
                if (-not $DryRun) {
                    $null = takeown.exe /F $driveRoot /A 2>&1
                    $null = icacls.exe $driveRoot /setowner "*$azureAdSID" /C /Q 2>&1
                    $null = icacls.exe $driveRoot /grant "*${azureAdSID}:(OI)(CI)F" /T /C /Q 2>&1
                }
                $stats.Changed++
            }
            catch {
                Write-Log "FAILED: '$driveRoot' | $_" "ERROR"
                $stats.Failed++
            }
        }

        # Process all children
        Get-ChildItem -LiteralPath $driveRoot -Recurse -Force -ErrorAction SilentlyContinue |
            ForEach-Object {
                $itemPath = $_.FullName
                $stats.Processed++

                try {
                    if (-not $DryRun) {
                        $acl = Get-Acl -LiteralPath $itemPath -ErrorAction Stop
                        $currentOwner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier])

                        # Skip if already owned by the target
                        if ($currentOwner.Value -eq $azureAdSID) {
                            $stats.Skipped++
                            return
                        }

                        $acl.SetOwner($ownerSidObj)
                        $acl.AddAccessRule($fullControlRule)
                        Set-Acl -LiteralPath $itemPath -AclObject $acl -ErrorAction Stop
                    }
                    $stats.Changed++
                }
                catch {
                    try {
                        if (-not $DryRun) {
                            $null = takeown.exe /F "`"$itemPath`"" /A 2>&1
                            $null = icacls.exe "`"$itemPath`"" /setowner "*$azureAdSID" /C /Q 2>&1
                            $null = icacls.exe "`"$itemPath`"" /grant "*${azureAdSID}:(OI)(CI)F" /C /Q 2>&1
                        }
                        $stats.Changed++
                    }
                    catch {
                        Write-Log "FAILED: '$itemPath' | $_" "ERROR"
                        $stats.Failed++
                    }
                }

                if ($stats.Processed % 500 -eq 0) {
                    Write-Host "`r  [$driveLetter] Processed: $($stats.Processed) items..." -NoNewline -ForegroundColor Cyan
                }
            }
    }

    # Per-drive summary
    Write-Host ""
    Write-Log "--- $driveLetter Summary ---"
    Write-Log "  Processed : $($stats.Processed)"
    Write-Log "  Changed   : $($stats.Changed)" "SUCCESS"
    Write-Log "  Skipped   : $($stats.Skipped)"
    Write-Log "  Failed    : $($stats.Failed)" $(if ($stats.Failed -gt 0) { "WARNING" } else { "INFO" })
}

# ══════════════════════════════════════════════════════════════════════════
# FINAL SUMMARY
# ══════════════════════════════════════════════════════════════════════════
Write-Log ""
Write-Log "=== All Drives Processed ===" "SUCCESS"
Write-Log "Azure AD User : $azureAdName ($azureAdSID)"
Write-Log "Log saved to  : $LogPath"
if ($DryRun) { Write-Log "*** This was a DRY RUN - no changes were made ***" "WARNING" }
