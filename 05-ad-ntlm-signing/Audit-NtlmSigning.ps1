<#
.SYNOPSIS
    5-Min Win #05: Audit NTLM Signing Before May 2027 (KB5135557)
    Finds clients not sending the 0x10 NTLMSSP_NEGOTIATE_SIGN bit in
    Microsoft-Windows-NTLM/Operational Events 4022 and 4023.

.NOTES
    Source: Microsoft Support KB5135557 (Windows Server 2019+ with Oct/Nov 2026+ updates)
    Deep dive: Jerry Devore, Active Directory Hardening Series Part 8 (Disabling NTLM)
    Registry enforcement once 4023 is clean (no native ADMX GPO, no reboot required):
      HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0 -> ServerRequireNtlmSign (REG_DWORD) = 1
#>

Get-WinEvent -LogName "Microsoft-Windows-NTLM/Operational" -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -in @(4022, 4023) } |
  ForEach-Object {
    $flags   = if ($_.Message -match "Negotiated Flags:\s+(0x[0-9A-Fa-f]+)") { $Matches[1] } else { "?" }
    $flagVal = if ($flags -ne "?") { [long]$flags } else { 0L }
    if (-not ($flagVal -band 0x10)) {
      [PSCustomObject]@{
        Time       = $_.TimeCreated
        Id         = $_.Id
        ClientIP   = if ($_.Message -match "Client IP:\s+(\S+)") { $Matches[1] } else { "-" }
        ClientHost = if ($_.Message -match "Client Machine:\s+(\S+)") { $Matches[1] } else { "-" }
        User       = if ($_.Message -match "Username:\s+(\S+)") { $Matches[1] } else { "-" }
        Flags      = $flags
        KeyStatus  = if ($_.Message -match "Session Key Status:\s+(\S+)") { $Matches[1] } else { "-" }
        Process    = if ($_.Message -match "Process Name:\s+(.+)") { $Matches[1].Trim() } else { "-" }
      }
    }
  } | Sort-Object ClientIP -Unique | Format-Table -AutoSize
