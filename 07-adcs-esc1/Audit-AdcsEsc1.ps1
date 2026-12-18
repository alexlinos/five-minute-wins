<#
.SYNOPSIS
    5-Min Win #07: Spot a Dangerous AD CS Template (ESC1)
    Audits published AD CS certificate templates via native ADSI LDAP (zero extra modules)
    for templates combining:
      1. Subject Name set to Supply in the request (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT, 0x1)
      2. Client Authentication / PKINIT / Smart Card Logon / Any Purpose / Empty EKU
      3. No CA certificate manager approval (CT_FLAG_PEND_ALL_REQUESTS, 0x2) and msPKI-RA-Signature = 0

.NOTES
    Then check the Security tab of any flagged template in certtmpl.msc for broad Enroll rights
    (Domain Users, Authenticated Users, or Domain Computers).

    Remediation (certtmpl.msc / certsrv.msc):
      - Preferred: Subject Name tab -> Build from this Active Directory information.
      - If custom SAN is required (e.g. SCEP/NDES): Issuance Requirements tab -> check CA certificate manager approval,
        AND Security tab -> remove Domain Users / Authenticated Users Enroll rights.
      - Unused template: certsrv.msc -> Certificate Templates -> Delete (unpublishes from CA).

    References:
      - Locksmith (Jake Hildreth): https://github.com/jakehildreth/Locksmith
      - Spencer Alessi AD CS hardening guides: https://spenceralessi.com
      - Microsoft KB5014754 (Strong Certificate Mapping & SAN URI SID tag)
#>

$configNC = ([ADSI]"LDAP://RootDSE").configurationNamingContext
$caSearch = [ADSI]"LDAP://CN=Enrollment Services,CN=Public Key Services,CN=Services,$configNC"
$published = @{}
foreach ($ca in $caSearch.Children) {
  foreach ($t in @($ca.Properties["certificateTemplates"])) { $published[[string]$t] = $true }
}

$authEKUs = @(
  "1.3.6.1.5.5.7.3.2",      # Client Authentication
  "1.3.6.1.5.2.3.4",        # PKINIT Client Authentication
  "1.3.6.1.4.1.311.20.2.2", # Smart Card Logon
  "2.5.29.37.0"             # Any Purpose
)

$tplContainer = [ADSI]"LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
foreach ($tpl in $tplContainer.Children) {
  $name = [string]($tpl.Properties["cn"] | Select-Object -First 1)
  if (-not $published.ContainsKey($name)) { continue }
  $nameFlag = [int]($tpl.Properties["msPKI-Certificate-Name-Flag"] | Select-Object -First 1)
  $enrFlag  = [int]($tpl.Properties["msPKI-Enrollment-Flag"] | Select-Object -First 1)
  $raSig    = [int]($tpl.Properties["msPKI-RA-Signature"] | Select-Object -First 1)
  $ekus     = @($tpl.Properties["pKIExtendedKeyUsage"] | ForEach-Object { [string]$_ })

  $suppliesSub = ($nameFlag -band 0x1) -ne 0
  $mgrApproval = ($enrFlag  -band 0x2) -ne 0
  $hasAuthEku  = ($ekus.Count -eq 0) -or (@($ekus | Where-Object { $authEKUs -contains $_ }).Count -gt 0)

  if ($suppliesSub -and -not $mgrApproval -and ($raSig -eq 0) -and $hasAuthEku) {
    [PSCustomObject]@{
      Template        = $name
      SuppliesSubject = $suppliesSub
      ManagerApproval = $mgrApproval
      AuthorizedSigs  = $raSig
      EKUs            = if ($ekus.Count -eq 0) { "[SubCA/Empty]" } else { $ekus -join ", " }
    }
  }
}
