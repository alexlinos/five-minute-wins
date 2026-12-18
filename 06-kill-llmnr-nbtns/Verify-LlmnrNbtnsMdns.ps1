<#
.SYNOPSIS
    5-Min Win #06: Kill LLMNR, NBT-NS & mDNS via GPO
    Verifies LLMNR, NetBT NodeType (P-node), mDNS, and DHCP NetBIOS status on a pilot host
    after running gpupdate /force and rebooting.

.NOTES
    1. Disable LLMNR (Native ADMX GPO):
       gpmc.msc -> Computer Configuration -> Policies -> Administrative Templates -> Network -> DNS Client
       -> Turn off multicast name resolution = Enabled
       Registry: HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast (REG_DWORD) = 0

    2. Stop NBT-NS broadcasts host-wide (GPO Preferences -> Registry, requires reboot):
       HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\NodeType (REG_DWORD) = 2 (P-node)

    3. Disable mDNS (GPO Preferences -> Registry, requires reboot or Dnscache restart):
       HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\EnableMDNS (REG_DWORD) = 0

    4. Disable NetBIOS over TCP/IP for DHCP clients (dhcpmgmt.msc):
       Scope/Server Options -> Configure Options -> Advanced -> Vendor class: Microsoft Options
       -> 001 Microsoft Disable Netbios Option = 0x2
#>

[PSCustomObject]@{
  EnableMulticast = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name EnableMulticast -ErrorAction SilentlyContinue).EnableMulticast
  NetBTNodeType   = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters" -Name NodeType -ErrorAction SilentlyContinue).NodeType
  EnableMDNS      = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" -Name EnableMDNS -ErrorAction SilentlyContinue).EnableMDNS
} | Format-List

ipconfig /all | Select-String "Node Type|NetBIOS over Tcpip"
