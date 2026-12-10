# Example: block outbound traffic to the lab C2 address with Windows Firewall.
# Run in an elevated PowerShell prompt. Review before use.
New-NetFirewallRule -DisplayName "Block APT-2026-09 C2 217.182.138.150" `
  -Direction Outbound -RemoteAddress 217.182.138.150 -Action Block -Profile Any
Get-NetFirewallRule -DisplayName "Block APT-2026-09 C2*" | Format-Table DisplayName, Enabled, Action
