@echo off
rem GPO computer startup script: installs Sysmon, or updates its config if already installed.
rem Sysmon64.exe and sysmonconfig.xml (SwiftOnSecurity) live in \\<domain>\NETLOGON\Sysmon
set SRC=\\homelab.internal\NETLOGON\Sysmon
sc query Sysmon64 >nul 2>&1
if %errorlevel% neq 0 (
  "%SRC%\Sysmon64.exe" -accepteula -i "%SRC%\sysmonconfig.xml"
) else (
  "%SRC%\Sysmon64.exe" -c "%SRC%\sysmonconfig.xml"
)
