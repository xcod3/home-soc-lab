# Phase 4: Windows logging by GPO

## Goal

Give Wazuh real endpoint telemetry (process creation with command lines, Sysmon, PowerShell), configured once on the domain controller rather than by hand on each machine.

## What I did

One GPO, **"Lab - Security Logging"**, linked to the domain:

- **Sysmon** installed or updated by a startup script from `NETLOGON`, using the SwiftOnSecurity configuration ([script](../detections/windows-logging/install-sysmon.cmd)).
- **Advanced audit policy:** 12 subcategories, with "force audit policy subcategory settings" turned on so they override the legacy categories.
- **Command line in process creation events** (event 4688).
- **PowerShell** module logging and script block logging.
- **"Always wait for the network at computer startup and logon"**, so the startup script can reach `NETLOGON`.

On the Wazuh side, the centralized `agent.conf` for the default group makes every Windows agent read the Sysmon and PowerShell channels ([agent.conf](../detections/windows-logging/agent.conf)).

## Checking it

- `gpresult /r` on each workstation shows the GPO applied.
- `Get-Service Sysmon64` shows it running.
- In Wazuh, event 4688 with full command lines arrives as rule 67027.

## What broke

| Symptom | Cause | Fix |
| --- | --- | --- |
| Sysmon never installed | Typos in the script: `%SRC\` and `%SRC5` instead of `%SRC%` | Fixed the variable |
| Sysmon installed on DC01 but not on the Windows 11 machines | Startup scripts ran before the network was up | Turned on "Always wait for the network at computer startup and logon" |
| `cmd1 && cmd2` failed in PowerShell | Windows PowerShell 5.1 has no `&&` | Use `;`, or separate lines |
