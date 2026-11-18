# Windows logging

Set up once on DC01 with the GPO **"Lab - Security Logging"**, linked to `homelab.internal`.

| Setting | Where in the GPO | Why |
| --- | --- | --- |
| Startup script `install-sysmon.cmd` | Computer → Policies → Windows Settings → Scripts → Startup | Installs or updates Sysmon (SwiftOnSecurity config) from `NETLOGON` |
| Advanced Audit Policy (12 subcategories) | Computer → Policies → Windows Settings → Security Settings → Advanced Audit Policy Configuration | Logon, process, account and policy events |
| Force audit policy subcategory settings | Security Options | Stops the legacy categories from overriding the advanced policy |
| Include command line in process creation events | Administrative Templates → System → Audit Process Creation | Event 4688 shows the full command |
| PowerShell module logging and script block logging | Administrative Templates → Windows Components → Windows PowerShell | Captures what scripts actually run |
| Always wait for the network at computer startup and logon | Administrative Templates → System → Logon | The startup script can reach `NETLOGON` on Windows 11 |

Files:

- [`install-sysmon.cmd`](install-sysmon.cmd): the startup script.
- [`agent.conf`](agent.conf): Wazuh centralized config that makes agents read the Sysmon and PowerShell channels.
- Sysmon config: [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config).
