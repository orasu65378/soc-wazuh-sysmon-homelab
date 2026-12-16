# SOC Home Lab: Windows Attack Simulation & Wazuh Detection

I built this VMware home lab to simulate common Windows attack techniques, tune endpoint telemetry with **Sysmon** and **Wazuh**, and practice a **Tier 1 SOC** investigation and remediation workflow.

## Lab Architecture & Telemetry Flow
* **Attacker VM:** Kali Linux (`nmap`, `netexec`) targeting `10.100.102.13`
* **Monitored Endpoint:** Windows 10 (`DESKTOP-P6JK3A1` / `win-10-corp-pc`) running Wazuh Agent + Sysmon
* **SIEM Server:** Wazuh Manager & Dashboard (`10.100.102.12`)

`Kali Linux (Attack Simulation) ---> Windows 10 + Sysmon ---> Wazuh Agent ---> Wazuh SIEM Dashboard`

## Attack Scenarios & MITRE ATT&CK Mapping

| # | Scenario | MITRE ATT&CK | Key Telemetry / Event ID | Tools Used |
| :--- | :--- | :--- | :--- | :--- |
| 1 | SMB Enumeration & Brute Force | T1046, T1110 | Windows Security `4625` (`0xc000006a`) | `nmap`, `netexec` |
| 2 | Encoded PowerShell Execution | T1059.001 | Sysmon `Event ID 1` (Process Create) | `powershell.exe` |
| 3 | Scheduled Task Persistence | T1053.005 | Sysmon `Event ID 1` (`schtasks.exe`) | `schtasks.exe` |

---

## Scenario 1: SMB Enumeration & Brute Force Attempts
* **MITRE ATT&CK:** T1046 (Network Service Discovery) / T1110 (Brute Force)
* **Wazuh Search Query:** `wazuh.agent.name: "win-10-corp-pc" AND event.code: "4625"`
* **Activity:** Scanned `10.100.102.13` with `nmap -sV` to verify that port `445/tcp` (`microsoft-ds`) was exposed, then ran repeated failed login attempts against the local `administrator` account using `netexec`.

### Evidence
![Nmap Service Scan](screenshots/nmap-scan.png.png)
![NetExec Failed SMB Logons](screenshots/brute-force%20attacks.png.png)
![Wazuh Failed Logon Events](screenshots/attack-1.png.png)
![Wazuh Event 4625 Details](screenshots/attack-1-log.png.png)

### Tier 1 Triage
* Correlated `STATUS_LOGON_FAILURE` responses in Kali with Windows Security **Event ID 4625** (`authentication-failure`) in Wazuh.
* Checked `Document Details` and confirmed status code `0xc000006a` (bad password) targeting `administrator` on `win-10-corp-pc`.
* Reviewed surrounding logs to confirm no successful logon (**Event ID 4624**) followed the failed attempts.

### Remediation
* Restrict SMB (`445/tcp`) access to authorized internal subnets only via host and network firewalls.
* Enforce account lockout thresholds and strong password policies, and tune SIEM alerting for repeated `4625` events from a single source within a short window.

---

## Scenario 2: Obfuscated PowerShell Execution
* **MITRE ATT&CK:** T1059.001 (Command and Scripting Interpreter: PowerShell)
* **Wazuh Search Query:** `wazuh.agent.name: "win-10-corp-pc" AND event.dataset: "sysmon" AND event.code: "1"`
* **Activity:** Executed `powershell.exe` from `cmd.exe` under `admin-ior` using `-NoProfile -ExecutionPolicy Bypass -EncodedCommand` to launch `calc.exe` via Base64 encoding.

### Evidence
![Encoded PowerShell Execution](screenshots/attack-2.png.png)
![Wazuh Sysmon Process Details](screenshots/attack-2-log.png.png)

### Tier 1 Triage
* Decoded the Base64 payload to identify the underlying command (`start calc.exe`) and assess risk.
* Inspected **Sysmon Event ID 1** (`Process Create`) in Wazuh (`DESKTOP-P6JK3A1`) to verify process execution details, `IntegrityLevel` (`Medium`), and file hashes (`MD5` / `SHA256`).
* Cross-checked whether the execution matched scheduled admin activity or known tooling.

### Remediation
* Enable **PowerShell Script Block Logging** (Event ID 4104) and **Module Logging** alongside Sysmon.
* Alert on `powershell.exe` invocations containing `-EncodedCommand` or `-ExecutionPolicy Bypass` flags, and restrict PowerShell usage for standard user accounts where possible.

---

## Scenario 3: Persistence via Scheduled Task
* **MITRE ATT&CK:** T1053.005 (Scheduled Task/Job: Scheduled Task)
* **Wazuh Search Query:** `wazuh.agent.name: "win-10-corp-pc" AND process.name: "schtasks.exe"`
* **Activity:** Created a persistent task named `WindowsHealthCheck` from an elevated `cmd.exe` prompt (`schtasks /create /tn "WindowsHealthCheck" /tr "C:\Windows\System32\calc.exe" /sc onlogon /ru System`), verified detection in Wazuh, and removed the task (`schtasks /delete /tn "WindowsHealthCheck" /f`) to leave the host clean.

### Evidence
![Scheduled Task Creation](screenshots/attack-3-command.png.png)
![Wazuh Scheduled Task Process Details](screenshots/attack-3-log.png.png)

### Tier 1 Triage
* Inspected **Sysmon Event ID 1** in Wazuh to confirm the parent process (`C:\Windows\System32\cmd.exe`), executable (`C:\Windows\System32\schtasks.exe`), and full command-line arguments (`/create`, `/tn`, `/tr`, `/sc onlogon`, `/ru System`).
* Evaluated the task name (`WindowsHealthCheck`) for masquerading behavior and confirmed it was configured to run under `SYSTEM` privileges.
* Confirmed cleanup completion so no unauthorized persistence remained on the endpoint.

### Remediation
* Monitor `schtasks.exe` process creation events and Windows Security **Event ID 4698** (Scheduled Task Created), especially when `/ru System` or non-standard binary paths are used.
* Enforce least privilege to limit who can register tasks under `SYSTEM` and periodically audit scheduled tasks across endpoints.
