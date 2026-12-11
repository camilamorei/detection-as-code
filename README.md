# Detection-as-Code

A collection of Sigma rules I write to detect attacks in Windows, Active Directory and Linux logs.

## Goal

Put into practice what I learned in the TryHackMe SOC modules by turning attacks into real detections that can be converted to Splunk and Elastic queries.

## Coverage

| Tactic | Technique | ATT&CK ID | Rule |
| --- | --- | --- | --- |
| Credential Access | Kerberoasting (RC4) | T1558.003 | [rule](rules/windows/credential_access/win_kerberoasting_rc4.yml) |
| Credential Access | AS-REP Roasting | T1558.004 | [rule](rules/windows/credential_access/win_asrep_roasting.yml) |
| Credential Access | DCSync | T1003.006 | [rule](rules/windows/credential_access/win_dcsync.yml) |
| Lateral Movement | PsExec | T1021.002 | [rule](rules/windows/lateral_movement/win_psexec_service_install.yml) |
| Lateral Movement | WMI | T1047 | [rule](rules/windows/lateral_movement/win_wmi_remote_execution.yml) |
| Lateral Movement | Pass-the-Hash | T1550.002 | [rule](rules/windows/lateral_movement/win_pass_the_hash.yml) |
| Execution | PowerShell | T1059.001 | [rule](rules/windows/execution/win_powershell_encoded_command.yml) |
| Persistence | Scheduled Task | T1053.005 | [rule](rules/windows/persistence/win_scheduled_task_creation.yml) |
| Execution | Reverse Shell (Linux) | T1059.004 | [rule](rules/linux/execution/lnx_reverse_shell.yml) |
| Persistence | SSH authorized_keys (Linux) | T1098.004 | [rule](rules/linux/persistence/lnx_ssh_authorized_keys.yml) |

## Validating and converting

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

sigma check rules/
sigma convert -t splunk --without-pipeline rules/windows/lateral_movement/win_wmi_remote_execution.yml
```

## Status

Planned coverage complete across Active Directory credentials, lateral movement, Windows execution and persistence, and Linux threats. Rules are refined as I learn more.
