# Detection Engineering: Sigma & YARA Rules for Common Attack Techniques

## Overview
This project focuses on writing, testing, and translating custom threat detection rules for Linux environments. Using **Sigma** for log-based behavior detection and **YARA** for file-based malware/script detection, these rules map directly to common **MITRE ATT&CK** techniques covered in CEH and real-world SOC operations.

## Repository Structure
- `sigma-rules/` — Custom YAML detection rules for Linux authentication, syslog, and command logs.
- `yara-rules/` — Custom YARA signatures for detecting malicious scripts, webshells, and encoded payloads.
- `test-samples/` — Benign and simulated attack logs/scripts used to validate detection accuracy and prevent false positives.
- `screenshots/` — Visual proof of rule validation, YARA scans, and Splunk SPL conversions.

## MITRE ATT&CK Coverage

| Rule Name | Type | Technique | MITRE ID | Severity |
| :--- | :--- | :--- | :--- | :--- |
| `ssh_brute_force.yml` | Sigma | Brute Force: Password Guessing | T1110 | Medium |
| `cron_persistence.yml` | Sigma | Scheduled Task/Job: Cron | T1053.003 | Medium |
| `log_clearing.yml` | Sigma | Indicator Removal: Clear Linux System Logs | T1070.002 | High |
| `reverse_shell_exec.yml` | Sigma | Command and Scripting Interpreter: Unix Shell | T1059.004 | High |
| `bash_reverse_shell.yar` | YARA | Unix Shell Reverse Connection | T1059.004 | High |
| `php_webshell.yar` | YARA | Server Software Component: Web Shell | T1505.003 | High |
| `encoded_payload.yar` | YARA | Obfuscated Files or Information | T1027 | Medium |

## Testing & Validation
1. **Sigma Validation & Translation:** Tested log patterns against simulated Linux logs and converted rules into Splunk SPL queries using `sigma-cli` (`pySigma`).
2. **YARA Scanning:** Executed `yara` across mixed sample directories to verify true-positive detections while confirming zero false positives on clean administrative scripts (`clean_script.sh`).
