# The Unwinnable Game — Lab Notes, Remediation & SOC Monitoring

A defensive security write-up and monitoring guide based on TryHackMe's **The Unwinnable Game** (*Cypher Creek Ransom Portal*) scenario. It focuses on trust boundaries, vulnerability patterns, hardening recommendations, and Tier 1 SOC detection concepts.

---

## Overview

The scenario models a multi-component web and host environment where score/vault checks, a recovery endpoint, deterministic credential derivation, and a privileged maintenance runner interact across user contexts. Understanding how each layer validates state and enforces boundaries is central to both remediation and detection.

---

## Key Vulnerability Themes

* **Client/API Trust & Signing Boundaries**
  * Relying on client-submitted values signed with a static or predictable secret rather than server-authoritative state weakens integrity checks.
* **Unsanitized Command Execution**
  * Passing user-controlled parameters into shell or command execution paths allows unintended commands to run under the service account context.
* **Deterministic Credential Derivation**
  * Deriving account secrets from predictable host attributes and static strings reduces credential unpredictability once local logic is exposed.
* **Privileged Runner Trust & Ownership Checks**
  * Background or maintenance routines that execute scripts from user-accessible directories based on basic ownership checks create privilege escalation risk if the target account is compromised.

---

## Remediation & Hardening

* **Enforce Server-Side State & Secret Hygiene:** Validate critical state server-side, store signing secrets outside source code (such as environment variables or a secrets manager), and rotate exposed credentials.
* **Eliminate Shell Interpolation:** Avoid shell string concatenation; use strict input allowlisting and parameterized process execution (`shell=False` / argument arrays).
* **Use Random Credentials & Least Privilege:** Replace deterministic key/password derivation with strong random secrets or restricted keys, and enforce least privilege across service and operator accounts.
* **Lock Down Maintenance Paths:** Restrict privileged maintenance directories to root-owned paths with strict permissions (`0700` or `0750`), validate file targets safely, and audit privileged runner behavior.

---

## SOC Detection & Monitoring Checklist

### 1. Web & Recovery Endpoint Activity
* Monitor requests to vault/score and recovery endpoints for anomalous parameters, repeated validation failures, or unexpected input patterns.
* Correlate application errors or non-zero script exits with follow-up requests from the same source.

### 2. Service & User Context Transitions
* Watch for unexpected child processes (shells, interpreters, or file/network utilities) spawned under service accounts.
* Monitor authentication and privilege-switch logs (`auth.log` / `auditd`) for account transitions and immediate command activity.

### 3. Maintenance Directory & Privileged Execution
* Track file creation, writes, permission changes, and executions in maintenance directories monitored by privileged runners.
* Alert on privileged processes running scripts from non-root/operator-owned paths or accessing sensitive host files, and verify cleanup of temporary artifacts after investigation.

---

## Example Detection Rules (`auditd` & SIEM)

### `auditd` Rules
```text
# Monitor shell/interpreter execution under a service UID (replace <SERVICE_UID> with target UID)
-a always,exit -F arch=b64 -S execve -F uid=<SERVICE_UID> -F path=/bin/sh -k service_cmd_exec
-a always,exit -F arch=b64 -S execve -F uid=<SERVICE_UID> -F path=/bin/bash -k service_cmd_exec

# Monitor user-switching binaries
-a always,exit -F arch=b64 -S execve -F path=/bin/su -k user_switch_exec

# Monitor file writes and permission changes in the maintenance directory
-w /home/operator/maintenance -p wa -k maint_dir_watch
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F dir=/home/operator/maintenance -F perm=wa -k maint_dir_watch# TheUnwinnableGame
