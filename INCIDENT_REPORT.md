# Incident Report – Sembaruthi Pharmacy

## Summary
On 18 November 2026, an external address repeatedly attempted SSH passwords and then successfully logged in as `backup`. The same address later authenticated as the unexpected `support` account. The evidence shows unauthorised access and suspicious access to server configuration; it does not prove that customer prescription or payment data was taken.

## Timeline

| Time (IST) | Evidence | Assessment |
|---|---|---|
| 17 Nov 22:14:02–22:14:54 | 14 requests for `/.env` from 203.0.113.77 | Web discovery attempt |
| 18 Nov 02:10:03–02:17:23 | 41 failed SSH attempts from 203.0.113.45 | Password guessing |
| 18 Nov 02:19:07 | Password accepted for `backup` from 203.0.113.45 | Compromised login |
| 18 Nov 02:21:40 | `backup` used sudo to create `support`; useradd confirms account | Persistence / unauthorised account |
| 18 Nov 02:22:05–02:24:10 | Password changed and web configuration archived | Privileged activity; possible collection of configuration |
| 18 Nov 02:47:30 | Password accepted for `support` from 203.0.113.45 | Further unauthorised access |
| 18 Nov 10:05:12 | `arul` restarted Nginx using sudo | Not part of the attack: this is the legitimate administrator's service restart in the supplied evidence |

## Impact
The attacker gained password-based access to `backup`, obtained sudo capability sufficient to create a local account and change its password, and ran a command to archive web configuration. The logs do not establish whether the archive was exfiltrated or whether customer records were accessed. Treat customer data exposure as unconfirmed and investigate backups, application records and outbound traffic before making a notification decision.

## Containment
Within the first hour, isolate the server from public access while preserving a forensic copy; disable `support` and the compromised `backup` credentials; revoke active sessions and SSH keys; restrict SSH to a trusted management network; block the confirmed source address at the perimeter; and preserve authentication, web, email and system audit logs. Notify the incident lead and pharmacy management.

## Eradication and recovery
Rebuild or verify the host from a trusted image, remove unauthorised accounts and persistence, rotate all credentials and secrets accessible to `backup`, patch the web application, and restore verified data. Re-enable service only after hardening SSH, reviewing Nginx and testing monitoring alerts.

## Lessons learned
Disable SSH password authentication, prohibit root login, restrict allowed SSH users, reduce authentication attempts, and add rate limiting to `/api/login`. Monitor new local accounts, repeated failures followed by success, suspicious web paths and configuration archives. Train staff to report look-alike domains and suspicious attachments.
