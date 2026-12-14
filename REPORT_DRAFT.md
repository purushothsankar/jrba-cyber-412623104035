# Cybersecurity Analyst – JRBA Section 2 Report

## 1. Project Summary
This project analyses the synthetic Sembaruthi Pharmacy server logs, four reported emails and SSH/Nginx configuration. It implements log triage, six detection rules, phishing scoring, CVSS risk review and automated tests. Repository: `https://github.com/<GitHubUsername>/jrba-cyber-<RegisterNumber>` (replace with the real public repository URL).

## 2. Log Triage and Incident
The log parser identified 231 relevant authentication events: 162 failures, 64 accepted logins and 93 invalid-user attempts. The strongest finding is 41 failed SSH attempts from 203.0.113.45 followed by successful password logins to `backup` and `support`. The web log contains 6,294 requests from 313 IP addresses, including 738 client errors and 14 server errors. The first suspicious web activity from 203.0.113.77 includes repeated `/.env` requests and other probing patterns.

| IP | Internal or external | Interpretation | Recommended action |
|---|---|---|---|
| 203.0.113.45 | External | 41 SSH failures followed by successful password logins; confirmed brute force | Block at perimeter, investigate and retain evidence |
| 198.51.100.23 | External | 24 failures against different users over time; password spraying | Block or rate-limit and monitor account targeting |
| 198.51.100.9 | External | Repeated SSH password failures; confirmed brute force | Block and monitor |
| 10.20.0.31 | Internal | Office PC with 8 failures; likely staff password mistakes, not automatically an attack | Confirm with pharmacist/IT owner; monitor, do not blindly block |
| 198.51.100.110 | External | Four failures; low-volume background noise based on available evidence | Monitor; correlate with later activity |

A login after many failures is more serious because it shows that an authentication attempt succeeded, not merely that someone tried passwords. It may mean a password was guessed, reused or otherwise obtained, so the account and actions after login must be investigated. Incident details and timeline are in `INCIDENT_REPORT.md`.

## 3. Detections and ATT&CK Mapping
Six detections map behaviour to ATT&CK. SSH brute force maps to T1110.001 because one source repeatedly guesses passwords. Password spraying maps to T1110.003 because one source tries many account names. Login after brute force maps to T1078 because a valid account was used. New local account creation maps to T1136.001 because a local account can provide persistence. Website login stuffing maps to T1110.004 because reused credentials are tested against the login endpoint. Suspicious web paths map to T1190 because the requests probe a public-facing application.

| Threshold | TP | FP | FN | Precision | Recall |
|---:|---:|---:|---:|---:|---:|
| 3 | 2 | 16 | 0 | 0.11 | 1.00 |
| 5 | 2 | 1 | 0 | 0.67 | 1.00 |
| 10 | 2 | 0 | 0 | 1.00 | 1.00 |
| 20 | 1 | 0 | 1 | 1.00 | 0.50 |

I recommend threshold 10 for this dataset because it detects both confirmed brute-force IPs without the office-PC false positive. Threshold 5 also alerts on internal 10.20.0.31, which the scenario identifies as a pharmacist's office computer. Threshold 20 misses 198.51.100.9, whose attempts do not reach 20. A false positive is an employee repeatedly entering an old password. A blind spot is a distributed or very slow attack that stays below each IP's threshold. Credential stuffing produced 12 detected IPs with precision and recall of 1.00; successful logins came from 198.51.100.53 and 198.51.100.58. Sembaruthi should notify those customers through a trusted channel, force password resets, revoke sessions and review account activity.

## 4. Phishing and Risk Review
| Email | Verdict | Two strongest reasons |
|---|---|---|
| mail1.eml | Phishing (20) | SPF and DMARC fail; mismatched sender/reply/link domains and HTML attachment |
| mail2.eml | Clean (0) | Authentication passes; no scoring indicators found |
| mail3.eml | Suspicious (4) | SPF softfail; HTTP link and urgent wording |
| mail4.eml | Phishing (6) | Look-alike From domain; payment-related body and urgent wording |

Mail4 passes SPF, DKIM and DMARC because the sender controls and authenticated `sembaruthl.example`; these checks authenticate that look-alike domain, not that it is the real company. Mail1 is linked to the server incident because its bottom-most Received header identifies 203.0.113.45, the same source that performed the SSH brute force and successful logins. Staff should verify the full sender domain, avoid unexpected links/attachments, and report urgent payment or credential requests through a known contact method.

| Top risk | Score | Plain-English remediation |
|---|---:|---|
| APP-2 SQL text in `/product?id=` causes HTTP 500 | 9.8 Critical | Use parameterised database queries and validate IDs as numbers |
| SSH-2 password authentication enabled | 9.1 Critical | Disable SSH passwords and use managed keys |
| SSH-1 root login enabled | 8.1 High | Set `PermitRootLogin no` |
| WEB-1 Nginx directory listing enabled | 7.5 High | Turn `autoindex off` |
| WEB-3 no login rate limit | 6.5 Medium | Add rate limiting to `/api/login` |

For the SSH break-in specifically, the two most direct preventive configuration changes are disabling password authentication and restricting SSH access with an explicit `AllowUsers` list for approved administrators. Disabling root login is also important hardening. The application SQL weakness is critical but is not the demonstrated initial SSH entry path.

## 5. Bug Fix Summary
The hardest helper bug was CVSS Roundup: normal rounding does not implement the standard's always-up-to-one-decimal rule. I isolated it with boundary tests such as 4.02 and 7.51, corrected the calculation, and tested the complete suite. Add a screenshot of the actual successful GitHub Actions run here after pushing the repository.

## 6. Next Improvements
With one more day, I would add centralised alerting with a SIEM and test the Sigma rules against a lab dataset. I would also add account-owner enrichment and outbound-traffic evidence to determine whether archived configuration or customer data left the server.

## 7. AI Use Declaration
I used ChatGPT to explain concepts, review small code sections and suggest test cases. I ran the scripts against the supplied synthetic files and used pytest and the PDF's expected outputs to check results; I changed code where tests or evidence showed a mismatch.
