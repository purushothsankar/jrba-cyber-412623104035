# Demo video outline (maximum 3 minutes)

Use your own screen recording. Do not claim results you have not run yourself.

- 0:00–0:20 – Introduce the fictional Sembaruthi Pharmacy scenario and the defensive/offline scope.
- 0:20–0:45 – Run `python triage.py`; show the two successful logins after repeated failures and the timeline CSV.
- 0:45–1:10 – Run `python detections.py`; show six rule types, ATT&CK IDs and threshold comparison.
- 1:10–1:35 – Run `python phishing.py`; explain why mail4 is phishing despite SPF/DKIM/DMARC passing.
- 1:35–2:00 – Run `python vulnreview.py`; show the highest risks and recommended fixes.
- 2:00–2:25 – Run `python -m pytest -v`; show your passing tests and GitHub Actions result.
- 2:25–3:00 – Explain to the fictional managing director what happened and the two most urgent fixes: disable SSH password authentication and restrict SSH access to approved users; also remediate the SQL injection finding.
