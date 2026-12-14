# JRBA Section 2 – Cybersecurity Analyst

Defensive, offline analysis of the synthetic Sembaruthi Pharmacy evidence pack. This project parses authentication and web logs, detects suspicious behaviour, analyses reported phishing emails, reviews SSH/Nginx settings using CVSS v3.1, and tests helper functions.

## Requirements
- Python 3.10–3.13
- Git and a GitHub account
- pytest (`pip install -r requirements.txt`)

All evidence is synthetic. Do not use these scripts to scan, probe or access systems without written permission. Run commands from this repository's top-level folder.

## Setup (Windows PowerShell)
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Run the five required commands
| Command | Purpose | Output |
|---|---|---|
| `python triage.py` | Parse logs, summarise and build incident timeline | `out/timeline.csv` |
| `python detections.py` | Run six detections and compare thresholds | `out/alerts.csv` |
| `python phishing.py` | Score four emails and extract phishing IOCs | `out/iocs.csv` |
| `python vulnreview.py` | Audit SSH/Nginx settings and calculate CVSS | `out/risk_register.csv` |
| `python -m pytest -v` | Run automated tests | Test results in terminal |

## Repository structure
- `data/`: original starter logs, emails and ground truth (keep unchanged)
- `config/`: original SSH and Nginx configurations (keep unchanged)
- `triage.py`, `detections.py`, `phishing.py`, `vulnreview.py`: assessment tasks
- `sec_utils.py`: six corrected helper functions
- `rules/`: six Sigma-style detection rule descriptions
- `tests/`: automated tests
- `INCIDENT_REPORT.md`, `BUGS.md`, `REPORT_DRAFT.md`: supporting documentation
- `.github/workflows/tests.yml`: GitHub Actions test workflow

## Expected high-level results
The supplied data should produce 231 parsed authentication events (162 failed, 64 accepted, 93 invalid-user tries), 6,294 web requests, 19 detection alerts, four email verdicts (phishing, clean, suspicious, phishing), and 12 configuration/application risk findings. The scripts print the detailed checks-yourself output from the assessment.

## Important interpretation
A successful login after repeated failures is stronger evidence than failures alone. A passing SPF/DKIM/DMARC result authenticates the sending domain; it does not prove that the domain itself is trustworthy. Validate every alert and recommendation with the source evidence.

## Before submission
1. Replace placeholders in `REPORT_DRAFT.md` with your actual GitHub URL and evidence.
2. Create your own AI Usage Log as a Google Sheet and record the exact prompts you personally use, plus how you verify each answer. Do not invent verification results.
3. Add a screenshot/link for your own green GitHub Actions run.
4. Create the Google Drive folder and demo video required by your college, then submit the official form.
5. Do not commit `.venv/`, `__pycache__/`, `.pytest_cache/` or `out/`.
