# Cloud IAM Forensics Framework (Cyber Forensic)

## Local analysis workflow

Use a virtual environment and synthetic event logs. From the project root run `python -m pip install -r requirements.txt`, then `python app.py`. Open [localhost:5000](http://127.0.0.1:5000/). Use the local interface to start analysis. Check [analysis status](http://127.0.0.1:5000/api/status) before opening the dashboard.

```mermaid
flowchart LR
    A[Flask upload or analysis request] --> B[Background processing in app.py]
    B --> C[Log normalization]
    C --> D[Policy and graph analysis]
    C --> E[Anomaly detection]
    D --> F[Dashboard and reports]
    E --> F
```

The included logs and example API strings are fixtures. Keep real logs, credentials, generated evidence and reports outside version control. Review [app.py](app.py) for the route handlers and [modules](modules) for the processing steps.

A practical forensic analysis framework for cloud IAM activity.  
This project ingests AWS, Azure, and GCP logs, normalizes security events, detects suspicious behavior, correlates threats, and presents actionable results through an interactive dashboard and downloadable reports.

## Key Capabilities

- Multi-format log ingestion (`.json`, `.jsonl`, `.csv`) from cloud IAM sources.
- Automated normalization and enrichment of raw identity events.
- Suspicious login pattern detection (brute force, unusual login times, IP anomalies).
- Permission change tracking with privilege escalation flagging.
- User risk profiling with weighted risk scoring and severity tiers.
- Threat correlation and anomaly detection for investigation support.
- Evidence integrity verification using SHA-256 hashing and ledger tracking.
- SOC-style dashboard with analytics views and report export options (JSON/PDF).

## Project Structure

```text
cloud-iam-forensics/
|-- app.py
|-- config.py
|-- requirements.txt
|-- modules/
|   |-- log_collector.py
|   |-- log_normalizer.py
|   |-- risk_engine.py
|   |-- policy_analyzer.py
|   |-- anomaly_detection.py
|   |-- threat_correlation.py
|   |-- graph_analysis.py
|   |-- login_analyzer.py
|   |-- permission_tracker.py
|   |-- user_risk_profiler.py
|   |-- hash_integrity.py
|   `-- ...
|-- templates/
|-- static/
|-- data/
|-- outputs/
`-- README.md
```

## Tech Stack

- **Backend:** Python, Flask
- **Data Processing:** Pandas
- **Visualization:** Plotly
- **Reporting:** JSON + ReportLab (PDF)
- **Security Controls:** SHA-256 evidence integrity checks

## Quick Start

### 1) Clone

```bash
git clone https://github.com/YeshwanthRajSelvaraj/cloud-iam-forensics-framework-cyberforensic.git
cd cloud-iam-forensics-framework-cyberforensic
```

### 2) Create and activate virtual environment

```bash
python -m venv .venv
```

On Windows PowerShell:

```bash
.venv\Scripts\Activate.ps1
```

On macOS/Linux:

```bash
source .venv/bin/activate
```

### 3) Install dependencies

```bash
pip install -r requirements.txt
```

### 4) Run the application

```bash
python app.py
```

Open in browser:

`http://127.0.0.1:5000`

## Input Data

Place input log files in the expected logs input location used by the app.  
Supported formats:

- `.json`
- `.jsonl`
- `.csv`

The dashboard upload flow also supports these formats and triggers re-analysis.

## Output Artifacts

- Dashboard analytics and investigation views.
- Machine-readable JSON reports in `outputs/`.
- Downloadable PDF report snapshots.
- Evidence ledger and integrity verification details.

## Forensic Use Cases

- Detect brute-force authentication attempts.
- Surface unusual login behavior by hour and source IP.
- Track IAM policy/role changes across timelines.
- Highlight privilege escalation risks.
- Prioritize users by risk level for incident response.
- Preserve evidentiary trust with hash-based integrity checks.

## Security and Governance Notes

- Treat uploaded logs as sensitive evidence.
- Restrict access to report and evidence directories.
- Keep dependencies updated and pinned appropriately for production.
- Integrate with centralized SIEM/SOAR pipelines for enterprise workflows.

## Roadmap

- Add authentication and role-based access control to the dashboard.
- Support streaming ingestion from cloud-native audit APIs.
- Expand ATT&CK technique mapping coverage.
- Add automated unit/integration test suite and CI checks.

## License

This project is intended for educational and security research use.  
Add your preferred open-source license file (for example, MIT) before public distribution.

## Author

Maintained by **Yeshwanth Raj Selvaraj**.

---

If you find this project useful, please consider giving it a ⭐ star!
