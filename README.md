
# SOC-Alert-Triage
## Overview

SOC-Alert-Triage is a Python-based cybersecurity project that helps
Security Operations Center (SOC) analysts classify, prioritize, and
investigate security alerts. It simulates how analysts review alerts and
assign severity levels.

## Features

-   Alert Classification
-   Risk Scoring
-   Incident Prioritization
-   Log Analysis
-   Simple Command-Line Interface
-   Sample Security Logs

## Technologies

-   Python 3
-   JSON
-   Logging
-   Cybersecurity Concepts
-   SOC Workflow

## Project Structure

``` text
SOC-Alert-Triage/
├── src/
├── sample_logs/
├── screenshots/
├── docs/
├── examples/
├── tests/
├── README.md
├── requirements.txt
├── LICENSE
└── .gitignore
```

## Installation

``` bash
git clone https://github.com/yourusername/SOC-Alert-Triage.git
cd SOC-Alert-Triage
pip install -r requirements.txt
python src/main.py
```

## How It Works

1.  Read security logs.
2.  Detect alerts.
3.  Assign a severity level.
4.  Calculate a risk score.
5.  Recommend an action.

## Example Output

``` text
=========================
SOC ALERT TRIAGE
=========================
Alert ID: 1045
Threat: Brute Force
Severity: HIGH
Risk Score: 93
Recommendation:
Investigate Immediately
```

## Future Improvements

-   MITRE ATT&CK Mapping
-   SIEM Integration
-   Dashboard
-   Email Notifications
-   Machine Learning

## Author

Created by Khwaja Zaher sediqi

## License

This project is licensed under the MIT License.

