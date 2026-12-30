# Home Security Agent

An open-source AI & Data Science smart-home perimeter monitoring agent that runs 100% locally with no paid API keys or subscriptions.

## Overview
Home Security Agent ingests smart-home sensor telemetry (motion, door/window states, acoustic levels, dwell times, and credential checks), detects anomalous activity using **Isolation Forest** combined with zone-criticality and home-mode risk fusion, and produces actionable response playbooks.

## Features
- **Hybrid Anomaly Detection**: Combines `scikit-learn` Isolation Forest outlier scoring with domain-aware security rules (glass break, night entry, unknown credentials, acoustic spikes).
- **Mode & Zone Policies**: Adjusts sensitivity across `Disarmed`, `Home`, `Away`, and `Night` modes with per-zone criticality weights.
- **Interactive Streamlit Dashboard**: KPI cards, risk timeline chart, zone risk summary, expandable agent playbooks, event simulator, and CSV export.
- **Ready-to-Run Sample Data**: Includes 600 synthetic events with injected intrusion scenarios out of the box.

## Tech Stack
- Python 3.10+
- Streamlit
- pandas & NumPy
- scikit-learn

## Project Structure
```text
home_security_agent/
├── app.py
├── requirements.txt
├── README.md
├── data/
│   ├── security_events.csv
│   └── zone_policy.json
└── src/
    ├── __init__.py
    └── agent.py
```

## Setup & Run
```bash
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```
