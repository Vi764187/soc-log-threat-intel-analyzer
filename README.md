# Automated Security Log Analyzer & Threat Intelligence Engine

A Python 3.11+ Security Operations (SOC) log inspection service built with FastAPI. It correlates authentication and HTTP access logs against threat intelligence Indicators of Compromise (IOCs), sliding-window brute-force thresholds, credential-stuffing patterns, and web exploit signatures.

## Quickstart
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pytest -v
python -m scripts.simulate_soc_feed
uvicorn src.server:app --reload --port 8002
```
