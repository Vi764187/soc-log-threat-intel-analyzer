"""
FastAPI Security Operations & Log Analysis Service.
Allows SOC analysts to ingest log batches, manage IOC feeds, and retrieve prioritized alerts.
"""
from typing import Dict, List
from fastapi import FastAPI
from pydantic import BaseModel

from src.detector import ThreatLogAnalyzer

app = FastAPI(title="SOC Log Anomaly & Threat Intelligence Engine", version="1.0.0")
analyzer = ThreatLogAnalyzer()
ALERT_HISTORY: List[Dict] = []


class LogEvent(BaseModel):
    timestamp: str
    source_ip: str
    event_type: str
    username: str = ""
    uri: str = ""


class LogBatchRequest(BaseModel):
    events: List[LogEvent]


class IOCRequest(BaseModel):
    ip_address: str


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "service": "SOC-Log-Threat-Analyzer"}


@app.post("/ioc/add")
def add_ioc(req: IOCRequest) -> Dict[str, str]:
    analyzer.malicious_ips.add(req.ip_address)
    return {"status": "added", "ioc": req.ip_address}


@app.post("/logs/analyze")
def analyze_logs(batch: LogBatchRequest) -> Dict:
    raw = [e.model_dump() for e in batch.events]
    alerts = [a.to_dict() for a in analyzer.analyze_events(raw)]
    ALERT_HISTORY.extend(alerts)
    return {
        "processed_events": len(raw),
        "alerts_generated": len(alerts),
        "alerts": alerts,
    }


@app.get("/alerts")
def get_alerts() -> Dict:
    return {"total_alerts": len(ALERT_HISTORY), "alerts": ALERT_HISTORY}
