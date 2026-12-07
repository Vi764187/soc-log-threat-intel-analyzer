"""
Simulates a mixed SOC log feed (normal traffic + brute-force + SQLi + malicious IOC)
and prints detection latency and alert breakdown.
"""
import time
from fastapi.testclient import TestClient
from src.server import app, ALERT_HISTORY

def run_simulation():
    ALERT_HISTORY.clear()
    client = TestClient(app)
    events = [
        {"timestamp": "2026-12-07T12:00:01Z", "source_ip": "10.0.1.12", "event_type": "HTTP_REQ", "uri": "/index.html"},
        {"timestamp": "2026-12-07T12:00:02Z", "source_ip": "185.220.101.4", "event_type": "SSH_CONN"},
        {"timestamp": "2026-12-07T12:00:03Z", "source_ip": "172.16.5.9", "event_type": "HTTP_REQ", "uri": "/files?path=../../etc/passwd"},
    ] + [
        {"timestamp": f"2026-12-07T12:01:0{i}Z", "source_ip": "203.0.113.42", "event_type": "AUTH_FAIL", "username": f"staff{i}"}
        for i in range(6)
    ]
    t0 = time.perf_counter()
    res = client.post("/logs/analyze", json={"events": events}).json()
    elapsed_ms = (time.perf_counter() - t0) * 1000
    print(f"Processed {res['processed_events']} events in {elapsed_ms:.2f} ms | Alerts: {res['alerts_generated']}")
    for a in res["alerts"]:
        print(f" - [{a['severity']}] {a['rule_name']} from {a['source_ip']}: {a['evidence']}")

if __name__ == "__main__":
    run_simulation()
