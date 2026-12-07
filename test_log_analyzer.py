from fastapi.testclient import TestClient
from src.server import app, ALERT_HISTORY

client = TestClient(app)


def test_01_ioc_and_web_exploit_detection():
    ALERT_HISTORY.clear()
    payload = {
        "events": [
            {
                "timestamp": "2026-12-07T10:00:01Z",
                "source_ip": "185.220.101.4",
                "event_type": "HTTP_REQ",
                "uri": "/login",
            },
            {
                "timestamp": "2026-12-07T10:00:05Z",
                "source_ip": "192.168.1.50",
                "event_type": "HTTP_REQ",
                "uri": "/search?q=1 UNION SELECT password FROM users",
            },
        ]
    }
    resp = client.post("/logs/analyze", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    rules = {a["rule_name"] for a in data["alerts"]}
    assert "THREAT_INTEL_IOC_MATCH" in rules
    assert "SQL_INJECTION_PROBE" in rules


def test_02_sliding_window_bruteforce_and_credential_stuffing():
    ALERT_HISTORY.clear()
    events = [
        {
            "timestamp": f"2026-12-07T10:05:0{i}Z",
            "source_ip": "10.0.0.88",
            "event_type": "AUTH_FAIL",
            "username": f"user_{i}",
        }
        for i in range(5)
    ]
    resp = client.post("/logs/analyze", json={"events": events})
    assert resp.status_code == 200
    rules = {a["rule_name"] for a in resp.json()["alerts"]}
    assert "BRUTE_FORCE_BURST_DETECTED" in rules
    assert "CREDENTIAL_STUFFING_DETECTED" in rules


def test_03_benign_traffic_produces_zero_alerts():
    ALERT_HISTORY.clear()
    events = [
        {
            "timestamp": "2026-12-07T11:00:00Z",
            "source_ip": "10.10.1.15",
            "event_type": "HTTP_REQ",
            "uri": "/dashboard/overview",
        }
    ]
    resp = client.post("/logs/analyze", json={"events": events})
    assert resp.status_code == 200
    assert resp.json()["alerts_generated"] == 0
