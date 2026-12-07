"""
Core Log Parsing, Threat Intelligence IOC Matching, and Behavioral Anomaly Detection Engine.
Detects:
1. Known malicious IPs / Indicators of Compromise (IOCs)
2. SSH / Web Authentication Brute-Force bursts within a sliding time window
3. Credential stuffing across multiple user accounts from a single source IP
4. Directory traversal / SQL injection / RCE URI patterns in HTTP access logs
"""
import re
from collections import defaultdict
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Dict, List, Set


@dataclass
class SecurityAlert:
    alert_id: str
    severity: str
    rule_name: str
    source_ip: str
    evidence: str
    event_count: int
    timestamp: str

    def to_dict(self) -> Dict:
        return asdict(self)


SUSPICIOUS_URI_PATTERNS = [
    (re.compile(r"(\.\./|\.\.\)", re.IGNORECASE), "PATH_TRAVERSAL_ATTEMPT"),
    (re.compile(r"(union\s+select|or\s+1=1|drop\s+table)", re.IGNORECASE), "SQL_INJECTION_PROBE"),
    (re.compile(r"(/etc/passwd|cmd\.exe|/bin/sh)", re.IGNORECASE), "SENSITIVE_FILE_OR_RCE_PROBE"),
]


class ThreatLogAnalyzer:
    def __init__(
        self,
        malicious_ips: Set[str] | None = None,
        brute_force_threshold: int = 5,
        window_seconds: int = 60,
    ):
        self.malicious_ips = malicious_ips or {
            "185.220.101.4",
            "45.155.205.99",
            "103.214.12.77",
        }
        self.brute_force_threshold = brute_force_threshold
        self.window_seconds = window_seconds

    def analyze_events(self, events: List[Dict]) -> List[SecurityAlert]:
        alerts: List[SecurityAlert] = []
        failed_logins_by_ip: Dict[str, List[datetime]] = defaultdict(list)
        targeted_users_by_ip: Dict[str, Set[str]] = defaultdict(set)
        alert_counter = 1

        for ev in events:
            ip = ev.get("source_ip", "0.0.0.0")
            ev_type = ev.get("event_type", "")
            user = ev.get("username", "")
            uri = ev.get("uri", "")
            ts_str = ev.get("timestamp", datetime.now(timezone.utc).isoformat())

            # Rule 1: Threat Intelligence IOC IP Match
            if ip in self.malicious_ips:
                alerts.append(
                    SecurityAlert(
                        alert_id=f"ALT-{alert_counter:04d}",
                        severity="CRITICAL",
                        rule_name="THREAT_INTEL_IOC_MATCH",
                        source_ip=ip,
                        evidence=f"Traffic observed from known malicious IOC IP {ip} ({ev_type})",
                        event_count=1,
                        timestamp=ts_str,
                    )
                )
                alert_counter += 1

            # Rule 2: Web Attack Signature Inspection
            if uri:
                for pattern, rule_label in SUSPICIOUS_URI_PATTERNS:
                    if pattern.search(uri):
                        alerts.append(
                            SecurityAlert(
                                alert_id=f"ALT-{alert_counter:04d}",
                                severity="HIGH",
                                rule_name=rule_label,
                                source_ip=ip,
                                evidence=f"Malicious payload signature in URI: {uri}",
                                event_count=1,
                                timestamp=ts_str,
                            )
                        )
                        alert_counter += 1

            # Track failed authentications for sliding-window brute force & stuffing
            if ev_type == "AUTH_FAIL":
                dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                failed_logins_by_ip[ip].append(dt)
                if user:
                    targeted_users_by_ip[ip].add(user)

        # Rule 3: Sliding-Window Brute Force Detection
        for ip, timestamps in failed_logins_by_ip.items():
            timestamps.sort()
            for idx in range(len(timestamps)):
                window_hits = [
                    t
                    for t in timestamps[idx:]
                    if (t - timestamps[idx]).total_seconds() <= self.window_seconds
                ]
                if len(window_hits) >= self.brute_force_threshold:
                    alerts.append(
                        SecurityAlert(
                            alert_id=f"ALT-{alert_counter:04d}",
                            severity="HIGH",
                            rule_name="BRUTE_FORCE_BURST_DETECTED",
                            source_ip=ip,
                            evidence=f"{len(window_hits)} failed logins within {self.window_seconds}s window",
                            event_count=len(window_hits),
                            timestamp=window_hits[-1].isoformat(),
                        )
                    )
                    alert_counter += 1
                    break

        # Rule 4: Credential Stuffing (multiple distinct usernames from one IP)
        for ip, users in targeted_users_by_ip.items():
            if len(users) >= 3:
                alerts.append(
                    SecurityAlert(
                        alert_id=f"ALT-{alert_counter:04d}",
                        severity="HIGH",
                        rule_name="CREDENTIAL_STUFFING_DETECTED",
                        source_ip=ip,
                        evidence=f"Single IP targeted {len(users)} distinct accounts: {sorted(users)}",
                        event_count=len(users),
                        timestamp=datetime.now(timezone.utc).isoformat(),
                    )
                )
                alert_counter += 1

        return alerts
