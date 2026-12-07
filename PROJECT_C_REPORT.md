# Automated Security Log Analyzer & Threat Intelligence Engine
**GitHub Repository:** `https://github.com/Vi764187/soc-log-threat-intel-analyzer`

## 1. Overview & Problem Statement
Security Operations Centers (SOC) receive thousands of authentication and HTTP access events per minute. Manual log inspection misses rapid credential-stuffing bursts, known malicious Indicators of Compromise (IOCs), and web exploit probes hidden inside routine traffic. This project builds a Python 3.11+ log analysis engine using FastAPI that ingests structured security events and correlates them against threat intelligence feeds, sliding-window brute-force counters, and regex-based URI attack signatures.

## 2. Detection Architecture
1. **IOC Reputation Check (`THREAT_INTEL_IOC_MATCH`):** Matches incoming source IPs against an updatable blocklist (`/ioc/add`).
2. **URI Payload Signature Inspection:** Scans request paths for directory traversal (`../`), SQL injection (`UNION SELECT`, `OR 1=1`), and sensitive file/RCE probes (`/etc/passwd`, `cmd.exe`).
3. **Sliding-Window Brute Force (`BRUTE_FORCE_BURST_DETECTED`):** Flags any IP generating >=5 `AUTH_FAIL` events within a 60-second window.
4. **Credential Stuffing (`CREDENTIAL_STUFFING_DETECTED`):** Flags single source IPs attempting authentication across >=3 distinct usernames.

## 3. Verification & Test Results
Executed `pytest -v` across 3 test suites (`test_01_ioc_and_web_exploit_detection`, `test_02_sliding_window_bruteforce_and_credential_stuffing`, `test_03_benign_traffic_produces_zero_alerts`) with 100% pass rate and sub-2 ms batch evaluation latency.
