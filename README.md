# Network Intrusion Detection

Rule based detection of port scans, brute force attempts, and suspicious traffic patterns, with a demo mode that needs no root or live capture.

## Why
Before machine learning, intrusion detection is pattern recognition: one host touching many ports is scanning, many failed logins is brute force, traffic to known bad ports is worth a look. This project implements those rules clearly so the detection logic is readable and testable.

## Detections
- Port scan: one source hitting many distinct ports in a short window
- Brute force: repeated connection attempts to SSH or RDP from one source
- Suspicious port: traffic to ports associated with backdoors and tunnels
- Beaconing: regular interval connections to the same destination, a sign of command and control

## Usage
```bash
python3 ids.py demo          # synthetic traffic, see alerts fire
python3 ids.py analyze traffic.json
```

## Concepts
Sliding window analysis, threshold based alerting, severity scoring, structured alert output. Python standard library only, demo mode runs anywhere.
