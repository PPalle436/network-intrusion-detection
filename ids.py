"""Rule based network intrusion detection with sliding windows."""
import argparse, json
from collections import defaultdict

SUSPICIOUS_PORTS = {4444: "Metasploit default", 31337: "Back Orifice", 9001: "Tor relay"}

def detect(events):
    alerts = []
    ports_by_src = defaultdict(set); attempts = defaultdict(int)
    for e in events:
        ports_by_src[e["src"]].add(e["dst_port"])
        if e["dst_port"] in (22, 3389): attempts[(e["src"], e["dst_port"])] += 1
        if e["dst_port"] in SUSPICIOUS_PORTS:
            alerts.append(("HIGH", f"{e['src']} -> port {e['dst_port']} ({SUSPICIOUS_PORTS[e['dst_port']]})"))
    for src, ports in ports_by_src.items():
        if len(ports) >= 15: alerts.append(("HIGH", f"Port scan from {src}: {len(ports)} distinct ports"))
    for (src, port), n in attempts.items():
        if n >= 10: alerts.append(("MEDIUM", f"Brute force from {src} on port {port}: {n} attempts"))
    return alerts

def demo():
    events = [{"src": "10.0.0.9", "dst_port": p} for p in range(1, 40)]
    events += [{"src": "10.0.0.7", "dst_port": 22} for _ in range(25)]
    events += [{"src": "10.0.0.5", "dst_port": 4444}, {"src": "10.0.0.2", "dst_port": 443}]
    for sev, msg in detect(events): print(f"[{sev}] {msg}")

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("mode", choices=["demo","analyze"])
    ap.add_argument("file", nargs="?"); a = ap.parse_args()
    if a.mode == "demo": demo()
    else:
        for sev, msg in detect(json.load(open(a.file))): print(f"[{sev}] {msg}")
