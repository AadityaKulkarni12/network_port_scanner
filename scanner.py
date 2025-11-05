# scanner.py
import socket
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from datetime import datetime

def scan_port(host, port, timeout=1.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        res = s.connect_ex((host, port))
        s.close()
        return port, (res == 0)
    except Exception:
        return port, False

def run_scan(host, ports, workers=100, timeout=0.8):
    results = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(scan_port, host, p, timeout): p for p in ports}
        for fut in as_completed(futures):
            port, is_open = fut.result()
            results[port] = "open" if is_open else "closed"
    return results

def parse_range(rng):
    # accepts "1-1024" or comma list "22,80,443" or single "80"
    parts = rng.split(',')
    ports = set()
    for p in parts:
        if '-' in p:
            a,b = p.split('-')
            ports.update(range(int(a), int(b)+1))
        else:
            ports.add(int(p))
    return sorted(p for p in ports if 1 <= p <= 65535)

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Quick TCP port scanner (educational).")
    ap.add_argument("host", help="target host (IP or hostname). Use 127.0.0.1 to test locally.")
    ap.add_argument("-p", "--ports", default="1-1024", help="ports (e.g. 22,80,8000 or 1-1024)")
    ap.add_argument("-w", "--workers", type=int, default=100, help="concurrent threads")
    ap.add_argument("-t", "--timeout", type=float, default=0.8, help="socket timeout seconds")
    ap.add_argument("-o", "--out", default=None, help="output JSON file")
    args = ap.parse_args()

    ports = parse_range(args.ports)
    start = datetime.utcnow().isoformat() + "Z"
    res = run_scan(args.host, ports, workers=args.workers, timeout=args.timeout)
    end = datetime.utcnow().isoformat() + "Z"

    summary = {
        "target": args.host,
        "ports_scanned": len(ports),
        "start": start,
        "end": end,
        "results": res
    }

    if args.out:
        with open(args.out, "w") as f:
            json.dump(summary, f, indent=2)
        print(f"Saved results to {args.out}")
    else:
        print(json.dumps(summary, indent=2))
