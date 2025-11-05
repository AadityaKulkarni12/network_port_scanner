#!/usr/bin/env python3
"""
scanner_upgraded.py
Upgraded Network Port Scanner (educational) — TCP + UDP, banner grabbing, exports (JSON/CSV/HTML), consent prompt.

Usage examples:
  python scanner_upgraded.py 127.0.0.1 -p 1-1024 --mode both -w 500 -t 0.8 -o result.json
  python scanner_upgraded.py example.com -p 22,80,443 --mode tcp --out-format html

Notes:
 - UDP scan is best-effort: lack of response is reported as "open|filtered".
 - For accurate UDP/ICMP behavior or low-level packet handling, root privileges and libraries like scapy are typically used.
"""
import argparse
import asyncio
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import csv
from datetime import datetime
from html import escape

# --------------------------
# Utilities
# --------------------------
PRIVATE_PREFIXES = (
    "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
    "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.",
    "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
    "192.168.", "127.", "localhost", "::1"
)

def is_local_target(host):
    try:
        ip = socket.gethostbyname(host)
        # quick check for loopback or private ranges
        if ip.startswith("127.") or host == "localhost":
            return True
        for p in ("10.", "192.168.", "172."):
            if ip.startswith(p):
                return True
        return False
    except Exception:
        # If DNS lookup fails, be conservative and treat as remote
        return False

def parse_ports(portspec):
    # accepts "1-1024", "22,80,8000", "80", "1-1024,8080"
    parts = [p.strip() for p in portspec.split(',') if p.strip()]
    ports = set()
    for p in parts:
        if '-' in p:
            try:
                a,b = p.split('-', 1)
                a_i = int(a); b_i = int(b)
                if a_i > b_i:
                    a_i, b_i = b_i, a_i
                ports.update(range(max(1,a_i), min(65535,b_i)+1))
            except ValueError:
                continue
        else:
            try:
                pn = int(p)
                if 1 <= pn <= 65535:
                    ports.add(pn)
            except ValueError:
                continue
    return sorted(ports)

# --------------------------
# Async TCP scanner + banner grabbing
# --------------------------
async def scan_tcp_port(host, port, timeout=1.0, sem=None, grab_banner=True, banner_timeout=0.6):
    if sem is None:
        # no rate limiting
        return await _tcp_probe(host, port, timeout, grab_banner, banner_timeout)
    async with sem:
        return await _tcp_probe(host, port, timeout, grab_banner, banner_timeout)

async def _tcp_probe(host, port, timeout, grab_banner, banner_timeout):
    result = {"port": port, "protocol": "TCP", "status": "closed", "banner": ""}
    try:
        coro = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(coro, timeout=timeout)
        result["status"] = "open"
        # try to grab banner (non-blocking with timeout)
        if grab_banner:
            try:
                data = await asyncio.wait_for(reader.read(1024), timeout=banner_timeout)
                if data:
                    # decode best-effort
                    try:
                        banner = data.decode('utf-8', errors='replace').strip()
                    except Exception:
                        banner = repr(data)[:200]
                    result["banner"] = banner
            except asyncio.TimeoutError:
                result["banner"] = ""
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    except (asyncio.TimeoutError, ConnectionRefusedError):
        result["status"] = "closed"
    except Exception as e:
        # Could be network unreachable, name resolution, etc.
        result["status"] = f"error: {str(e)}"
    return result

# --------------------------
# UDP probe (best-effort) using threads
# --------------------------
def scan_udp_port(host, port, timeout=1.0, payload=b'\x00'):
    """Best-effort UDP probe: send a small payload and wait for response.
    If a response is received -> open.
    If ICMP port unreachable occurs -> closed (but detecting ICMP reliably requires raw sockets).
    If no response -> open|filtered (ambiguous).
    """
    result = {"port": port, "protocol": "UDP", "status": "open|filtered", "banner": ""}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(payload, (host, port))
        # try to receive - if remote service replies, we'll get data
        data, addr = s.recvfrom(2048)
        if data:
            try:
                banner = data.decode('utf-8', errors='replace').strip()
            except Exception:
                banner = repr(data)[:200]
            result["status"] = "open"
            result["banner"] = banner
    except socket.timeout:
        # no response -> open|filtered
        result["status"] = "open|filtered"
    except ConnectionRefusedError:
        # ICMP unreachable often surfaces as ConnectionRefused on some platforms
        result["status"] = "closed"
    except OSError as e:
        # network unreachable, etc.
        result["status"] = f"error: {e}"
    finally:
        s.close()
    return result

# --------------------------
# Reporting helpers
# --------------------------
def write_json(outpath, summary):
    with open(outpath, 'w', encoding='utf-8') as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

def write_csv(outpath, results):
    with open(outpath, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=["port", "protocol", "status", "banner"])
        writer.writeheader()
        for r in sorted(results, key=lambda x: (x["protocol"], r_get_port(x))):
            writer.writerow({
                "port": r.get("port"),
                "protocol": r.get("protocol"),
                "status": r.get("status"),
                "banner": r.get("banner", "")
            })

def r_get_port(r): return r.get("port", 0)

def write_html(outpath, summary):
    title = f"Scan Report - {escape(summary.get('target',''))} - {escape(summary.get('start',''))}"
    rows = []
    for r in summary.get("results", []):
        rows.append(
            f"<tr><td>{r.get('port')}</td><td>{escape(r.get('protocol',''))}</td>"
            f"<td>{escape(str(r.get('status','')))}</td>"
            f"<td><pre style='white-space:pre-wrap;margin:0'>{escape(r.get('banner',''))}</pre></td></tr>"
        )
    html = f"""<!doctype html>
<html>
<head><meta charset="utf-8"><title>{title}</title>
<style>
body{{font-family:Arial,Helvetica,sans-serif;padding:12px}}
table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ddd;padding:8px;vertical-align:top}}
th{{background:#f4f4f4}}
pre{{font-family:monospace;font-size:12px}}
</style>
</head>
<body>
<h2>{title}</h2>
<p><strong>Target:</strong> {escape(summary.get('target',''))} &nbsp; <strong>Ports scanned:</strong> {summary.get('ports_scanned',0)}</p>
<table>
<thead><tr><th>Port</th><th>Proto</th><th>Status</th><th>Banner / Notes</th></tr></thead>
<tbody>
{''.join(rows)}
</tbody>
</table>
</body>
</html>"""
    with open(outpath, 'w', encoding='utf-8') as f:
        f.write(html)

# --------------------------
# Coordinator
# --------------------------
async def run_scans(host, ports, mode='both', workers=500, timeout=0.8, udp_workers=200, grab_banner=True):
    start = datetime.utcnow().isoformat() + "Z"
    results = []

    # Rate limiter for TCP (async semaphore)
    sem = asyncio.Semaphore(workers)

    tcp_ports = ports if mode in ('tcp', 'both') else []
    udp_ports = ports if mode in ('udp', 'both') else []

    # TCP tasks
    tcp_tasks = []
    for p in tcp_ports:
        tcp_tasks.append(scan_tcp_port(host, p, timeout=timeout, sem=sem, grab_banner=grab_banner))

    # run tcp concurrently
    tcp_results = []
    if tcp_tasks:
        # chunk tasks to avoid OOM for huge lists
        CHUNK = 1000
        for i in range(0, len(tcp_tasks), CHUNK):
            chunk = tcp_tasks[i:i+CHUNK]
            tcp_results.extend(await asyncio.gather(*chunk, return_exceptions=False))

    # UDP via ThreadPoolExecutor (best-effort)
    udp_results = []
    if udp_ports:
        with ThreadPoolExecutor(max_workers=udp_workers) as ex:
            futures = {ex.submit(scan_udp_port, host, p, timeout): p for p in udp_ports}
            for fut in as_completed(futures):
                try:
                    r = fut.result()
                except Exception as e:
                    r = {"port": futures[fut], "protocol": "UDP", "status": f"error: {e}", "banner": ""}
                udp_results.append(r)

    # Combine preserving numeric order
    combined = sorted(tcp_results + udp_results, key=lambda x: (x.get("protocol",""), x.get("port",0)))
    end = datetime.utcnow().isoformat() + "Z"

    summary = {
        "target": host,
        "ports_scanned": len(ports),
        "start": start,
        "end": end,
        "results": combined
    }
    return summary

# --------------------------
# Command-line interface
# --------------------------
def consent_prompt(target):
    print("!!! IMPORTANT NOTICE !!!")
    print("Only proceed if you own the target or have explicit permission to scan it.")
    print(f"Target: {target}")
    print("Unauthorized scanning can be illegal and may be logged by remote systems.")
    ans = input("Type 'I HAVE PERMISSION' (exactly) to continue, or anything else to abort: ").strip()
    if ans != "I HAVE PERMISSION":
        print("Consent not provided. Aborting.")
        sys.exit(1)

def is_quick_mode(mode):
    return mode == "quick"

def main():
    parser = argparse.ArgumentParser(description="Upgraded Network Port Scanner (educational).")
    parser.add_argument("host", help="Target hostname or IP (use 127.0.0.1 for local testing).")
    parser.add_argument("-p", "--ports", default="1-1024", help="Ports (e.g. 22,80,8000 or 1-1024 or 1-65535)")
    parser.add_argument("-m", "--mode", choices=["tcp","udp","both"], default="tcp", help="Scan mode")
    parser.add_argument("-w", "--workers", type=int, default=500, help="Concurrent TCP workers (async semaphore)")
    parser.add_argument("-u", "--udp-workers", type=int, default=200, help="UDP worker threads")
    parser.add_argument("-t", "--timeout", type=float, default=0.8, help="Socket timeout seconds")
    parser.add_argument("--no-banner", action="store_true", help="Disable banner grabbing for TCP")
    parser.add_argument("-o", "--out", default=None, help="Output file path")
    parser.add_argument("--out-format", choices=["json","csv","html"], default="json", help="Output format")
    parser.add_argument("--mode-presets", choices=["quick","full","custom"], default="custom",
                        help="Use 'quick' for ports 1-1024, 'full' for 1-65535, 'custom' to use -p value.")
    args = parser.parse_args()

    # Determine ports based on presets or custom
    if args.mode_presets == "quick":
        ports = list(range(1, 1025))
    elif args.mode_presets == "full":
        ports = list(range(1, 65536))
    else:
        ports = parse_ports(args.ports)
        if not ports:
            print("No valid ports parsed. Exiting.")
            sys.exit(1)

    # Consent for remote targets
    if not is_local_target(args.host):
        consent_prompt(args.host)

    print(f"Starting scan: target={args.host}, mode={args.mode}, ports={len(ports)}, workers={args.workers}, timeout={args.timeout}")
    print("Press Ctrl+C to abort.")

    try:
        loop = asyncio.get_event_loop()
        summary = loop.run_until_complete(
            run_scans(
                host=args.host,
                ports=ports,
                mode=args.mode,
                workers=args.workers,
                timeout=args.timeout,
                udp_workers=args.udp_workers,
                grab_banner=(not args.no_banner)
            )
        )
    except KeyboardInterrupt:
        print("\nScan aborted by user.")
        sys.exit(1)
    except Exception as e:
        print(f"Fatal error during scanning: {e}")
        sys.exit(1)

    # Output
    out = args.out
    fmt = args.out_format
    if out:
        if fmt == "json":
            write_json(out, summary)
            print(f"Saved JSON report to {out}")
        elif fmt == "csv":
            write_csv(out, summary["results"])
            print(f"Saved CSV report to {out}")
        elif fmt == "html":
            write_html(out, summary)
            print(f"Saved HTML report to {out}")
    else:
        # print JSON to stdout
        print(json.dumps(summary, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
