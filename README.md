# Network Port Scanner

**Upgraded Network Port Scanner (educational)**

A compact, portable Python tool to perform authorized TCP and UDP scans, capture simple service banners, and export results as JSON / CSV / HTML. The project includes a consent prompt for non-local targets and supports both direct Python execution and containerized runs via Docker.

---

## Quick links

* Script file: `scanner_upgraded.py`
* Suggested Docker image name: `aaditya670/portscanner`

---

## Features

* Async **TCP** scanning with banner grabbing.
* Best-effort **UDP** probing (open|filtered/closed semantics).
* Scan modes: `tcp`, `udp`, `both`.
* Presets: `quick` (1–1024) and `full` (1–65535), or custom port ranges (`-p`).
* Output formats: **JSON**, **CSV**, **HTML**.
* Consent prompt for non-local targets (type: `I HAVE PERMISSION`).
* Configurable concurrency (`-w`, `--udp-workers`) and socket timeout (`-t`).
* Safe to run as an unprivileged user (no raw sockets required).

---

## Ethical & legal notice

**Do not scan systems you do not own or have explicit permission to test.**
Unauthorized scanning can be illegal and may be logged or blocked. Keep written permission (email or ticket) for any third-party scans. This tool is intended for learning, lab use, and authorized security testing only.

---

## Prerequisites

* Python 3.8+ installed.
* (Optional) Docker installed if you plan to run the containerized image.

No external Python libraries are required for the default script.

---

## Running from Python (local)

### 1. Save the script

Save the provided `scanner_upgraded.py` in a folder you'll use for tests.

### 2. (Optional) Create and activate a virtual environment

macOS / Linux:

```bash
python3 -m venv venv
source venv/bin/activate
```

Windows (PowerShell):

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
```

### 3. Quick safe test (recommended)

Open a second terminal and start a simple HTTP server on port 8000:

```bash
python3 -m http.server 8000
```

In the scanner terminal run:

```bash
python3 scanner_upgraded.py 127.0.0.1 -p 8000 --mode tcp
```

Expected: JSON output showing port `8000` as `open` with an optional banner.

### 4. Full TCP scan (all ports) — local laptop

**Note:** This is slow and resource intensive.

macOS / Linux:

```bash
python3 scanner_upgraded.py 127.0.0.1 --mode tcp --mode-presets full -o ./full_tcp.json --out-format json
```

Windows (PowerShell):

```powershell
python scanner_upgraded.py 127.0.0.1 --mode tcp --mode-presets full -o .\full_tcp.json --out-format json
```

### 5. TCP + UDP scan (best-effort for UDP)

```bash
python3 scanner_upgraded.py 127.0.0.1 --mode both --mode-presets custom -p 1-200 -o ./both.html --out-format html
```

### 6. Scan a remote host (requires consent prompt)

If the target is not local (not `127.0.0.1` / `localhost` / private LAN IP), the script will prompt for explicit consent.
When prompted, type exactly:

```
I HAVE PERMISSION
```

Example interactive run:

```bash
python3 scanner_upgraded.py example.com -p 22,80 --mode tcp -o ./ex.json --out-format json
```

#### Pipe consent non-interactively

You can pipe the consent string to the script (useful for automation):
macOS / Linux:

```bash
printf "I HAVE PERMISSION\n" | python3 scanner_upgraded.py example.com -p 22,80 --mode tcp -o ./ex.json --out-format json
```

Windows PowerShell:

```powershell
"I HAVE PERMISSION" | python scanner_upgraded.py example.com -p 22,80 --mode tcp -o .\ex.json --out-format json
```

### 7. Tuning performance

* `-w` or `--workers`: async TCP concurrency (default high value). Increase to speed up local scans.
* `--udp-workers`: thread pool size for UDP probes.
* `-t` or `--timeout`: socket timeout in seconds (lower = faster but more false negatives).

Example (faster):

```bash
python3 scanner_upgraded.py 127.0.0.1 --mode both --mode-presets full -w 2000 --udp-workers 800 -t 0.4 -o ./fast_full.json --out-format json
```

### 8. Output formats

* **JSON**: structured summary, good for automation & parsing.
* **CSV**: table view (open in Excel/Sheets).
* **HTML**: simple human-readable report with port table.

Specify with `--out-format json|csv|html` and `-o` for an output file path.

---

## Running with Docker

### 1. Build the Docker image

From the folder containing the `Dockerfile` and script, run:

```bash
docker build -t portscanner .
```

Replace `portscanner` with `yourusername/portscanner` if you plan to push to Docker Hub.

### 2. Run the container (default CMD)

```bash
docker run --rm portscanner
```

### 3. Run with custom args (override CMD)

Arguments you pass after the image name are forwarded to `scanner_upgraded.py`.

Examples:

Non-interactive local full TCP scan, writing JSON to an outputs folder on the host:

```bash
mkdir -p outputs
docker run --rm -v $(pwd)/outputs:/outputs portscanner 127.0.0.1 --mode tcp --mode-presets full -o /outputs/full_tcp.json --out-format json
```

Windows PowerShell note (volume path syntax differs):

```powershell
mkdir outputs
docker run --rm -v ${PWD}\outputs:/outputs portscanner 127.0.0.1 --mode tcp --mode-presets full -o /outputs/full_tcp.json --out-format json
```

Interactive run (so you can type consent for remote targets):

```bash
docker run --rm -it -v $(pwd)/outputs:/outputs portscanner example.com -p 22,80 --mode tcp -o /outputs/ex.json --out-format json
```

When the consent prompt appears, type `I HAVE PERMISSION`.

#### Pipe consent into a container run

```bash
printf "I HAVE PERMISSION\n" | docker run --rm -i -v $(pwd)/outputs:/outputs portscanner example.com -p 22,80 --mode tcp -o /outputs/ex.json --out-format json
```

### 4. Run an interactive shell inside the image

```bash
docker run --rm -it portscanner bash
# then inside container:
# python scanner_upgraded.py 127.0.0.1 -p 22 --mode tcp
```

### 5. Build-time tags and pushing to Docker Hub

Tag your image for Docker Hub and push (after `docker login`):

```bash
docker tag portscanner yourusername/portscanner:1.0
docker push yourusername/portscanner:1.0
```

Then other users can `docker pull yourusername/portscanner:1.0` and run it.

---

## Interpreting results

Each record has the form:

```json
{
  "port": 22,
  "protocol": "TCP",
  "status": "open",
  "banner": "OpenSSH_8.0p1 Ubuntu-..."
}
```

Statuses you will see:

* `open` — TCP connection successful; UDP may return data.
* `closed` — connection refused or explicit closed response.
* `open|filtered` — (UDP) no response (ambiguous: open or filtered by firewall).
* `error: ...` — runtime or network error.

---

## Troubleshooting

* **Docker "named pipe" errors on Windows**: ensure Docker Desktop is running. Start Docker Desktop and retry `docker build` / `docker run`.
* **Slow scans**: reduce port range, increase `workers`, or tune `timeout`.
* **Name resolution issues**: use IP address instead of hostname.
* **Permissions**: the script does not require root for TCP connect scans. Raw sockets or `scapy` usage would require elevated privileges.

---

## Sample commands (copy-paste)

Quick local test:

```bash
python3 scanner_upgraded.py 127.0.0.1 -p 8000 --mode tcp
```

Full local TCP scan (JSON):

```bash
python3 scanner_upgraded.py 127.0.0.1 --mode tcp --mode-presets full -o ./full_tcp.json --out-format json
```

Docker run (HTML report saved to host `./outputs`):

```bash
mkdir -p outputs
docker run --rm -v $(pwd)/outputs:/outputs portscanner 127.0.0.1 -p 1-200 --mode both -o /outputs/report.html --out-format html
```

---

## Recommended next improvements

* Add an explicit `--yes` or environment variable (`ALLOW_SCAN=1`) to allow safe non-interactive runs in CI.
* Add CVE lookup by mapping banners/service versions to vulnerability feeds.
* Offer JSON-LD or richer metadata for automated pipelines.
* Add unit tests and a GitHub Actions CI pipeline to run linting.

---

## License & acknowledgements

This project is for educational and authorized security testing use only. Use responsibly. 

---

