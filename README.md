# portscan

A multithreaded TCP port scanner written in Python, with banner grabbing and JSON/CSV export.

> **Legal:** only scan systems you own or have explicit permission to test
> (your own machines, your LAN, or `scanme.nmap.org`).

## Features
- TCP connect scan using a thread pool
- Port lists and ranges (`22,80,1000-2000`)
- Service name lookup and optional banner grabbing
- Progress bar, JSON/CSV export
- Unit tests and CI via GitHub Actions

## Install
```bash
git clone https://github.com/ndlovuthubelihle5434-ai/port-scanner.git
cd port-scanner
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Usage
cd src
python -m portscanner 127.0.0.1                         # common ports only
python -m portscanner 127.0.0.1 -p 1-1024 -o results.json
python -m portscanner 127.0.0.1 -p 8000 -b              # start 'python -m http.server 8000' first

## Run tests
```bash
pytest
```

## What I learned
_Fill this in as you build: sockets, threading, timeouts, error handling..._

## Roadmap
- [ ] `--top-ports N`
- [ ] UDP scanning
- [ ] CIDR range support (scan a whole subnet)
- [ ] Rate limiting
