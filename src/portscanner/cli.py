"""Command-line interface."""
import argparse
import socket
import sys
import time

from tqdm import tqdm

from .exporters import to_csv, to_json
from .scanner import COMMON_PORTS, parse_ports, scan_host


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="portscan",
        description="Simple multithreaded TCP port scanner. "
                    "Only scan systems you own or have permission to test.")
    p.add_argument("host", help="Hostname or IP address")
    p.add_argument("-p", "--ports", default=None,
                   help="Ports, e.g. '22,80,443' or '1-1024' (default: common ports)")
    p.add_argument("-t", "--timeout", type=float, default=1.0)
    p.add_argument("--threads", type=int, default=100)
    p.add_argument("-b", "--banners", action="store_true", help="Grab service banners")
    p.add_argument("-o", "--output", help="Save results to .json or .csv file")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        ports = parse_ports(args.ports) if args.ports else COMMON_PORTS
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2

    print(f"Scanning {args.host} ({len(ports)} ports)...")
    start = time.time()
    try:
        with tqdm(total=len(ports), unit="port") as bar:
            results = scan_host(args.host, ports, args.timeout, args.threads,
                                args.banners, on_progress=bar.update)
    except socket.gaierror:
        print(f"Error: cannot resolve host '{args.host}'", file=sys.stderr)
        return 1

    print(f"\nDone in {time.time() - start:.2f}s, {len(results)} open port(s):\n")
    for r in results:
        line = f"  {r.port:<6} {r.service or 'unknown':<12}"
        if r.banner:
            line += f" {r.banner}"
        print(line)

    if args.output:
        if args.output.endswith(".json"):
            to_json(results, args.output)
        elif args.output.endswith(".csv"):
            to_csv(results, args.output)
        else:
            print("Output file must end in .json or .csv", file=sys.stderr)
            return 2
        print(f"\nSaved to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
