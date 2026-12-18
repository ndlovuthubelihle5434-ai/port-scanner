"""Core scanning logic: TCP connect scan with optional banner grabbing."""
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, Optional

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
                993, 995, 3306, 3389, 5432, 8080]


@dataclass
class ScanResult:
    host: str
    port: int
    state: str = "open"
    service: Optional[str] = None
    banner: Optional[str] = None


def parse_ports(spec: str) -> list[int]:
    """Turn '22,80,1000-1010' into a sorted list of unique ports."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = (int(x) for x in part.split("-", 1))
            if start > end:
                raise ValueError(f"Invalid range: {part}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    if any(p < 1 or p > 65535 for p in ports):
        raise ValueError("Ports must be between 1 and 65535")
    return sorted(ports)


def grab_banner(sock: socket.socket, port: int) -> Optional[str]:
    """Try to read a service banner from an already-connected socket."""
    try:
        if port in (80, 8000, 8080):
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        data = sock.recv(1024)
        if not data:
            return None
        lines = data.decode(errors="replace").strip().splitlines()
        return lines[0] if lines else None
    except OSError:
        return None


def scan_port(host: str, port: int, timeout: float = 1.0,
              grab: bool = False) -> Optional[ScanResult]:
    """Return a ScanResult if the port is open, otherwise None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) != 0:
                return None
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = None
            banner = grab_banner(sock, port) if grab else None
            return ScanResult(host, port, "open", service, banner)
    except OSError:
        return None


def scan_host(host: str, ports: list[int], timeout: float = 1.0,
              threads: int = 100, grab: bool = False,
              on_progress: Optional[Callable[[], None]] = None
              ) -> list[ScanResult]:
    """Scan many ports concurrently and return open ones, sorted by port."""
    ip = socket.gethostbyname(host)  # raises socket.gaierror if unresolvable
    results: list[ScanResult] = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(scan_port, ip, p, timeout, grab) for p in ports]
        for fut in as_completed(futures):
            if on_progress:
                on_progress()
            res = fut.result()
            if res:
                results.append(res)
    return sorted(results, key=lambda r: r.port)
