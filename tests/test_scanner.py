import socket
import threading

import pytest

from portscanner.scanner import get_service_name, parse_ports, scan_port


def test_parse_single_and_range():
    assert parse_ports("22,80,100-102") == [22, 80, 100, 101, 102]


def test_parse_invalid_range():
    with pytest.raises(ValueError):
        parse_ports("200-100")


def test_parse_out_of_bounds():
    with pytest.raises(ValueError):
        parse_ports("70000")


def test_detects_open_and_closed_port():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    threading.Thread(target=server.accept, daemon=True).start()

    assert scan_port("127.0.0.1", port) is not None

    server.close()
    assert scan_port("127.0.0.1", port, timeout=0.3) is None
    
    
def test_extra_service_name():
    assert get_service_name(8000) == "http-alt"


def test_standard_service_name():
    assert get_service_name(22) == "ssh"