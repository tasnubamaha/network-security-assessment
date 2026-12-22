
#!/usr/bin/env python3

"""
Network Security Assessment Scanner
A basic TCP port scanner for authorized testing.
"""

import argparse
import ipaddress
import socket
import json
from datetime import datetime, timezone

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP Alternate"
}


def validate_target(target):
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        try:
            address = ipaddress.ip_address(
                socket.gethostbyname(target)
            )
        except (socket.gaierror, ValueError):
            raise ValueError("Invalid target address.")

    if not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
    ):
        raise ValueError(
            "Public targets are blocked by default. "
            "Only scan systems you own or are authorized to test."
        )

    return str(address)


def scan_port(host, port, timeout):
    result = {
        "port": port,
        "service": COMMON_PORTS.get(port, "Unknown"),
        "status": "closed"
    }

    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as sock:

            sock.settimeout(timeout)

            connection = sock.connect_ex((host, port))

            if connection == 0:
                result["status"] = "open"

    except socket.timeout:
        result["status"] = "filtered_or_timeout"

    except OSError as error:
        result["status"] = "error"
        result["detail"] = str(error)

    return result


def main():

    parser = argparse.ArgumentParser(
        description="Network Security Assessment Scanner"
    )

    parser.add_argument(
        "target",
        help="Private IP address or authorized hostname"
    )

    parser.add_argument(
        "--ports",
        default="22,80,443,445,3306,3389,8080",
        help="Ports to scan, e.g. 22,80,443"
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=0.5
    )

    parser.add_argument(
        "--output",
        default="scan-results.json"
    )

    args = parser.parse_args()

    if not 0.1 <= args.timeout <= 5:
        parser.error("Timeout must be between 0.1 and 5 seconds.")

    try:
        host = validate_target(args.target)

        if "-" in args.ports and "," not in args.ports:
            start, end = map(int, args.ports.split("-"))
            ports = list(range(start, end + 1))
        else:
            ports = [
                int(p.strip())
                for p in args.ports.split(",")
            ]

        if (
            not ports
            or len(ports) > 4096
            or any(p < 1 or p > 65535 for p in ports)
        ):
            raise ValueError("Invalid port selection.")

    except (ValueError, OSError) as error:
        parser.error(str(error))

    print("\nNETWORK SECURITY ASSESSMENT")
    print("=" * 40)

    print("Target:", host)
    print("Ports checked:", len(ports))

    results = []

    for port in ports:
        result = scan_port(host, port, args.timeout)
        results.append(result)

    print("\nPORT\tSERVICE\t\tSTATUS")
    print("-" * 45)

    for result in results:
        print(
            f"{result['port']}\t"
            f"{result['service']}\t\t"
            f"{result['status']}"
        )

    open_ports = [
        item for item in results
        if item["status"] == "open"
    ]

    report = {
        "project": "Network Security Assessment Scanner",
        "date": datetime.now(timezone.utc).isoformat(),
        "target": host,
        "ports_checked": len(ports),
        "open_ports": open_ports,
        "results": results
    }

    with open(args.output, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\nAssessment completed.")
    print("Open ports found:", len(open_ports))
    print("Report saved to:", args.output)


if __name__ == "__main__":
    main()

