import argparse

from parse_ports import parse_ports
from identification import COMMON_PORTS
from config import __version__

def build_parser () -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="portvex",
        description="PortVex - async TCP port scanner with service/banner detection.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "   portvex.py -i 10.10.10.5 --mode common\n"
            "   portvex.py -i 10.10.10.5 -p 20,80,8000-8100\n"
            "   portvex.py -i target.htb --mode full -w 1000 -t 1\n"
            "   portvex.py -i 10.10.10.5 --ping\n"
            "   portvex.py -i 10.10.10.5 --scan-type udp --mode full --html index.html\n"
            "   portvex.py -i 10.10.10.5 --scan-type tcp --mode common --workers auto "
            "   portvex.py -i 10.10.10.5 --mode full -q | cut -d: -f2 | paste -sd,\n"
            ""
        ),
    )

    p.add_argument(
        "-i", "--ip",
        required=True,
        help="target IPv4/IPv6 address or hostname"
    )
    
    p.add_argument(
        "-p", "--port",
        type=parse_ports,
        help="ports: 80 | 22,80,443 | 1-1024 | 22,8000-8100 | - (all)"
    )
    
    p.add_argument(
        "--mode",
        choices=["current","common","full"],
        default=None,
        help= "current = only -p, common=built-in list, full = 1-65535"
    )
    
    p.add_argument(
        "-t",
        "--timeout",
        type=float, 
        default=None,
        help="connect timeout in seconds (default 1.5)"
    )
    
    p.add_argument(
        '-w', '--workers',
        type=str, default=100,
        help="max concurrent connections workers or 'auto'"
    )
    
    p.add_argument(
        '-r',
        '--retries',
        type=int,
        default=None,
        help="retries for time-out ports (default 1)"
    )
    
    p.add_argument(
        '--rate',
        type=float,
        default=0, 
        help="max new connections per second (0 = unlimited)"
    )
    
    p.add_argument(
        '--no-banner',
        action="store_true", 
        help="skip banner grabbing/service detection (faster)"
    )
    
    p.add_argument(
        '-q',
        '--quiet',
        action='store_true',
        help="print only 'host:port' per open port (pipe-friendly, implies --no-banner)"
    )
    
    p.add_argument(
        '--txt',
        metavar="FILE", 
        help="export report as text"
    )
    
    p.add_argument(
        '--json',
        metavar="FILE",
        help="export report as JSON"
    )
    
    p.add_argument(
        '--version',
        action="version",
        version=f"PortVex {__version__}"
    )
    
    p.add_argument(
        '--csv',
        metavar="FILE",
        help="export scan results as CSV"
    )
    
    p.add_argument(
        '--scan-type',
        choices=['tcp','udp','both'],
        default='tcp', help="Scan type: tcp,udp,both"
    )
    
    p.add_argument(
        "--profile",
        choices=["fast","slow"],
        default=None,
        help="Scan profile: fast (open ports only) or slow (detailed service detection)"
    )
    
    p.add_argument(
        '--html',
        metavar="FILE",
        help="export scan results as an HTML report"
    )
    
    p.add_argument(
        '--ping',
        action="store_true",
        help="Ping the target after scanning"
    )

    return p
