import re
import sys
import os

from config import __version__

# #~[Static Data]~#
SERVICE_MAP = {
    20: 'ftp-data',
    21: 'ftp',
    22: 'ssh',
    23: 'telnet',
    25: 'smtp',
    53: 'dns',
    69: 'tftp',
    80: 'http',
    81: 'http',
    88: 'kerberos',
    110: 'pop3',
    111: 'rpcbind',
    113: 'ident',
    119: 'nntp',
    123: 'ntp',
    135: 'msrpc',
    139: 'netbios-ssn',
    143: 'imap',
    161: 'snmp',
    179: 'bgp',
    389: 'ldap',
    443: 'https',
    445: 'smb',
    465: 'smtps',
    514: 'syslog',
    515: 'printer',
    587: 'submission',
    593: 'http-rpc',
    636: 'ldaps',
    873: 'rsync',
    902: 'vmware',
    993: 'imaps',
    995: 'pop3s',
    1080: 'socks',
    1099: 'rmi',
    1433: 'mssql',
    1521: 'oracle',
    1723: 'pptp',
    2049: 'nfs',
    2121: 'ftp-alt',
    2375: 'docker',
    2376: 'docker-tls',
    3000: 'http-dev',
    3128: 'squid',
    3306: 'mysql',
    3389: 'rdp',
    3690: 'svn',
    4369: 'epmd',
    4444: 'metasploit/shell',
    5000: 'http-dev',
    5432: 'postgresql',
    5601: 'kibana',
    5672: 'amqp',
    5900: 'vnc',
    5985: 'winrm',
    5986: 'winrm-tls',
    6379: 'redis',
    6443: 'kubernetes-api',
    7001: 'weblogic',
    8000: 'http-alt',
    8008: 'http-alt',
    8080: 'http-proxy',
    8081: 'http-alt',
    8443: 'https-alt',
    8500: 'consul',
    8888: 'http-alt',
    9000: 'http-alt',
    9090: 'http-alt',
    9092: 'kafka',
    9200: 'elasticsearch',
    9300: 'elasticsearch',
    9443: 'https-alt',
    10000: 'webmin',
    11211: 'memcached',
    27017: 'mongodb',
    50000: 'jenkins-agent',
}

# Common Ports List
COMMON_PORTS = sorted(SERVICE_MAP)

# HTTP Ports List
HTTP_PORTS = {80,81,3000,5000,5601,8000,8008,8080,8081,8888,9000,9090,9200,10000,2375}

# TLS Ports List
TLS_PORTS = {443,465,636,853,993,995,2376,5986,6443,8443,9443}

# Banner Signatures (regex on first line/ Whole text, service, version group)
SIGNATURES = [
    (re.compile(r"^SSH-\d\.\d+-(\S+)"), "ssh", 1),
    (re.compile(r"^220[ -].*\b(vsFTPd|ProFTPD|Pure-FTPd|FileZilla|Microsoft FTP)[^\r\n]*", re.I), "ftp", 0),
    (re.compile(r"^220[ -].*\b(ESMTP|SMTP|Postfix|Exim|Sendmail)\b[^\r\n]*", re.I), "smtp", 0),
    (re.compile(r"^220[ -][^\r\n]*FTP[^\r\n]*", re.I), "ftp", 0),
    (re.compile(r"^\+OK[^\r\n]*"), "pop3", 0),
    (re.compile(r"^\* OK[^\r\n]*IMAP[^\r\n]*", re.I), "imap", 0),
    (re.compile(r"^RFB (\d{3}\.\d{3})"), "vnc", 1),
    (re.compile(r"^\+PONG|^-NOAUTH|^-DENIED|^-ERR wrong number"), "redis", 0),
    (re.compile(r"^HTTP/\d(?:\.\d)? \d{3}"), "http", 0),
    (re.compile(r"^AMQP"), "amqp", 0),
    (re.compile(r"^-ERR|^\x00\x00"), "unknown", 0),
]

# Port-specific probes sent when the server stays silent 
PROBES = {
    6379: b"PING\r\n"
}
UDP_PROBES = {
    53: b"\xaa\xaa\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01",
    123: b"\x1b" + b"\x00" * 47,
    161: b"\x30\x26\x02\x01\x00\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x01\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00",
    1900: b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n",
}
HTTP_PROBE = b"HEAD / HTTP/1.0\r\nHOST: %s\r\nUser-Agent: PortVex\r\n\r\n"
GENERIC_PROBE = b"\r\n"

# #~[Output Helpers]~#

class C:
    on = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    RED,GREEN,YELLOW,BLUE,CYAN,MAGENTA,ORANGE,DIM,BOLD,END = (
        ('\033[91m', '\033[92m', '\033[93m', '\033[94m',
        '\033[96m', '\033[95m', '\033[38;5;208m', '\033[2m', '\033[1m', '\033[0m') if on else ("",) * 10
    )

# Banner

Banner = rf"""{C.RED}

⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⡄⣄⣴⣦⣤⣄⣤⡄⣀⣠⡄⠀⠀⢀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣠⣂⣞⣿⣿⣿⣿⣿⣿⣿⣯⣿⣿⣿⣿⣿⣷⡐⣾⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣤⣀⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⣿⣿⣿⣿⣿⣯⣿⣿⣿⣷⣷⡄⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢼⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⢿⡿⣿⣿⣿⣽⡿⠯⢿⣿⣿⣿⣿⣯⡆⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢺⣿⣿⣿⣿⣿⡟⠓⠉⠁⠀⠀⠀⣠⣿⣿⣗⡡⡉⠐⠨⢻⣿⣿⣿⣯⣆⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠤⡻⢹⣿⣿⣿⣯⡀⠀⠀⠀⠀⢐⢹⣿⣿⣿⣿⡏⠂⠀⠀⠀⢿⣿⣿⣿⣿⣧⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢻⣿⣿⣿⣿⣿⣾⣿⣶⣶⣔⡨⣾⣷⣻⣿⣻⣺⡃⠀⠀⠀⠀⠀⢹⣿⣿⣿⠂⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠺⣿⣽⣿⣻⣿⣿⣿⣿⣿⣿⣿⣿⣶⣷⣿⣿⣷⣿⣷⣶⣦⣶⣸⣿⣿⣟⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⡙⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⣿⣿⣿⣿⡿⣿⣷⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡻⣿⣳⣿⣿⣾⣿⣿⣿⣿⡟⠋⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠹⠟⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣟⣿⠏⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠉⠑⠙⠋⠏⠛⠛⠛⠓⠈⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
{C.BOLD} ___           _   __     __ 
| _ \___ _ _ _| |_ \ \   / /____ __
|  _/ _ \ '_|_  _|  \ \ / / -_) \ /
|_| \___/_|   |_|    \_/ \___/_\_\  v{__version__}
 {C.END}{C.YELLOW} async TCP/UDP recon - use only on authorised
 targets{C.END}
"""

PROGRESS_ACTIVE = False
