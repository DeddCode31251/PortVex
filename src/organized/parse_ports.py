import build_parser
import identification

# #~[Argument parsing helpers]~#
def parse_ports(spec: str) -> list[int]:
    """ '22,80,8000-8100' -> sorted unique list, '-' or 'all' -> 1-65535 """
    spec = spec.strip().lower()
    if spec in ('-', 'all'):
        return list(range(1,65536))
    ports: set[int] = set()
    for part in spec.split(','):
        part = part.strip()
        if not part:
            continue
        try:
            if '-' in part:
                lo_s, hi_s = part.split('-', 1)
                lo, hi = int(lo_s), int(hi_s)
            else:
                lo = hi = int(part)
        except ValueError:
            raise argparse.ArgumentTypeError(f"invalid port or range: '{part}'")
        if not (1 <= lo <= hi <= 65535):
            raise argparse.ArgumentTypeError(f"Port out of range (1-65535): '{part}'")
        ports.update(range(lo, hi+1))
    if not ports:
        raise argparse.ArgumentTypeError('no ports given')
    return sorted(ports)
