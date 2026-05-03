import argparse
import sys
import logging
import os

import resolver
from resolver import DNSError
from cache import DNSCache
from packet_builder import build_query

def setup_logging(verbose: bool = False) -> logging.Logger:
    """
    Initializes standard runtime and verbose logging for the resolver engine.
    Mirrors stdout debugging and pushes to a local file stream.
    """
    log = logging.getLogger('dns_resolver')
    log.setLevel(logging.DEBUG)

    if log.handlers:
        return log

    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.DEBUG if verbose else logging.INFO)
    console.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(message)s', datefmt='%H:%M:%S'))
    log.addHandler(console)

    log_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dns_resolver.log')
    fh = logging.FileHandler(log_path, mode='a', encoding='utf-8')
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(name)s: %(message)s'))
    log.addHandler(fh)

    return log

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description='Custom UDP based DNS Protocol Resolver')
    parser.add_argument('domain', nargs='?', help='Resolution domain target')
    parser.add_argument('-t', '--type', default='A', choices=['A', 'AAAA', 'MX', 'CNAME', 'TXT', 'NS'], help='DNS operation class filter')
    parser.add_argument('-s', '--server', default='8.8.8.8', help='Directs the initial resolution request to a defined IP target')
    parser.add_argument('--no-cache', action='store_true', help='Skips the lookup action entirely')
    parser.add_argument('--timeout', type=float, default=3.0, help='Max threshold waiting time')
    parser.add_argument('--retries', type=int, default=3, help='Max query limits for dropped packets')
    parser.add_argument('-v', '--verbose', action='store_true', help='Toggles stdout stream filters to show debug state')
    parser.add_argument('--batch', metavar='FILE', help='Target a standard file stream of target queries line by line')
    parser.add_argument('--show-raw', action='store_true', help='Display the outbound UDP wire format packet layout byte per byte in hex')
    return parser

def _format_record_data(rr: dict) -> str:
    """
    Parses dynamic dictionary arrays returned from DNS resolving loops and prepares generic formatting.
    """
    rtype = rr['type']
    data = rr['data']

    if rtype in (1, 2, 5, 28):
        return str(data)

    if rtype == 15:
        return f"{data['preference']} {data['exchange']}"

    # Trim to avoid extremely unreadable shell layout outputs on extended strings.
    if rtype == 16:
        text = str(data)
        return text[:57] + '...' if len(text) > 60 else text

    return str(data)

def format_result(result: dict) -> str:
    domain = result['domain']
    rtype = result['record_type']
    from_cache = 'Yes' if result['from_cache'] else 'No'
    count = result['count']
    timestamp = result['timestamp']
    records = result['records']

    min_width = 50
    lines_data = []
    
    for idx, rr in enumerate(records, start=1):
        display = _format_record_data(rr)
        ttl = rr.get('ttl', '?')
        lines_data.append(f"  #{idx}  {display}   TTL: {ttl}s")

    all_content = [
        f" Domain      : {domain}",
        f" Record Type : {rtype}",
        f" From Cache  : {from_cache}",
        f" Records     : {count}",
        f" Timestamp   : {timestamp}",
    ] + lines_data

    width = max(min_width, max(len(l) for l in all_content) + 4)

    out = ['┌' + '─' * width + '┐']
    for info_line in all_content[:5]:
        out.append('│' + info_line.ljust(width) + '│')
    
    out.append('├' + '─' * width + '┤')
    
    for rec_line in lines_data:
        out.append('│' + rec_line.ljust(width) + '│')
        
    out.append('└' + '─' * width + '┘')

    return '\n'.join(out)

def resolve_single(domain: str, args, cache, log: logging.Logger) -> bool:
    log.info(f"Targeting address mapping on {domain} ({args.type}) directed toward {args.server}...")

    if args.show_raw:
        try:
            raw_pkt, _ = build_query(domain, resolver.RECORD_TYPES[args.type])
            log.info(f"Generated hex payload trace: {raw_pkt.hex()}")
        except Exception as e:
            log.error(f"Malformed request generation blocked payload viewing: {e}")

    try:
        result = resolver.resolve(
            domain=domain,
            record_type=args.type,
            dns_server=args.server,
            use_cache=not args.no_cache,
            cache=cache,
        )
        print(format_result(result))
        return True
    except (DNSError, ConnectionError, ValueError, RecursionError) as e:
        log.error(str(e))
    except Exception as e:
        log.exception(f"Fatal unhandled breakdown thrown during runloop: {e}")

    return False

def main():
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.batch is None and args.domain is None:
        parser.error("Lacking execution context targeting domain argument.")

    log = setup_logging(args.verbose)
    cache = None if args.no_cache else DNSCache()

    resolver.SOCKET_TIMEOUT = args.timeout
    resolver.MAX_RETRIES = args.retries

    if args.batch:
        try:
            with open(args.batch, 'r', encoding='utf-8') as fh:
                raw_lines = fh.readlines()
        except FileNotFoundError:
            log.error(f"Supplied execution batch layout could not be located at the provided target stream: {args.batch}")
            sys.exit(1)
        except OSError as e:
            log.error(f"Access context exception denied read access: {e}")
            sys.exit(1)

        domains = [line.strip() for line in raw_lines if line.strip() and not line.strip().startswith('#')]

        success = 0
        for domain in domains:
            if resolve_single(domain, args, cache, log):
                success += 1
            print() 

        print(f"Aggregated batch stream resolution metrics completed {success} over {len(domains)} targets.")
    else:
        resolve_single(args.domain, args, cache, log)

    if cache is not None:
        log.info(f"Volatile cache status overview: {cache.stats()}")

if __name__ == '__main__':
    main()
