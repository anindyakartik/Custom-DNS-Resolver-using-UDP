import argparse
import sys
import logging
import os

import resolver
from resolver import DNSError
from cache import DNSCache
from packet_builder import build_query

def setup_logging(verbose: bool = False) -> logging.Logger:
    # sets up our custom logger. prints to stdout and also keeps a log file.
    log = logging.getLogger('dns_resolver')
    log.setLevel(logging.DEBUG)

    # don't duplicate handlers if we already have them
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
    # simply grabs the CLI arguments
    parser = argparse.ArgumentParser(description='Custom DNS Resolver — resolves DNS records using raw UDP')
    parser.add_argument('domain', nargs='?', help='Domain name to resolve (e.g. google.com)')
    parser.add_argument('-t', '--type', default='A', choices=['A', 'AAAA', 'MX', 'CNAME', 'TXT', 'NS'], help='DNS record type (default: A)')
    parser.add_argument('-s', '--server', default='8.8.8.8', help='DNS server IP address (default: 8.8.8.8)')
    parser.add_argument('--no-cache', action='store_true', help='Disable the local in-memory cache')
    parser.add_argument('--timeout', type=float, default=3.0, help='Socket timeout in seconds (default: 3.0)')
    parser.add_argument('--retries', type=int, default=3, help='Number of retry attempts (default: 3)')
    parser.add_argument('-v', '--verbose', action='store_true', help='Enable DEBUG-level console output')
    parser.add_argument('--batch', metavar='FILE', help='Path to a text file of domains (one per line) to resolve in bulk')
    parser.add_argument('--show-raw', action='store_true', help='Print the raw query packet bytes (hex)')
    return parser

def _format_record_data(rr: dict) -> str:
    # figures out how to display the record depending on its type
    rtype = rr['type']
    data = rr['data']

    # standard IPs and strings
    if rtype in (1, 2, 5, 28):
        return str(data)

    # MX has a preference value
    if rtype == 15:
        return f"{data['preference']} {data['exchange']}"

    # cap TXT length so it doesn't break the formatting
    if rtype == 16:
        text = str(data)
        return text[:57] + '...' if len(text) > 60 else text

    return str(data)

def format_result(result: dict) -> str:
    # makes the output look nice and tabular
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
    # handles a single resolution and manages any errors that crop up
    log.info(f"Resolving {domain} ({args.type}) via {args.server}…")

    if args.show_raw:
        try:
            raw_pkt, _ = build_query(domain, resolver.RECORD_TYPES[args.type])
            log.info(f"Query packet (hex): {raw_pkt.hex()}")
        except Exception as e:
            log.error(f"Couldn't build raw query to show: {e}")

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
        log.exception(f"Something completely unexpected broke: {e}")

    return False

def main():
    # start everything
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.batch is None and args.domain is None:
        parser.error("You need to give a domain or pass a batch file with --batch")

    log = setup_logging(args.verbose)
    cache = None if args.no_cache else DNSCache()

    # set up the resolver values based on what the user asked
    resolver.SOCKET_TIMEOUT = args.timeout
    resolver.MAX_RETRIES = args.retries

    if args.batch:
        try:
            with open(args.batch, 'r', encoding='utf-8') as fh:
                raw_lines = fh.readlines()
        except FileNotFoundError:
            log.error(f"Couldn't find the batch file: {args.batch}")
            sys.exit(1)
        except OSError as e:
            log.error(f"Failed to read batch file: {e}")
            sys.exit(1)

        # grab valid lines, skipping comments
        domains = [line.strip() for line in raw_lines if line.strip() and not line.strip().startswith('#')]

        success = 0
        for domain in domains:
            if resolve_single(domain, args, cache, log):
                success += 1
            print() 

        print(f"Resolved {success}/{len(domains)} domains.")
    else:
        resolve_single(args.domain, args, cache, log)

    if cache is not None:
        log.info(f"Cache stats: {cache.stats()}")

if __name__ == '__main__':
    main()
