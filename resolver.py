import socket
import logging
import datetime

from packet_builder import build_query
from packet_parser import parse_response
from cache import DNSCache

DEFAULT_DNS_SERVER  = '8.8.8.8'
FALLBACK_DNS_SERVER = '1.1.1.1'
DNS_PORT            = 53
SOCKET_TIMEOUT      = 3.0
MAX_RETRIES         = 3
MAX_CNAME_DEPTH     = 10
UDP_MAX_PACKET_SIZE = 512

RECORD_TYPES = {
    'A':     1,
    'NS':    2,
    'CNAME': 5,
    'MX':    15,
    'TXT':   16,
    'AAAA':  28,
}

RCODE_DESCRIPTIONS = {
    0: 'No error',
    1: 'Format error',
    2: 'Server failure',
    3: 'Non-existent domain (NXDOMAIN)',
    4: 'Not implemented',
    5: 'Query refused',
}

logger = logging.getLogger('dns_resolver')

class DNSError(Exception):
    pass

def send_udp_query(packet: bytes, server: str = DEFAULT_DNS_SERVER, port: int = DNS_PORT, timeout: float = SOCKET_TIMEOUT, retries: int = MAX_RETRIES) -> bytes:
    """
    Submits the raw packet stream over UDP to the specified server, handling retry loops.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)

    try:
        for attempt in range(1, retries + 1):
            try:
                logger.debug(f"Attempting query sent to {server}:{port} (Attempt {attempt}/{retries})")
                sock.sendto(packet, (server, port))
                response, addr = sock.recvfrom(4096)
                logger.debug(f"Received boundary of size {len(response)} bytes from {addr[0]}")
                return response
            except socket.timeout:
                logger.warning(f"Connection timeout during attempt {attempt} to {server}")
            except socket.error as e:
                logger.warning(f"Socket fault encountered connecting to {server}: {e}")

        raise ConnectionError(f"Exhausted connection attempt pool for {server}:{port}")
    finally:
        sock.close()


def build_result(domain: str, record_type: str, records: list, from_cache: bool = False) -> dict:
    return {
        'domain': domain,
        'record_type': record_type,
        'records': records,
        'from_cache': from_cache,
        'count': len(records),
        'timestamp': datetime.datetime.utcnow().isoformat(),
    }


def resolve(domain: str, record_type: str = 'A', dns_server: str = DEFAULT_DNS_SERVER, use_cache: bool = True, cache: DNSCache = None, _cname_depth: int = 0) -> dict:
    """
    Evaluates the target domain down to direct record matches.
    Capable of querying external servers and tracing recursive aliases via CNAME parsing.
    """
    domain = domain.strip().lower()
    if not domain:
        raise ValueError("Domain query target cannot be null or empty.")

    record_type = record_type.strip().upper()
    if record_type not in RECORD_TYPES:
        raise ValueError(f"Requested record type protocol mapping missing: {record_type}")

    if _cname_depth > MAX_CNAME_DEPTH:
        raise RecursionError(f"Chain resolution threshold reached mapping CNAMEs for {domain}")

    type_int = RECORD_TYPES[record_type]

    if use_cache and cache is not None:
        cached = cache.get(domain, type_int)
        if cached is not None:
            logger.info(f"Using cached resolver outcome for {domain} ({record_type})")
            return build_result(domain, record_type, cached, from_cache=True)

    packet, query_id = build_query(domain, type_int)
    logger.debug(f"Constructed DNS header reference 0x{query_id:04X} targeting {domain} {record_type}")

    raw_response = None
    try:
        raw_response = send_udp_query(packet, server=dns_server, timeout=SOCKET_TIMEOUT, retries=MAX_RETRIES)
    except ConnectionError as e1:
        if dns_server != FALLBACK_DNS_SERVER:
            logger.warning(f"Failed to query {dns_server}, redirecting traffic to {FALLBACK_DNS_SERVER}...")
            try:
                raw_response = send_udp_query(packet, server=FALLBACK_DNS_SERVER, timeout=SOCKET_TIMEOUT, retries=MAX_RETRIES)
            except ConnectionError as e2:
                raise ConnectionError(f"Complete network failure for query ({dns_server} & {FALLBACK_DNS_SERVER})") from e2
        else:
            raise

    response = parse_response(raw_response)

    if response['id'] != query_id:
        raise ValueError(f"Transaction ID offset. Sent index 0x{query_id:04X}, received index 0x{response['id']:04X}")

    if response['qr'] != 1:
        raise ValueError("Returned buffer contains a query trace instead of a valid DNS response.")

    if response['tc'] == 1:
        logger.warning(f"Truncation bit flagged in payload. Dropped segment values possible on resolution {domain}")

    rcode = response['rcode']
    if rcode != 0:
        desc = RCODE_DESCRIPTIONS.get(rcode, f'Unknown RCODE definition block {rcode}')
        raise DNSError(f"Non-OK state returned from DNS routing: {desc}")

    answers = response['answers']
    if not answers:
        raise DNSError(f"Zero record entities listed in authority/answers for protocol {record_type}")

    # Process direct record outputs vs CNAME indirection
    target_records = [rr for rr in answers if rr['type'] == type_int]
    cname_records = [rr for rr in answers if rr['type'] == RECORD_TYPES['CNAME']]

    if not target_records and cname_records:
        cname_target = cname_records[0]['data']
        logger.info(f"Matched CNAME alias routing from {domain} pointing toward {cname_target}")
        # Recurse and expand depth counter until standard type returned
        return resolve(cname_target, record_type, dns_server, use_cache, cache, _cname_depth + 1)

    if not target_records and not cname_records:
        raise DNSError(f"Lacking target match capability for endpoint protocol {record_type}")

    if use_cache and cache is not None and target_records:
        min_ttl = min(rr['ttl'] for rr in target_records)
        cache.put(domain, type_int, target_records, min_ttl)
        logger.debug(f"Committed successful resolve action caching scheme (ttl: {min_ttl}s)")

    return build_result(domain, record_type, target_records, from_cache=False)
