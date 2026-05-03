import socket
import logging
import datetime
import random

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
    # custom exception so we know it's a dns related issue
    pass

def send_udp_query(packet: bytes, server: str = DEFAULT_DNS_SERVER, port: int = DNS_PORT, timeout: float = SOCKET_TIMEOUT, retries: int = MAX_RETRIES) -> bytes:
    # simply shoots the udp packet to the given server and port, dealing with timeouts and retries
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)

    try:
        for attempt in range(1, retries + 1):
            try:
                logger.debug(f"attempt {attempt}/{retries} to {server}:{port}")
                sock.sendto(packet, (server, port))
                response, addr = sock.recvfrom(4096)
                logger.debug(f"received {len(response)} bytes from {addr[0]}")
                return response
            except socket.timeout:
                logger.warning(f"timeout on attempt {attempt} to {server}")
            except socket.error as e:
                logger.warning(f"socket error on attempt {attempt} to {server}: {e}")

        raise ConnectionError(f"failed to get a response from {server}:{port} after {retries} tries")
    finally:
        sock.close()


def build_result(domain: str, record_type: str, records: list, from_cache: bool = False) -> dict:
    # standardises the output format for the cli
    return {
        'domain': domain,
        'record_type': record_type,
        'records': records,
        'from_cache': from_cache,
        'count': len(records),
        'timestamp': datetime.datetime.utcnow().isoformat(),
    }


def resolve(domain: str, record_type: str = 'A', dns_server: str = DEFAULT_DNS_SERVER, use_cache: bool = True, cache: DNSCache = None, _cname_depth: int = 0) -> dict:
    # core logic that glues everything together
    domain = domain.strip().lower()
    if not domain:
        raise ValueError("empty domain")

    record_type = record_type.strip().upper()
    if record_type not in RECORD_TYPES:
        raise ValueError(f"unknown record type {record_type}")

    if _cname_depth > MAX_CNAME_DEPTH:
        raise RecursionError(f"hit the max cname depth of {MAX_CNAME_DEPTH} for {domain}")

    type_int = RECORD_TYPES[record_type]

    # grab from cache if available
    if use_cache and cache is not None:
        cached = cache.get(domain, type_int)
        if cached is not None:
            logger.info(f"[CACHE HIT] {domain} {record_type}")
            return build_result(domain, record_type, cached, from_cache=True)

    # make the query packet
    packet, query_id = build_query(domain, type_int)
    logger.debug(f"built query 0x{query_id:04X} for {domain} {record_type}")
    logger.debug(f"query hex: {packet.hex()}")

    raw_response = None
    try:
        raw_response = send_udp_query(packet, server=dns_server, timeout=SOCKET_TIMEOUT, retries=MAX_RETRIES)
    except ConnectionError as e1:
        # try fallback if main server fails and it's not the fallback itself
        if dns_server != FALLBACK_DNS_SERVER:
            logger.warning(f"{dns_server} went down, trying fallback {FALLBACK_DNS_SERVER}")
            try:
                raw_response = send_udp_query(packet, server=FALLBACK_DNS_SERVER, timeout=SOCKET_TIMEOUT, retries=MAX_RETRIES)
            except ConnectionError as e2:
                raise ConnectionError(f"both primary ({dns_server}) and fallback ({FALLBACK_DNS_SERVER}) failed") from e2
        else:
            raise

    logger.debug(f"response hex: {raw_response.hex()}")
    response = parse_response(raw_response)

    if response['id'] != query_id:
        raise ValueError(f"id mismatch - sent 0x{query_id:04X} but got 0x{response['id']:04X}")

    if response['qr'] != 1:
        raise ValueError("packet seems to be a query instead of a response")

    if response['tc'] == 1:
        logger.warning(f"response for {domain} was truncated (TCP fallback is skipped for now)")

    rcode = response['rcode']
    if rcode != 0:
        desc = RCODE_DESCRIPTIONS.get(rcode, f'unknown error {rcode}')
        raise DNSError(f"failed to resolve {domain}: {desc}")

    answers = response['answers']
    if not answers:
        raise DNSError(f"no {record_type} records found for {domain}")

    # separate what we asked for from the cnames
    target_records = [rr for rr in answers if rr['type'] == type_int]
    cname_records = [rr for rr in answers if rr['type'] == RECORD_TYPES['CNAME']]

    # if we got a cname but no direct answer, follow the rabbit hole
    if not target_records and cname_records:
        cname_target = cname_records[0]['data']
        logger.info(f"[CNAME] {domain} points to {cname_target}, following...")
        return resolve(cname_target, record_type, dns_server, use_cache, cache, _cname_depth + 1)

    if not target_records and not cname_records:
        raise DNSError(f"couldn't find {record_type} or CNAME for {domain}")

    # squirrel it away for later if caching is on
    if use_cache and cache is not None and target_records:
        min_ttl = min(rr['ttl'] for rr in target_records)
        cache.put(domain, type_int, target_records, min_ttl)
        logger.debug(f"[CACHE STORE] {domain} {record_type} (ttl: {min_ttl}s)")

    return build_result(domain, record_type, target_records, from_cache=False)
