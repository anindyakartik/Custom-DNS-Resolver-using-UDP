import struct
import random

def encode_domain_name(domain: str) -> bytes:
    # Converts something like www.example.com to \x03www\x07example\x03com\x00
    if not domain or domain.isspace():
        raise ValueError("domain can't be empty")

    # get rid of trailing dot just in case someone passed an FQDN
    domain = domain.strip().rstrip('.')

    if not domain:
        raise ValueError("domain string is empty after stripping")

    labels = domain.split('.')
    encoded = b''

    for label in labels:
        if not label:
            raise ValueError(f"empty label in '{domain}'")
        if len(label) > 63:
            # dns labels can't be longer than 63 chars
            raise ValueError(f"label '{label}' is too long (over 63 bytes)")

        encoded += struct.pack('B', len(label)) + label.encode('ascii')

    # everything needs to end with a null byte
    encoded += b'\x00'

    if len(encoded) > 255:
        raise ValueError("encoded name exceeds 255 bytes limit")

    return encoded


def build_query(domain: str, record_type: int, query_id: int = None) -> tuple:
    # builds the raw packet for a dns query
    if query_id is None:
        query_id = random.randint(0, 0xFFFF)

    # set RD=1 for recursion desired
    flags   = 0x0100
    qdcount = 1
    ancount = 0
    nscount = 0
    arcount = 0

    # 12-byte header
    header = struct.pack(
        '>HHHHHH',
        query_id, flags, qdcount, ancount, nscount, arcount
    )

    qname  = encode_domain_name(domain)
    qtype  = struct.pack('>H', record_type)
    # IN class is always 1
    qclass = struct.pack('>H', 1) 

    packet = header + qname + qtype + qclass

    return packet, query_id
