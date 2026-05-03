import struct
import random

def encode_domain_name(domain: str) -> bytes:
    """
    Encodes a domain name into DNS wire format labels.
    Example: 'foo.com' -> b'\x03foo\x03com\x00'
    """
    if not domain or domain.isspace():
        raise ValueError("Domain cannot be empty.")

    # Drop the trailing dot if it's an FQDN
    domain = domain.strip().rstrip('.')
    if not domain:
        raise ValueError("Domain is empty after stripping trailing dot.")

    encoded = b''
    for label in domain.split('.'):
        if not label:
            raise ValueError(f"Empty label found in '{domain}'.")
        if len(label) > 63:
            raise ValueError(f"Label '{label}' exceeds the 63-byte max.")
        
        encoded += struct.pack('B', len(label)) + label.encode('ascii')

    # Terminate with a null byte
    encoded += b'\x00'

    if len(encoded) > 255:
        raise ValueError("Total encoded domain name exceeds 255 bytes.")

    return encoded


def build_query(domain: str, record_type: int, query_id: int = None) -> tuple:
    """
    Constructs a complete DNS query packet.
    Returns the raw packet bytes and the query ID used.
    """
    query_id = query_id if query_id is not None else random.randint(0, 0xFFFF)

    # RD (Recursion Desired) bit is 1. All others 0 for standard query.
    flags = 0x0100
    
    # We are asking exactly one question.
    qdcount = 1
    ancount = 0
    nscount = 0
    arcount = 0

    header = struct.pack(
        '>HHHHHH',
        query_id, flags, qdcount, ancount, nscount, arcount
    )

    qname = encode_domain_name(domain)
    qtype = struct.pack('>H', record_type)
    qclass = struct.pack('>H', 1) # IN protocol class

    return header + qname + qtype + qclass, query_id
