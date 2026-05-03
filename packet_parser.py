import struct
import socket

def decode_name(data: bytes, offset: int) -> tuple:
    """
    Decodes a domain name starting at 'offset' from the raw packet bytes.
    Handles pointer compression by chasing the offsets.
    """
    labels = []
    jumped = False
    original_offset = None
    visited = set()

    while True:
        if offset >= len(data):
            raise ValueError(f"Offset {offset} is out of bounds.")

        length_byte = data[offset]

        if length_byte == 0:
            if not jumped:
                offset += 1
            break

        # Check if the top two bits are set (indicating a pointer, >= 192)
        if (length_byte & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("Pointer is truncated.")

            if not jumped:
                original_offset = offset + 2

            pointer_offset = ((data[offset] & 0x3F) << 8) | data[offset + 1]

            # Prevent infinite loops from circular pointers
            if pointer_offset in visited:
                raise ValueError("Circular pointer loop detected in domain name.")
            visited.add(pointer_offset)

            offset = pointer_offset
            jumped = True
            continue

        label_len = length_byte
        if offset + 1 + label_len > len(data):
            raise ValueError(f"Label length {label_len} exceeds packet boundary.")

        label = data[offset + 1 : offset + 1 + label_len].decode('ascii', errors='replace')
        labels.append(label)
        offset += 1 + label_len

    return '.'.join(labels), original_offset if jumped else offset


def parse_rdata(data: bytes, offset: int, rdlength: int, rtype: int):
    """
    Parses resource record data into a usable Python type based on its DNS record type.
    """
    if rtype == 1: # A record
        if rdlength != 4:
            raise ValueError(f"Expected 4 bytes for A record, got {rdlength}.")
        return socket.inet_ntoa(data[offset : offset + 4])

    if rtype in (2, 5): # NS and CNAME records
        name, _ = decode_name(data, offset)
        return name

    if rtype == 15: # MX record
        if rdlength < 3:
            raise ValueError("MX record RDATA is missing the required preference or exchange field.")
        preference = struct.unpack('>H', data[offset : offset + 2])[0]
        exchange, _ = decode_name(data, offset + 2)
        return {'preference': preference, 'exchange': exchange}

    if rtype == 16: # TXT record
        parts = []
        end_offset = offset + rdlength
        current = offset
        
        # TXT records store strings sequentially, prefixed by their length
        while current < end_offset:
            str_len = data[current]
            current += 1
            if current + str_len > end_offset:
                raise ValueError("TXT string length exceeds RDATA boundaries.")
            
            parts.append(data[current : current + str_len].decode('utf-8', errors='replace'))
            current += str_len
            
        return ''.join(parts)

    if rtype == 28: # AAAA record
        if rdlength != 16:
            raise ValueError(f"Expected 16 bytes for AAAA record, got {rdlength}.")
        return socket.inet_ntop(socket.AF_INET6, data[offset : offset + 16])

    # Fallback to hex dump for unsupported types
    return data[offset : offset + rdlength].hex()


def parse_rr(data: bytes, offset: int) -> tuple:
    """
    Parses a single resource record (question/answer/authority) from the bytes.
    """
    name, offset = decode_name(data, offset)

    if offset + 10 > len(data):
        raise ValueError("Packet truncated before RR fixed fields could be read.")

    rtype, rclass, ttl, rdlength = struct.unpack('>HHIH', data[offset : offset + 10])
    offset += 10

    if offset + rdlength > len(data):
        raise ValueError("Packet truncated within RR data layer.")

    raw_rdata = data[offset : offset + rdlength]
    parsed_data = parse_rdata(data, offset, rdlength, rtype)
    offset += rdlength

    return {
        'name': name,
        'type': rtype,
        'class': rclass,
        'ttl': ttl,
        'data': parsed_data,
        'raw': raw_rdata,
    }, offset


def parse_response(data: bytes) -> dict:
    """
    Parses a complete DNS response packet into a dictionary representation.
    """
    if len(data) < 12:
        raise ValueError(f"Packet of size {len(data)} is too small for a valid DNS header.")

    header = struct.unpack('>HHHHHH', data[:12])
    pkt_id, flags, qdcount, ancount, nscount, arcount = header

    offset = 12
    result = {
        'id': pkt_id,
        'flags': flags,
        'qr': (flags >> 15) & 1,
        'opcode': (flags >> 11) & 0xF,
        'aa': (flags >> 10) & 1,
        'tc': (flags >> 9) & 1,
        'rd': (flags >> 8) & 1,
        'ra': (flags >> 7) & 1,
        'rcode': flags & 0xF,
        'qdcount': qdcount,
        'ancount': ancount,
        'nscount': nscount,
        'arcount': arcount,
        'questions': [],
        'answers': [],
        'authority': [],
        'additional': []
    }

    try:
        # Questions don't use the standard RR format because they lack TTL/RDLENGTH
        for _ in range(qdcount):
            qname, offset = decode_name(data, offset)
            if offset + 4 > len(data):
                raise ValueError("Packet truncated inside question section.")
            
            qtype, qclass = struct.unpack('>HH', data[offset : offset + 4])
            offset += 4
            result['questions'].append({'name': qname, 'type': qtype, 'class': qclass})

        for _ in range(ancount):
            rr, offset = parse_rr(data, offset)
            result['answers'].append(rr)

        for _ in range(nscount):
            rr, offset = parse_rr(data, offset)
            result['authority'].append(rr)

        for _ in range(arcount):
            rr, offset = parse_rr(data, offset)
            result['additional'].append(rr)

    except struct.error as e:
        raise ValueError(f"Malformed DNS packet layout: {e}") from e
    except IndexError as e:
        raise ValueError(f"Out of bounds mapping error in DNS packet: {e}") from e

    return result
