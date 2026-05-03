import struct
import socket

def decode_name(data: bytes, offset: int) -> tuple:
    # decodes domain names, taking pointer compression into account
    labels = []
    jumped = False
    original_offset = None
    visited = set()

    while True:
        if offset >= len(data):
            raise ValueError(f"ran past end of packet at offset {offset}")

        length_byte = data[offset]

        # reached the end of the name
        if length_byte == 0:
            if not jumped:
                offset += 1
            break

        # pointer compression Check - top two bits are set
        if (length_byte & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("pointer is truncated")

            if not jumped:
                original_offset = offset + 2

            pointer_target = ((data[offset] & 0x3F) << 8) | data[offset + 1]

            # infinite loop protection
            if pointer_target in visited:
                raise ValueError("pointer loop detected")
            visited.add(pointer_target)

            offset = pointer_target
            jumped = True
            continue

        label_len = length_byte
        if offset + 1 + label_len > len(data):
            raise ValueError("label length goes out of bounds")

        label = data[offset + 1 : offset + 1 + label_len].decode('ascii', errors='replace')
        labels.append(label)
        offset += 1 + label_len

    final_offset = original_offset if jumped else offset
    name = '.'.join(labels)

    return name, final_offset


def parse_rdata(data: bytes, offset: int, rdlength: int, rtype: int):
    # parse the actual data based on what type of record it is
    if rtype == 1:  # A record (IPv4)
        if rdlength != 4:
            raise ValueError("A record must be 4 bytes")
        return socket.inet_ntoa(data[offset : offset + 4])

    if rtype == 2:  # NS record
        name, _ = decode_name(data, offset)
        return name

    if rtype == 5:  # CNAME record
        name, _ = decode_name(data, offset)
        return name

    if rtype == 15:  # MX record
        if rdlength < 3:
            raise ValueError("MX record too short")
        # MX has a preference value before the domain
        preference = struct.unpack('>H', data[offset : offset + 2])[0]
        exchange, _ = decode_name(data, offset + 2)
        return {'preference': preference, 'exchange': exchange}

    if rtype == 16:  # TXT record
        txt_parts = []
        end = offset + rdlength
        pos = offset
        # TXT records can be split into multiple chunks
        while pos < end:
            txt_len = data[pos]
            pos += 1
            if pos + txt_len > end:
                raise ValueError("TXT string goes out of bounds")
            txt_parts.append(
                data[pos : pos + txt_len].decode('utf-8', errors='replace')
            )
            pos += txt_len
        return ''.join(txt_parts)

    if rtype == 28:  # AAAA record (IPv6)
        if rdlength != 16:
            raise ValueError("AAAA record must be 16 bytes")
        return socket.inet_ntop(socket.AF_INET6, data[offset : offset + 16])

    # fallback for stuff we don't handle
    return data[offset : offset + rdlength].hex()


def parse_rr(data: bytes, offset: int) -> tuple:
    # parses a complete resource record starting from offset
    name, offset = decode_name(data, offset)

    if offset + 10 > len(data):
        raise ValueError("packet truncated inside RR fields")

    # read TYPE, CLASS, TTL, and RDLENGTH
    rtype, rclass, ttl, rdlength = struct.unpack(
        '>HHIH', data[offset : offset + 10]
    )
    offset += 10

    if offset + rdlength > len(data):
        raise ValueError("RDATA is larger than packet length")

    rdata_raw = data[offset : offset + rdlength]
    parsed_data = parse_rdata(data, offset, rdlength, rtype)
    offset += rdlength

    rr = {
        'name':  name,
        'type':  rtype,
        'class': rclass,
        'ttl':   ttl,
        'data':  parsed_data,
        'raw':   rdata_raw,
    }

    return rr, offset


def parse_response(data: bytes) -> dict:
    # take a raw DNS response and turn it into a readable dict
    try:
        if len(data) < 12:
            raise ValueError("packet is smaller than the minimum 12 byte header")

        (pkt_id, flags, qdcount, ancount,
         nscount, arcount) = struct.unpack('>HHHHHH', data[:12])

        # extract flag bits
        qr     = (flags >> 15) & 0x1
        opcode = (flags >> 11) & 0xF
        aa     = (flags >> 10) & 0x1
        tc     = (flags >> 9)  & 0x1
        rd     = (flags >> 8)  & 0x1
        ra     = (flags >> 7)  & 0x1
        rcode  = flags & 0xF

        offset = 12

        # parse questions
        questions = []
        for _ in range(qdcount):
            qname, offset = decode_name(data, offset)
            if offset + 4 > len(data):
                raise ValueError("truncated question section")

            qtype, qclass = struct.unpack('>HH', data[offset : offset + 4])
            offset += 4
            questions.append({'name': qname, 'type': qtype, 'class': qclass})

        # parse the answers
        answers = []
        for _ in range(ancount):
            rr, offset = parse_rr(data, offset)
            answers.append(rr)

        # parse authority stuff
        authority = []
        for _ in range(nscount):
            rr, offset = parse_rr(data, offset)
            authority.append(rr)

        # parse additional records
        additional = []
        for _ in range(arcount):
            rr, offset = parse_rr(data, offset)
            additional.append(rr)

        return {
            'id':         pkt_id,
            'flags':      flags,
            'qr':         qr,
            'opcode':     opcode,
            'aa':         aa,
            'tc':         tc,
            'rd':         rd,
            'ra':         ra,
            'rcode':      rcode,
            'qdcount':    qdcount,
            'ancount':    ancount,
            'nscount':    nscount,
            'arcount':    arcount,
            'questions':  questions,
            'answers':    answers,
            'authority':  authority,
            'additional': additional,
        }

    except struct.error as e:
        raise ValueError(f"struct error while parsing: {e}") from e
    except IndexError as e:
        raise ValueError(f"index error during parsing: {e}") from e
