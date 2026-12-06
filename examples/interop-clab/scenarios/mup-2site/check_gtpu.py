#!/usr/bin/env python3
"""Check the TEID and QFI of the downlink GTP-U packets in a tcpdump pcap.

Standard-library only (no scapy), so it runs in a bare alpine container next to
send_gtpu.py. It reads a classic pcap written by `tcpdump -w`, keeps the
IPv4/UDP G-PDUs (GTP-U message type 0xFF) sent to <dst>:2152, and reads the
TEID from the GTP-U header and the QFI from the PDU Session Container
extension header (type 0x85, QFI in the low 6 bits of its second octet,
3GPP TS 38.415).

Exit status: 0 when at least one such packet was captured and every one of
them carries the expected TEID and QFI, 1 otherwise, 2 when the file cannot be
read. Every run prints the count per (source, destination, TEID, QFI), so a
failure shows what was seen next to what was expected.
"""
import argparse
import collections
import socket
import struct
import sys

GTPU_PORT = 2152
GTPU_GPDU = 0xFF
EXT_PDU_SESSION = 0x85

# pcap linktype -> (link header length, offset of the 2-byte protocol field).
LINKTYPES = {
    1: (14, 12),     # EN10MB (Ethernet II; 802.1Q/802.1ad tags handled below)
    101: (0, None),  # RAW (starts at the IP header)
    113: (16, 14),   # LINUX_SLL (tcpdump -i any, libpcap < 1.10)
    276: (20, 0),    # LINUX_SLL2 (tcpdump -i any)
}
VLAN_TPIDS = (0x8100, 0x88A8)


class PcapError(Exception):
    pass


def read_pcap(path):
    """Return (linktype, [frame bytes]) for a classic pcap file."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise PcapError("%s: %d bytes, too short for a pcap header" % (path, len(data)))
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    elif magic == b"\x0a\x0d\x0d\x0a":
        raise PcapError("%s is pcapng; write it with plain `tcpdump -w`" % path)
    else:
        raise PcapError("%s: unknown pcap magic %s" % (path, magic.hex()))
    linktype = struct.unpack(endian + "I", data[20:24])[0] & 0x0FFFFFFF
    frames = []
    off = 24
    while off + 16 <= len(data):
        incl_len = struct.unpack(endian + "I", data[off + 8:off + 12])[0]
        off += 16
        frames.append(data[off:off + incl_len])
        off += incl_len
    return linktype, frames


def ip_payload(frame, linktype):
    """Return the IPv4 packet inside a link-layer frame, or None."""
    if linktype not in LINKTYPES:
        raise PcapError("unsupported pcap linktype %d" % linktype)
    hdr_len, proto_off = LINKTYPES[linktype]
    if proto_off is None:
        return frame if frame[:1] and frame[0] >> 4 == 4 else None
    if len(frame) < hdr_len:
        return None
    proto = struct.unpack("!H", frame[proto_off:proto_off + 2])[0]
    if linktype == 1:
        while proto in VLAN_TPIDS and len(frame) >= hdr_len + 4:
            proto = struct.unpack("!H", frame[hdr_len + 2:hdr_len + 4])[0]
            hdr_len += 4
    return frame[hdr_len:] if proto == 0x0800 else None


def parse_gtpu(gtp):
    """Return (message type, TEID, QFI or None) of a GTP-U header, or None."""
    if len(gtp) < 8:
        return None
    flags, msg_type, _length, teid = struct.unpack("!BBHI", gtp[:8])
    if flags >> 5 != 1 or not flags & 0x10:  # version 1, protocol type GTP
        return None
    qfi = None
    if flags & 0x07:  # E, S or PN: the 4-byte optional field follows
        if len(gtp) < 12:
            return None
        next_ext = gtp[11] if flags & 0x04 else 0
        off = 12
        while next_ext:
            if off >= len(gtp) or gtp[off] == 0:
                return None
            ext_len = gtp[off] * 4
            if off + ext_len > len(gtp):
                return None
            if next_ext == EXT_PDU_SESSION:
                qfi = gtp[off + 2] & 0x3F
            next_ext = gtp[off + ext_len - 1]
            off += ext_len
    return msg_type, teid, qfi


def downlink_gpdus(frames, linktype, dst):
    """Yield (src, TEID, QFI) of each G-PDU sent to dst:2152.

    A GTP-U header that cannot be parsed yields (src, None, None), so it counts
    as a mismatch instead of disappearing from the result.
    """
    for frame in frames:
        ip = ip_payload(frame, linktype)
        if ip is None or len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17:
            continue
        if struct.unpack("!H", ip[6:8])[0] & 0x1FFF:  # non-first fragment
            continue
        if socket.inet_ntoa(ip[16:20]) != dst:
            continue
        udp = ip[(ip[0] & 0x0F) * 4:]
        if len(udp) < 8 or struct.unpack("!H", udp[2:4])[0] != GTPU_PORT:
            continue
        src = socket.inet_ntoa(ip[12:16])
        gtp = parse_gtpu(udp[8:])
        if gtp is None:
            yield src, None, None
        elif gtp[0] == GTPU_GPDU:
            yield src, gtp[1], gtp[2]


def main():
    p = argparse.ArgumentParser(description="Check the TEID/QFI of downlink GTP-U in a pcap")
    p.add_argument("pcap", help="pcap written by tcpdump -w")
    p.add_argument("--dst", required=True, help="gNB IPv4 address (outer destination)")
    p.add_argument("--teid", required=True, type=lambda x: int(x, 0),
                   help="expected TEID (hex or decimal)")
    p.add_argument("--qfi", required=True, type=int,
                   help="expected QFI (0 also matches a packet without a PDU Session Container)")
    args = p.parse_args()

    try:
        linktype, frames = read_pcap(args.pcap)
        seen = collections.Counter(downlink_gpdus(frames, linktype, args.dst))
    except (OSError, PcapError) as e:
        print("check_gtpu: %s" % e)
        return 2

    want_qfi = (args.qfi, None) if args.qfi == 0 else (args.qfi,)
    total = sum(seen.values())
    bad = sum(n for (_src, teid, qfi), n in seen.items()
              if teid != args.teid or qfi not in want_qfi)
    print("expected TEID=0x%08x (%d) QFI=%d; %d frames, %d G-PDUs to %s:%d, %d mismatched" %
          (args.teid, args.teid, args.qfi, len(frames), total, args.dst, GTPU_PORT, bad))
    for (src, teid, qfi), n in sorted(seen.items(), key=lambda kv: -kv[1]):
        if teid is None:
            print("  seen %d x %s -> %s malformed GTP-U header" % (n, src, args.dst))
            continue
        print("  seen %d x %s -> %s TEID=0x%08x (%d) QFI=%s" %
              (n, src, args.dst, teid, teid, "none" if qfi is None else qfi))
    return 0 if total and not bad else 1


if __name__ == "__main__":
    sys.exit(main())
