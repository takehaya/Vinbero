"""Compare the same CE echo request on the two sides of the Linux uN."""

import subprocess
import sys
from contextlib import ExitStack
from ipaddress import IPv4Address, IPv6Address


def capture(stack, lab, interface):
    # Match the whole block so that plain forwarding to the service SID
    # is captured too. Wait for tcpdump to attach before sending the ping.
    proc = stack.enter_context(subprocess.Popen(
        ["docker", "exec", f"{lab}-core", "timeout", "12", "tcpdump",
         "-ni", interface, "-c", "1", "-w", "-", "ip6 and dst net fd00:200::/32"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ))
    for line in proc.stderr:
        if b"listening on" in line:
            return proc
        print(line.decode(), end="", file=sys.stderr)
    sys.exit(f"{interface}: tcpdump did not attach")


def read_packet(proc, interface):
    data, err = proc.communicate()
    if proc.returncode or len(data) < 24 + 16 + 14 + 40:
        sys.exit(f"{interface}: missing or short capture ({len(data)} bytes) {err.decode()}")
    # tcpdump -c 1 on an Ethernet veth: pcap file header, record header, Ethernet.
    packet = data[24 + 16 + 14:]
    print(f"{interface}: DA={IPv6Address(packet[24:40])} next={packet[6]} "
          f"IPv6 bytes={len(packet)} payload={int.from_bytes(packet[4:6], 'big')}")
    return packet


def check(packet, interface, destination, srh):
    # ping -s 56 gives 20 IPv4 + 8 ICMP + 56 data bytes.
    payload_len = 84 + len(srh)
    expected = (IPv6Address(destination), 43 if srh else 4, payload_len, 40 + payload_len)
    observed = (IPv6Address(packet[24:40]), packet[6], int.from_bytes(packet[4:6], "big"), len(packet))
    if observed != expected or packet[40:40 + len(srh)] != srh:
        sys.exit(f"{interface}: expected {expected} SRH={srh.hex()}, got {packet.hex()}")
    inner = packet[40 + len(srh):]
    if (inner[0] != 0x45 or int.from_bytes(inner[2:4], "big") != 84 or
            inner[9] != 1 or inner[20] != 8 or
            IPv4Address(inner[12:16]) != IPv4Address("10.1.0.10") or
            IPv4Address(inner[16:20]) != IPv4Address("10.2.0.10")):
        sys.exit(f"{interface}: expected Tokyo to Osaka IPv4 echo request, got {inner.hex()}")
    return inner


def main(lab, mode):
    with ExitStack() as stack:
        before = capture(stack, lab, "eth1")
        after = capture(stack, lab, "eth2")
        ping = subprocess.run(["docker", "exec", f"{lab}-ce-tokyo", "ping",
                               "-s", "56", "-c", "1", "-W", "3", "10.2.0.10"])
        ingress = read_packet(before, "eth1")
        egress = read_packet(after, "eth2")

    service = "fd00:200:2:1::"
    if mode == "folded":
        request = check(ingress, "eth1", "fd00:200:3:2:1::", b"")
        forwarded = check(egress, "eth2", service, b"")
    else:
        # Reduced SRH: one entry at index 0, Segments Left goes from 1 to 0.
        sid = IPv6Address(service).packed
        request = check(ingress, "eth1", "fd00:200:3::", bytes([4, 2, 4, 1, 0, 0, 0, 0]) + sid)
        forwarded = check(egress, "eth2", service, bytes([4, 2, 4, 0, 0, 0, 0, 0]) + sid)
    if request != forwarded:
        sys.exit("The inner packets differ across the core")
    ping.check_returncode()


if __name__ == "__main__":
    main(*sys.argv[1:])
