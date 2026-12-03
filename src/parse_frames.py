"""TP 6.3 - print the 802.11 MAC header fields of each frame.

Usage: python src/parse_frames.py --pcap data/Wireshark_802_11.pcap [--limit 20]
"""
import argparse
import os
import sys

from scapy.layers.dot11 import Dot11
from scapy.utils import PcapReader

TYPES = {0: "Management", 1: "Control", 2: "Data", 3: "Extension"}


def parse(number: int, frame) -> None:
    d = frame.getlayer(Dot11)
    fc = int(d.FCfield)
    print(f"--- frame {number} ---")
    print("Type/Subtype:", TYPES.get(d.type, d.type), "/", d.subtype)
    print("ToDS:", bool(fc & 0b00000001))
    print("FromDS:", bool(fc & 0b00000010))
    print("More Fragments:", bool(fc & 0b00000100))
    print("Retry:", bool(fc & 0b00001000))
    print("Protected (WEP/WPA):", bool(fc & 0b01000000))
    print("dest MAC (addr1):", d.addr1)
    print("src MAC  (addr2):", d.addr2)
    print("BSSID    (addr3):", d.addr3)
    print("Duration/ID:", d.ID)
    print("Sequence Control:", d.SC)
    print()


def main() -> int:
    parser = argparse.ArgumentParser(description="802.11 MAC header parser")
    parser.add_argument("--pcap", required=True, help="pcap file to parse")
    parser.add_argument("--limit", type=int, default=0,
                        help="stop after N frames (0 = all)")
    args = parser.parse_args()
    if not os.path.isfile(args.pcap):
        print(f'"{args.pcap}" does not exist', file=sys.stderr)
        return 1
    for number, pkt in enumerate(PcapReader(args.pcap), start=1):
        if pkt.haslayer(Dot11):
            parse(number, pkt)
        if args.limit and number >= args.limit:
            break
    return 0


if __name__ == "__main__":
    sys.exit(main())
