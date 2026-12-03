"""TP 6.1 / 6.2 - list every 802.11 frame of a pcap.

The capture is Radiotap-encapsulated, so building Dot11(raw_bytes) by hand (as in
the lab sheet) mis-parses the packets. PcapReader picks the right link layer.

Usage: python src/read_pcap.py --pcap data/Wireshark_802_11.pcap
"""
import argparse
import os
import sys

from scapy.layers.dot11 import Dot11
from scapy.utils import PcapReader


def process_pcap(file_name: str) -> None:
    print(f"Opening {file_name}...")
    for number, pkt in enumerate(PcapReader(file_name), start=1):
        if pkt.haslayer(Dot11):
            print(f"{number:>5}  {pkt.getlayer(Dot11).mysummary()}")
        else:
            print(f"{number:>5}  (no 802.11 layer) {pkt.summary()}")


def main() -> int:
    parser = argparse.ArgumentParser(description="PCAP reader")
    parser.add_argument("--pcap", metavar="<pcap file name>", required=True,
                        help="pcap file to parse")
    args = parser.parse_args()
    if not os.path.isfile(args.pcap):
        print(f'"{args.pcap}" does not exist', file=sys.stderr)
        return 1
    process_pcap(args.pcap)
    return 0


if __name__ == "__main__":
    sys.exit(main())
