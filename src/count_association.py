"""TP 6.4 - count association attempts (Association Request frames).

Management frames: type 0. Subtypes: 0 Assoc Req, 1 Assoc Resp,
2 Reassoc Req, 3 Reassoc Resp.

Usage: python src/count_association.py --pcap data/Wireshark_802_11.pcap
"""
import argparse
import os
import sys
from collections import Counter

from scapy.layers.dot11 import Dot11, Dot11AssoReq, Dot11AssoResp
from scapy.layers.dot11 import Dot11ReassoReq, Dot11ReassoResp
from scapy.utils import PcapReader


def main() -> int:
    parser = argparse.ArgumentParser(description="Count association frames")
    parser.add_argument("--pcap", required=True, help="pcap file to parse")
    args = parser.parse_args()
    if not os.path.isfile(args.pcap):
        print(f'"{args.pcap}" does not exist', file=sys.stderr)
        return 1

    counts = Counter()
    per_client = Counter()   # association requests per (client MAC -> AP BSSID)
    for pkt in PcapReader(args.pcap):
        if not pkt.haslayer(Dot11):
            continue
        d = pkt.getlayer(Dot11)
        if pkt.haslayer(Dot11AssoReq):
            counts["Association Request"] += 1
            per_client[(d.addr2, d.addr1)] += 1
        elif pkt.haslayer(Dot11AssoResp):
            counts["Association Response"] += 1
        elif pkt.haslayer(Dot11ReassoReq):
            counts["Reassociation Request"] += 1
        elif pkt.haslayer(Dot11ReassoResp):
            counts["Reassociation Response"] += 1

    for name in ("Association Request", "Association Response",
                 "Reassociation Request", "Reassociation Response"):
        print(f"{name}: {counts[name]}")
    print(f"\nAssociation attempts (requests): {counts['Association Request']}")
    for (client, ap), n in per_client.items():
        print(f"  {client} -> {ap}: {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
