# IEEE 802.11 Frame Analysis Lab (Wireshark + Scapy)

The goal is to analyse IEEE 802.11
frames and the WiFi association procedure, first with Wireshark, then
programmatically with Python and Scapy.

## What's inside

- `src/read_pcap.py`: lists every 802.11 frame of a capture (TP 6.1 / 6.2)
- `src/parse_frames.py`: prints MAC header fields (TP 6.3)
- `src/count_association.py`: counts association requests (TP 6.4)
- `docs/research.md`: my notes and research
- `docs/screenshots/`: Wireshark screenshots (association filter, flow graph)

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Get the capture file

The capture `Wireshark_802_11.pcap` is not included in the repo. See
[`data/README.md`](data/README.md) to download it and where to put it.

## Run

```bash
python src/read_pcap.py --pcap data/Wireshark_802_11.pcap
python src/parse_frames.py --pcap data/Wireshark_802_11.pcap
python src/count_association.py --pcap data/Wireshark_802_11.pcap
```

## Key findings

- The capture is Radiotap-encapsulated, so frames must be read with `PcapReader`
  (building `Dot11(raw_bytes)` mis-reads every frame).
- Beacons are sent every 102.4 ms (Beacon Interval = 100 TU, 1 TU = 1.024 ms).
- Association: 15 genuine Association Requests; a client retried many times
  towards one AP without a response, then associated with the `30 Munroe St` AP.
  A few corrupted frames were excluded.

## Notes

Only analyse captures you are authorised to capture. This work is for learning,
monitoring and security purposes.
