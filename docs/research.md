# Anatomy of an IEEE 802.11 Association: A Frame-Level Analysis with Wireshark and Scapy

**Author:** Ranime Hamdi ICT engineering student-INSAT, Wireless Local Area Networks · 3/12/26

## Abstract

We analyse a public IEEE 802.11 capture (`Wireshark_802_11.pcap`, 2364 frames) first interactively with Wireshark and then programmatically with Python and Scapy. We separate what a captured frame says (the 802.11 MAC layer) from what the capturing card measured (the Radiotap/physical metadata), confirm the beacon period of 102.4 ms from the frames themselves, and reconstruct a failed-then-successful association: a client sends 14 Association Requests to one access point without ever receiving a response, then associates with a second access point at the first try. Along the way we show how a naive parsing approach silently produces plausible but entirely wrong results when the capture's link-layer encapsulation is ignored, and how corrupted frames can distort frame counts.

## 1. Introduction

Wi-Fi networks coordinate through three families of frames: management frames (beacons, probes, authentication, association), control frames (ACK, RTS/CTS) and data frames. Observing them requires a card in monitor mode, which is not always available, so this study uses a pre-recorded capture of mobile devices and access points (APs) from Kurose and Ross's companion material. We ask three questions:

1. Which fields of a captured frame belong to the 802.11 MAC layer, and which belong to the physical layer?
2. How regular is AP beaconing in practice?
3. What does an association attempt look like at the frame level, and how many attempts does the capture contain?

## 2. Background

**Radiotap.** Capture drivers prepend a Radiotap header to each 802.11 frame. It is metadata about the *reception*, written by the capturing card: received signal strength, channel, frequency, data rate. It is not transmitted over the air. The 802.11 MAC header follows it.

**The MAC header.** The first two bytes (Frame Control) encode the protocol version, the frame type (management 0, control 1, data 2), the subtype and eight flags (ToDS, FromDS, More Fragments, Retry, Protected, and others). Up to four addresses follow, depending on the frame type. Sequence Control packs a 12-bit sequence number and a 4-bit fragment number.

**Beacons and association.** An AP announces itself with beacon frames (management subtype 8) every *Beacon Interval*, expressed in time units (1 TU = 1.024 ms). A client joins by sending an Association Request (subtype 0) to the AP, which answers with an Association Response (subtype 1). Reassociation uses subtypes 2 and 3. After a failed request the client retransmits it with the Retry flag set and the same sequence number.

## 3. Method

- **Interactive analysis (Wireshark).** Frame 362 was inspected in detail. Display filters `wlan.fc.subtype==8` and `wlan.fc.type_subtype <= 3` isolated beacons and association-related frames, and Statistics → Flow Graph reconstructed the exchanges.
- **Programmatic analysis (Scapy).** Three scripts read the capture with `PcapReader`: a frame lister, a MAC-header printer, and an association counter. Results were cross-checked against Wireshark.

## 4. Results

### 4.1 One frame, two layers

Frame 362 is a beacon sent by the AP `00:16:b6:f7:1d:51`. Its fields split cleanly across the two layers:

| Field | Value | Layer | Why |
|---|---|---|---|
| Frame type | Beacon (type 0, subtype 8) | MAC | written by the sender in Frame Control |
| Beacon Interval | 100 TU (0.1024 s) | MAC | announced by the AP in the beacon body |
| Signal strength | -32 dBm | Physical (Radiotap) | measured by the receiving card |
| Channel | 6 | Physical (Radiotap) | reported by the receiving card |
| Frequency | 2437 MHz | Physical (Radiotap) | reported by the receiving card |

A useful rule: if the sender could have written it into the frame, it is MAC; if only the receiver could know it, it is physical.

### 4.2 Beacon regularity

The filter `wlan.fc.subtype==8` matches 1217 of the 2364 frames. Consecutive beacons from the same AP are separated by about 0.1024 s (for example 16.059093 s, 16.161486 s, 16.263939 s), and the mean arrival period measured in Wireshark is about 0.102402 s. This agrees with the advertised 100 TU × 1.024 ms = 102.4 ms. Their sequence numbers also increase by exactly one per beacon, which makes missed beacons easy to detect.

### 4.3 The association exchange

The filter `wlan.fc.type_subtype <= 3` matches 18 frames. The Flow Graph shows the following story:

1. A client (`00:13:02:d1:b6:4f`) sends **14 Association Requests** to the AP `00:18:39:f5:ba:bb` (SSID `linksys_SES_24086`). No response appears. The requests share only four distinct sequence numbers (1607, 1613, 1620, 1645), with the Retry flag set on the repeats, so they correspond to **four attempts** and ten retransmissions.
2. The client then sends **one** Association Request to the AP `00:16:b6:f7:1d:51` (SSID `30 Munroe St`), which replies with an **Association Response**. The association succeeds on the first attempt.

### 4.4 A parsing pitfall

The course's starter code reads each packet as `Dot11(raw_bytes)`. On this capture the output was wrong in a convincing way: every frame was reported as an Association Request, with addresses such as `85:09:c0:00:da:9c`. The cause is that the capture is Radiotap-encapsulated; read from byte 0, the Radiotap header's first bytes (`00 00`) are interpreted as a Frame Control field meaning "management, subtype 0", and later Radiotap bytes become MAC addresses. Using `PcapReader`, which reads the capture's link-layer type and builds the Radiotap and 802.11 layers correctly, fixed it. The wrong output was only detectable because it disagreed with Wireshark.

### 4.5 Counting association frames

Scapy reports 17 frames whose header says "Association Request", while Wireshark's filter shows 16 labelled as requests (one of them the odd frame 1227) plus one response. Looking at the detail:

| Source | Count | Assessment |
|---|---|---|
| Requests to `00:18:39:f5:ba:bb` | 14 | genuine |
| Request to `00:16:b6:f7:1d:51` | 1 | genuine |
| Frame 1227 | 1 | anomalous: Wireshark decodes it as data; Protected bit set; addresses look like shifted fragments of real ones |
| Frame 2307 | 1 | anomalous: destination `f9:ff:ff:ff:ff:ff`, shown by Wireshark as "Fragmented IEEE 802.11 frame" |

A further Association Response with garbage addresses appears at frame 12 in Scapy's summary but not in Wireshark's filter. We treat these as corrupted or truncated captures. Scapy's layer test (`haslayer(Dot11AssoReq)`) reports 16, because frame 1227, with its Protected bit set, is likely dissected as an encrypted body rather than an association request (an explanation we inferred and did not verify).

**Conclusion on counts:** 15 genuine Association Request frames, which represent 5 distinct attempts (4 failed, 1 successful) once retransmissions are merged.

## 5. Discussion

**What the data suggests.** The client first tried a network (`linksys_SES_24086`) that never answered, then fell back to another network that did. Retransmission with the same sequence number is the 802.11 way of retrying a lost frame, so the frame count overstates the number of attempts.

**Two ways to count.** "Frames" and "attempts" are different quantities, and a report should say which one it gives. Likewise, a header-based count (`mysummary`) and a decode-based count (`haslayer`) can disagree when a frame is damaged.

**Limitations.** This is a single, old, short capture. We could not verify why the three anomalous frames are damaged; we only observed that their addresses match no device seen elsewhere. The explanation for frame 1227's disappearance from Scapy's layer-based count was inferred from its flags, not confirmed by inspecting the dissection. No claims are made about security, encryption (Protected frames were not inspected) or other network conditions.

## 6. Conclusion

Radiotap fields describe the reception, MAC fields describe the frame; telling them apart matters both for reading Wireshark and for writing correct parsers. In this capture beacons arrive every 102.4 ms as advertised, and the association procedure appears as 15 genuine requests (5 distinct attempts) towards two APs, with one success. The most practical lesson is methodological: validate a parser against a second tool, because a wrong parse can look perfectly reasonable.

## Appendix: reproducing the results

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python src/read_pcap.py --pcap data/Wireshark_802_11.pcap
python src/parse_frames.py --pcap data/Wireshark_802_11.pcap
python src/count_association.py --pcap data/Wireshark_802_11.pcap
```

## References

1. J. F. Kurose and K. W. Ross, *Computer Networking: A Top-Down Approach*, 7th ed. Companion capture: <http://gaia.cs.umass.edu/wireshark-labs/wireshark-traces.zip>
2. IEEE Std 802.11 (Wireless LAN Medium Access Control and Physical Layer specifications).
3. Radiotap capture header format: <https://www.radiotap.org/>
4. Scapy documentation: <https://scapy.net/>
5. Wireshark documentation: <https://www.wireshark.org/docs/>
