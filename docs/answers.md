# Lab  IEEE 802.11 (fill in from Wireshark)

##  Frame 362 (open `Wireshark_802_11.pcap`, Ctrl+G -> 362)

| Field | Value | Layer |
|---|---|---|
| Frame type | _e.g. Beacon (type 0, subtype 8)_ | MAC |
| Beacon Interval | _in IEEE 802.11 wireless management > Fixed parameters_ | MAC |
| Signal Strength | _dBm, in Radiotap header_ | Physical (Radiotap) |
| Channel | _Radiotap header_ | Physical (Radiotap) |
| Frequency | _MHz, Radiotap header_ | Physical (Radiotap) |

AP MAC address (BSSID / source): _..._

**Physical frame vs MAC frame:** the physical (PHY) frame is what is transmitted on the
air: preamble + PHY header (rate, channel, modulation) + the PSDU. The MAC frame (layer 2)
is the PSDU: MAC header (frame control, duration, addresses, sequence control), body and FCS.
Radiotap fields (signal, channel, frequency) are metadata added by the capturing radio, so
they belong to the physical layer; Type/Beacon Interval belong to the MAC frame.

## Filter `wlan.fc.type_subtype == 8`

- Frame displayed: _Beacon_
- Mean arrival period: _~102.4 ms (100 TU) - verify with Statistics > I/O Graph or the time column_

##  Association

- Display filter: `wlan.fc.type == 0 && wlan.fc.subtype <= 3`
  (or `wlan.fc.type_subtype <= 3`; Assoc Req 0, Assoc Resp 1, Reassoc Req 2, Reassoc Resp 3)
- Screenshot: `docs/screenshots/association_filter.png`
- Flow graph (Statistics > Flow Graph): `docs/screenshots/flow_graph.png`

## Association attempts

Run `python src/count_association.py --pcap data/Wireshark_802_11.pcap` 
Output 
00:18:39:f5:ba:bb 14
00:16:b6:f7:1d:51 1
f9:ff:ff:ff:ff:ff 1
Association requests: 16
