# 802.11 cheat sheet

## Frame types / subtypes (Frame Control field)

| Type | Name | Subtypes (examples) |
|---|---|---|
| 0 | Management | 0 Assoc Req, 1 Assoc Resp, 2 Reassoc Req, 3 Reassoc Resp, 4 Probe Req, 5 Probe Resp, 8 Beacon, 10 Disassoc, 11 Auth, 12 Deauth |
| 1 | Control | 11 RTS, 12 CTS, 13 ACK |
| 2 | Data | 0 Data, 4 Null, 8 QoS Data |

## Wireshark display filters

| Goal | Filter |
|---|---|
| Beacons | `wlan.fc.type_subtype == 8` |
| Association frames | `wlan.fc.type == 0 && wlan.fc.subtype <= 3` |
| Authentication | `wlan.fc.type_subtype == 11` |
| Probe request/response | `wlan.fc.type_subtype == 4 \|\| wlan.fc.type_subtype == 5` |
| One device | `wlan.addr == aa:bb:cc:dd:ee:ff` |

## Association (open system)

Probe Req/Resp -> Authentication (req, resp) -> Association Request -> Association Response -> data.

## Scapy

- `PcapReader(file)` iterates frames, auto-detecting Radiotap.
- `pkt.haslayer(Dot11)`, `pkt.haslayer(Dot11AssoReq)`, `Dot11Beacon`.
- Dot11 fields: `addr1` (dest), `addr2` (src), `addr3` (BSSID), `ID` (duration), `SC`, `FCfield`, `type`, `subtype`.
- FCfield bits: 0x01 ToDS, 0x02 FromDS, 0x04 MF, 0x08 Retry, 0x40 Protected.
- Radiotap: `pkt[RadioTap].dBm_AntSignal`, `ChannelFrequency`.
