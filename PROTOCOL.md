# Tenda Nova — master node local protocol (TCP 9000)

Reconstructed from PCAPdroid traffic captures between the Tenda WiFi app and the mesh master node.

> All serial numbers, device names, SSIDs/passwords and hashes in the examples were replaced
> with placeholders (`<SN>`, `<name>`, `<32 hex>`, etc.).

## Transport

The app opens **TCP <LAN-IP>:9000** and exchanges plaintext frames — frame encryption
is disabled on the local network (the cloud connection is encrypted: `{"COMPRESS":0,"ENCRYPT":1}`).

## Frame format

```
Offset  Size  Value
0       2     24 00        magic "$\0"
2       1     07 / 06      type: 0x07 — request (client), 0x06 — response (router)
3       1     seq          0x80+ — request number, echoed back in the response
4       2     00 d5        constant (version/flags), identical in every frame
6       2     LL LL        payload length, big-endian
8       4     cmd          bytes [module][subcommand]: u32 LE of <sub><mod><00 00>
12      4     id           u32 LE: 1 — client frame, 0 — router frame
16      len   payload      protobuf
```

Commands in this document are written in "APK notation" — `PROTOBUF<M><NN>` — which
corresponds to bytes `<M in hex> <NN in hex>`: e.g. `PROTOBUF1700` → bytes `11 00`.

The router echoes `cmd`, `seq` and `id` from the request → responses match one-to-one.
Exception: for a request without a valid session the router replies with `cmd=0x0100` (generic
error response) and protobuf status `f1` (`18` — login required). Therefore responses must
be matched by `seq`, not by `cmd`.

## Commands (from the app's command registry)

| cmd (bytes) | APK | Name | Response |
|---|---|---|---|
| `01 00` | 0100 | GetBaseInfo | protobuf `{ f1: status, f2: { SN, channel masks, login mode, name } }` |
| `11 00` | 1700 | GetNodeStatus | status + `{ f1: [node…] }` — **after login**; before login `{ f1: 18 }` |
| `14 00` | 2000 | GetHostList | status + `{ f1: [client…] }` |
| `12 00` | 1800 | GetWanStatus | status + protobuf (WAN ip/netmask/gateway/DNS) |
| `12 02` | 1802 | GetWanCfg | WAN settings |
| `13 01` | 1901 | GetWlanCfg | Wi-Fi networks (both bands) |
| `13 03` | 1903 | GetGuestWlanCfg | guest network |
| `13 04` | 1904 | GetWlRoaming | fast roaming |
| `17 06` | 2306 | GetDhcpsCfg | `{ lan_ip, netmask, timestamp }` |
| `17 08` | 2308 | GetQOS | on/off + speed limits |
| `17 00` | 2300 | GetPortFwdCfg | port forwarding rules |
| `17 02` | 2302 | GetUPnPCfg | on/off |
| `17 04` | 2304 | GetAutoMaintainCfg | scheduled auto-reboot |
| `15 00` | 2100 | GetMacfilter | MAC black/whitelist |
| `16 00`–`16 05` | 2200–2205 | Get/SetTimeGrp, Get/SetUsrGrp, Get/SetFmlyGrp | parental controls |
| `10 05` | 1605 | GetMeshIdInfo | mesh id + key |
| `10 00` | 1600 | GetIsSuilt | compatibility flag |
| `18 00` | 2400 | requestMeshPwdSta | login mode: `2` = Tenda account |
| `18 01` | 2401 | requestMeshLoginRouter | login: `{ f1: "<32 hex>", f2: "" }` → status |

Statuses: `0` — success; `-1` (`FFFFFFFF`) — wrong hash/access denied; `18` — login required.
The status value is encoded either as a protobuf varint `{ f1: status }` or as raw 4-byte LE —
depending on the command.

## Raw frames (example, values anonymized)

```
client →  24 00 07 83 00 d5 00 24 18 01 00 00 01 00 00 00
          0a 20 <32 hex> 12 00            ; Login: { f1: "<hash>", f2: "" }
router →  24 00 06 83 00 d5 00 04 18 01 00 00 00 00 00 00 ff ff ff ff
          ; same cmd/seq, status -1 (invalid hash)
router →  … ff ff ff ff → 00 00 00 00 …  ; status 0 — success
```

## Login

On every login the app sends **two** `Login` requests in a row (fallback of two hashing
schemes); both are computed locally — the whole session takes ~150 ms:

1. hash A → status `-1`
2. hash B → status `0` (success) — this scheme is accepted by the firmware.

When signed in with a Tenda account, the hash is bound to the app's cloud session. The exact
formula is unconfirmed: `verify` tries known schemes (md5 with salts) against your captured
token offline.

## GetNodeStatus response (0x1100) — the data behind the "Firmware update" screen

```
0a ..   f1 (repeated): node record
  0a ..  f1:  SN                        42 ..  f8:  ip
  10 ..  f2:  master flag               4a ..  f9:  mac
  18 ..  f3:  online (1) / offline (0)  52 11  f10: radio 1 mac
  22 ..  f4:  node name (utf8)          5a 11  f11: radio 2 mac
  28 ..  f5:  ?                         62 11  f12: radio 3 mac
  32 ..  f6:  model ("MW5Gv1.1")        6a ..  f13: neighbors: { f1: SN, f2: rssi 2.4G, f3: rssi 5G }
  3a ..  f7:  firmware version ("V1.0.0.41(10124)")
```

Offline node: f2..f12 are zeros/empty strings, version is absent.

## GetHostList response (0x1400)

```
0a ..   f1 (repeated): client
  0a ..  f1:  ip                     42 ..  f10: hostname
  12 ..  f2:  mac                    4a ..  f11: ?
  1a ..  f3:  1 = 2.4G, 0 = wired, 2 = 5G (observed)
  22 ..  f4:  SN of the node it is connected to
  2a ..  f5:  uptime, seconds
  30..   f6/f7: flags                40 ..  f8: channel?
  34 ..  f9:  rssi (Wi-Fi only)
```

## Firmware capability map (base info → modes)

The GetBaseInfo response contains a `modes` table: for every "module" there are three bitmasks
of subcommands (bit = subcommand number). The app hides unavailable menu items based on this
table (`Utils.IsModleCmdAlive`).

Reading example: command `PROTOBUF2341` = module 23, subcommand 41 → "alive" if bit 41 is set
in `modes[23]` (`cmd[1]`, bit 9 since 41 ≥ 32).

The CLI has a `features` command that prints this map for the connected router.

On Mesh5 `V1.0.0.41` the live modules are: 1 (system), 8 (legacy Wi-Fi family), 15 (mesh id),
16 (hosts 10xx), 17 (nodes), 18 (WAN), 19 (Wi-Fi), 20 (host marks), 21 (MAC filter),
22 (parental controls), 23 (advanced features), 24 (login). Details — in the `features` output.

**Not supported** by this firmware (bits cleared, router answers with error 1):
`0x1727` em_GetDHCP, `0x1728`/`0x1729` em_SetStaticIP/**em_GetStaticIP (static IP↔MAC bindings)**,
`0x1711` GetStaticRouterList, IPTV, TR-069, IPv6, getDevLimit/setDevLimit, spdtest,
RebootMesh, topology (28xx), em_* family (29xx), getOlHosts/getHandQos/getParentControl.

## Protobuf schemas (from the APK)

- `Advance.StaticIpCfg` — static IP↔MAC binding: `f1` name, `f2` mac, `f3` ip, `f4` timestamp;
  list — `StaticIpCfgList { f1: [StaticIpCfg…] }` (on firmwares where the feature is enabled).
- `Advance.DhcpServerCfg` — DHCP server: f1 enable, f2 start_ip, f3 end_ip, f4 lan_ip,
  f5 dns1, f6 dns2, f8 dns_enable.
- `Advance.DhcpCfg` — f1 lan_ip, f2 netmask, f3 timestamp, f4 dhcp_enable.
- `Advance.QosRule`, `RouterDeviceFlowCtrl` — per-device bandwidth limits.
- `Family.TimeGroup/TimeRule/UserGroup/familyGroup/familyRule` — parental controls.

## Out of scope

- Fetching new firmware versions (the "Check for firmware update" button) — cloud commands.
- The mesh's own Wi-Fi settings — arrive in `0x1301` after login.
- Write commands (changing settings) — not part of this toolset, though their schemas are in the APK.

## Reproducing the research

1. PCAPdroid → capture Tenda WiFi app traffic while logging in to the mesh.
2. Parse frames on port 9000 (any pcap parser: tshark, scripts).
3. Decompile the app with jadx: command registry — `RequestManager.java`, schemas —
   `com/tenda/router/network/net/data/protocal/localprotobuf/*.java`, feature map —
   `Utils.IsModleCmdAlive` + the GetBaseInfo response.
