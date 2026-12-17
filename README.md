# tenda-nova-cli

A Node.js console client for locally managing **Tenda Nova** mesh systems — speaking the same
protocol shim as the official Tenda WiFi app, but from a computer
(the Mesh5 has no web UI; the only official way in is the mobile app).

> ⚠️ **Tested on Tenda Mesh5 only**, firmware `V1.0.0.41`.
> Other models/firmwares may use a different frame format and command set.
> Also note: this model's firmware physically lacks some "typical" router features
> (see [PROTOCOL.md](PROTOCOL.md#firmware-capability-map-base-info--modes)).

## How it works

The official app talks to the mesh master node over **TCP port 9000** in plaintext:
`$\0…` frames carrying protobuf payloads. This client replicates the protocol — the same
login and the same requests the app makes. Full protocol breakdown — [PROTOCOL.md](PROTOCOL.md).

## Getting a hash token (packet capture)

Logging in requires a 32-character **hash token**: that is exactly what the Tenda WiFi app
sends to the router for local authorization (command `0x1801`). When signed in with a Tenda
account, this hash is tied to the app's cloud session, so the client accepts it as-is —
capture it by sniffing traffic:

1. Install **[PCAPdroid](https://github.com/emanuele-f/PCAPdroid)** on Android and start capturing packets.
2. Open the Tenda WiFi app and wait until it signs in to the network (main screen with the nodes).
3. Stop the capture and save the `.pcap` file.
4. Extract the token from the dump:

   ```bash
   node src/tenda-nova.mjs extract PCAPdroid_date.pcap
   ```

   The dump usually contains two login attempts: the first is rejected (`status -1`), the second
   is accepted (`status 0`) — the latter is marked as the working token.
5. Use the token:

   ```bash
   node src/tenda-nova.mjs info --host 192.168.5.1 --hash <your_token>
   ```

The hash token is a **credential**: do not publish it anywhere. A token is valid for the
current firmware; after a firmware update it may change — capture a fresh dump.
You can set the `TENDA_NOVA_HASH` environment variable instead of passing `--hash`.

## Commands

| Command | What it does |
|---|---|
| `extract <file.pcap>` | pull hash tokens out of a PCAPdroid dump |
| `info --hash <hex>` | log in: nodes + firmware versions, clients, Wi-Fi, feature map |
| `features --hash <hex>` | which features the firmware supports (module bitmask map) |
| `clients --hash <hex>` | connected devices table (IP, MAC, hostname, node, RSSI) |
| `verify --password <pw> --hash <hex>` | offline search for the password hash formula (for research) |
| `raw <cmdHex> --payload <hex>` | send an arbitrary protocol command |

## Requirements

- Node.js ≥ 18, no external dependencies.
- A computer on the mesh LAN (master node defaults to `192.168.5.1`).

## Sample output

```
# Nodes:
  • Living room — V1.0.0.41(10124) [MW5Gv1.1 192.168.5.1 xx:xx:…] master, available
  • Office — V1.0.0.41(10124) [MW5Gv1.1 192.168.5.25 …] satellite, available
  • Basement — (none — offline)
```

## Security and ethics

- The client only reads the same data the official app reads; write commands (changing settings)
  are not part of this toolset.
- Hash tokens and traffic dumps are confidential: never post them in issues/PRs.

## License

MIT — see [LICENSE](LICENSE).
