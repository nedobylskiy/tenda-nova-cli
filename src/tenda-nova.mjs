#!/usr/bin/env node
// ============================================================================
// Tenda Nova — console client (local TCP 9000 protocol)
//
//   node tenda-nova.mjs verify --password <password> --hash <hex32>
//       offline: tries hash formulas against the captured token
//       (router not needed)
//
//   node tenda-nova.mjs info [--host 192.168.5.1] --hash <hex32>
//       live session: GetBaseInfo -> Login -> GetNodeStatus (hex + protobuf dumps)
//
//   node tenda-nova.mjs raw <cmdHex> [--payload <hex>]
//       send an arbitrary command and print the response
// ============================================================================

import process from 'node:process';
import {
  CMD, NovaClient, buildLoginPayload, describeFrame,
  pbDecode, pbString, verifyPassword,
} from './protocol.mjs';
import { extractLoginTokens } from './pcap.mjs';

const args = process.argv.slice(2);
const flag = (name, def = undefined) => {
  const i = args.indexOf(`--${name}`);
  if (i === -1) return def;
  const v = args[i + 1];
  return v && !v.startsWith('--') ? v : true;
};
const cmd = args[0] && !args[0].startsWith('--') ? args[0] : null;
const opt = {};

// Node table from the GetNodeStatus response (0x0011)
// Node: f1 SN, f2 master flag, f3 online(1)/offline(0), f4 name, f6 model,
//       f7 firmware version, f8 ip, f9 mac, f10..f12 radio MACs, f13 neighbors with RSSI
function printNodes(payload) {
  let root;
  try {
    const st = payload.readInt32LE(0);
    root = pbDecode(payload.subarray(4));
    if (st !== 0) return;
  } catch { return; }
  const nodes = root.fields[1]?.filter(v => typeof v === 'object' && v?.fields) ?? [];
  if (!nodes.length) return;
  console.log('\n# Nodes:');
  for (const n of nodes) {
    const g = k => n.fields[k]?.[0];
    const ver = (typeof g(7) === 'string' && g(7)) ? g(7) : '(none — offline)';
    const role = g(2) === 1 ? 'master' : 'satellite';
    console.log(`  • ${String(g(4) ?? '')} — ${ver}  [${g(6) ?? ''} ${g(8) ?? ''} ${g(9) ?? ''}] ${role}, ${g(3) === 1 ? 'available' : 'offline'}`);
  }
}

// Client table from GetClientList (0x0014)
function printClients(payload) {
  let root;
  try {
    const st = payload.readInt32LE(0);
    root = pbDecode(payload.subarray(4));
    if (st !== 0) return;
  } catch { return; }
  const clients = root.fields[1]?.filter(v => typeof v === 'object' && v?.fields) ?? [];
  if (!clients.length) return;
  console.log('\n# Clients:');
  for (const k of clients) {
    const g = i => k.fields[i]?.[0];
    const iface = g(3) === 0 ? 'wired' : g(3) === 1 ? '2.4G' : '5G';
    const rssi = typeof g(9) === 'number' ? ` rssi ${g(9)}` : '';
    const secs = typeof g(5) === 'number' ? ` ${Math.floor(g(5) / 3600)}h${Math.floor((g(5) % 3600) / 60)}m` : '';
    console.log(`  • ${String(g(10) ?? '—')} — ${g(1)} (${g(2)})  node ${g(4)}  ${iface}${rssi}${secs}`);
  }
}

// Live module map from base info (0100) — the modes table
const FEATURE_NAMES = {
  0x0100: 'GetBaseInfo', 0x1100: 'GetNodeStatus', 0x1400: 'GetHostList', 0x1401: 'SetHostMarks', 0x1402: 'GetRemarkList',
  0x1200: 'GetWanStatus', 0x1201: 'SetWanCfg', 0x1202: 'GetWanCfg', 0x1203: 'GetWanConnectType', 0x1204: 'GetWanDiag',
  0x1207: 'getWanLineStatus', 0x1208: 'GetNetRate',
  0x1300: 'SetWlanCfg', 0x1301: 'GetWlanCfg', 0x1302: 'SetGuestWlanCfg', 0x1303: 'GetGuestWlanCfg',
  0x1304: 'GetWlRoaming', 0x1305: 'SetWlRoaming',
  0x1500: 'GetMacfilter', 0x1501: 'SetMacfilter',
  0x1600: 'GetTimeGrp', 0x1601: 'SetTimeGrp', 0x1602: 'GetUsrGrp', 0x1603: 'SetUsrGrp', 0x1604: 'GetFmlyGrp', 0x1605: 'SetFmlyGrp',
  0x1700: 'GetPortFwdCfg', 0x1701: 'SetPortFwdCfg', 0x1702: 'GetUPnPCfg', 0x1703: 'SetUPnPCfg',
  0x1704: 'GetAutoMaintainCfg', 0x1705: 'SetAutoMaintainCfg', 0x1706: 'GetDhcpsCfg', 0x1707: 'SetDhcpsCfg',
  0x1708: 'GetQOS', 0x1709: 'SetQOS', 0x170a: 'NoopsycheHelper', 0x170c: 'CloudShare',
  0x170f: 'GetHighDeviceConfig', 0x1710: 'SetHighDeviceConfig', 0x1712: 'SetStaticRouterList', 0x1713: '?2319',
  0x1714: '?2320', 0x1715: '?2321', 0x1716: '?2322', 0x1720: '?2332', 0x1721: '?2333',
  0x1800: 'GetLoginMode', 0x1801: 'Login',
  0x1000: 'GetIsSuilt', 0x1001: 'getAllHosts', 0x1002: 'getSingleHost', 0x1005: 'getOlHostsNew', 0x1006: '?1006',
  0x0f01: 'mesh_id related (1501)',
  0x0403: '?403', 0x0508: '?508', 0x0200: '?200', 0x0301: '?301',
};
const MODULE_NAMES = {
  1: 'system (base info)', 8: 'legacy Wi-Fi family (08xx)', 15: 'mesh id (15xx)',
  16: 'hosts (10xx)', 17: 'nodes (17xx)', 18: 'WAN (18xx)', 19: 'Wi-Fi (19xx)', 20: 'host marks (20xx)',
  21: 'MAC filter (21xx)', 22: 'parental controls (22xx)', 23: 'advanced features (23xx)', 24: 'login (24xx)',
};

function printFeatureMap(basePayload) {
  let data;
  try {
    const root = pbDecode(basePayload);
    data = root.fields[2]?.[0];
  } catch { return; }
  if (!data?.fields?.[3]) return;
  const modeEntries = data.fields[3].filter(v => typeof v === 'object' && v?.fields);
  console.log(`\n# Supported firmware features (${modeEntries.length} modules):`);
  modeEntries.forEach((m, i) => {
    const f = m.fields[1] ?? [];
    const cmd = [Number(f[0] ?? 0), Number(f[1] ?? 0), Number(f[2] ?? 0)];
    const subs = [];
    for (let s = 0; s < 256; s++) {
      const mask = s < 32 ? cmd[0] : s < 64 ? cmd[1] : cmd[2];
      const bit = s < 64 ? s % 32 : s - 64;
      if ((mask & (1 << bit)) !== 0) subs.push(s);
    }
    if (subs.length) {
      const named = subs.map(s => {
        const apk = (i << 8) | s;
        return `0x${apk.toString(16).padStart(4, '0')}${FEATURE_NAMES[apk] ? ' ' + FEATURE_NAMES[apk] : ''}`;
      }).join(', ');
      console.log(`  • ${MODULE_NAMES[i] ?? `module ${i}`}: ${named}`);
    }
  });
}

function dumpFrame(f, indent = '  ') {
  console.log(`${indent}${describeFrame(f)}`);
  if (!f.payload.length) return;
  // For 0x0118 the first 4 bytes are the status (LE int32); for others the status is proto f1 varint
  if (f.cmd === CMD.LOGIN) {
    const st = f.payload.readInt32LE(0);
    console.log(`${indent}  status=${st}${st === 0 ? ' (OK)' : st === -1 ? ' (invalid hash/access denied)' : ''}`);
    return;
  }
  if (f.cmd === CMD.GET_LOGIN_MODE || f.cmd === CMD.GET_WIFI_INFO) {
    const st = f.payload.readInt32LE(0);
    console.log(`${indent}  status=${st}`);
    if (f.payload.length > 4) {
      const tail = f.payload.subarray(4);
      console.log(`${indent}  proto tail: ${tail.toString('hex')}`);
      try { console.log(`${indent}  decoded: ${JSON.stringify(pbDecode(tail))}`); } catch (e) { console.log(`${indent}  (not protobuf: ${e.message})`); }
    }
    return;
  }
  try { console.log(`${indent}  decoded: ${JSON.stringify(pbDecode(f.payload), null, 2)}`); }
  catch { console.log(`${indent}  raw: ${f.payload.toString('hex')}`); }
}

// --------------------------------------------------------------- verify -----
if (cmd === 'verify') {
  const password = flag('password');
  const rawHash = flag('hash');
  const envHash = process.env.TENDA_NOVA_HASH;
  const targetHash = typeof rawHash === 'string' ? rawHash : envHash;
  const sn = flag('sn', '');
  if (typeof password !== 'string' || !password || typeof targetHash !== 'string') {
    console.error('Usage: node tenda-nova.mjs verify --password <admin password> --hash <captured hash> [--sn <SN>]');
    console.error('The hash is printed by the extract command (token with status 0) or taken from TENDA_NOVA_HASH.');
    process.exit(2);
  }
  const targets = targetHash.split(',').map(h => h.trim().toLowerCase()).filter(Boolean);
  console.log(`Trying hash formulas against ${targets.length} captured hash(es):\n`);
  const hits = verifyPassword(password, targets, { sn: typeof sn === 'string' ? sn : '' });
  if (!Object.keys(hits).length) {
    console.log('None of the known formulas matched. Possible reasons:');
    console.log(' - the admin password differs from the one given;');
    console.log(' - the hash depends on an app/cloud secret (common when signed in with a Tenda account).');
    process.exit(1);
  }
  for (const [hash, candidates] of Object.entries(hits)) {
    console.log(`MATCH (${hash}): ${candidates.map(c => c.name).join(', ')}`);
  }
  process.exit(0);
}

// ----------------------------------------------------------------- info -----
if (cmd === 'info') {
  const host = flag('host', '192.168.5.1');
  const client = new NovaClient({ host });

  await client.connect();
  console.log(`# connected to ${host}:${client.port}\n`);

  // 1) base info (the same request the app makes first)
  const base = await client.request(CMD.GET_BASE_INFO);
  dumpFrame(base);
  let sn = null, name = null;
  try {
    const d = pbDecode(base.payload);
    const data = d.fields[2]?.[0];
    sn = data?.fields[1]?.[0] ?? null;
    name = data?.fields[9]?.[0] ?? null;
    if (sn) console.log(`\n  Master node SN: ${sn}, name: ${name}`);
  } catch { }

  // 2) login mode
  const mode = await client.request(CMD.GET_LOGIN_MODE);
  dumpFrame(mode);

  // 3) login — hash token only (--hash or TENDA_NOVA_HASH)
  const rawHash = flag('hash');
  const hash = typeof rawHash === 'string' ? rawHash : process.env.TENDA_NOVA_HASH;
  if (typeof hash !== 'string' || !hash) {
    console.error('A hash token is required: --hash <hex32> or the TENDA_NOVA_HASH environment variable.');
    console.error('See "Getting a hash token" in README.md.');
    process.exit(2);
  }
  const login = await client.request(CMD.LOGIN, buildLoginPayload(hash));
  dumpFrame(login);
  const loginStatus = login.payload.readInt32LE(0);
  if (loginStatus !== 0) {
    console.error('\n# login failed; further requests will get error 18 "login required".');
    process.exit(1);
  }

  // 4) node status (only after login; before login — error 18)
  try {
    const nodeStatus = await client.request(CMD.GET_NODE_STATUS);
    dumpFrame(nodeStatus);
    const st = pbDecode(nodeStatus.payload).fields[1]?.[0];
    if (typeof st === 'bigint' && st !== 0n) {
      console.error(`\n# GetNodeStatus: status ${st} — the server considers the session invalid.`);
    }
    printNodes(nodeStatus.payload);
  } catch (e) { console.error(`# GetNodeStatus: ${e.message}`); }

  // 5) stored Wi-Fi settings (same as the app)
  try {
    const wifi = await client.request(CMD.GET_WIFI_INFO);
    dumpFrame(wifi);
  } catch (e) { console.error(`# GetWifiInfo: ${e.message}`); }

  // 6) client list (basis for IP↔MAC bindings)
  try {
    const clients = await client.request(CMD.GET_CLIENT_LIST);
    printClients(clients.payload);
  } catch (e) { console.error(`# GetClientList: ${e.message}`); }

  // 7) firmware feature map
  try {
    const base = await client.request(CMD.GET_BASE_INFO, Buffer.alloc(0));
    printFeatureMap(base.payload);
  } catch (e) { console.error(`# FeatureMap: ${e.message}`); }

  client.close();
  process.exit(0);
}

// -------------------------------------------------------------- features ----
if (cmd === 'features') {
  const host = flag('host', '192.168.5.1');
  const hash = flag('hash');
  if (typeof hash !== 'string') { console.error('Missing --hash <hex32>'); process.exit(2); }
  const client = new NovaClient({ host });
  await client.connect();
  const login = await client.request(CMD.LOGIN, buildLoginPayload(hash));
  if (login.payload.readInt32LE(0) !== 0) { console.error('login failed'); process.exit(1); }
  const base = await client.request(CMD.GET_BASE_INFO, Buffer.alloc(0));
  printFeatureMap(base.payload);
  client.close();
  process.exit(0);
}

// --------------------------------------------------------------- clients ----
if (cmd === 'clients') {
  const host = flag('host', '192.168.5.1');
  const hash = flag('hash');
  if (typeof hash !== 'string') { console.error('Missing --hash <hex32>'); process.exit(2); }
  const client = new NovaClient({ host });
  await client.connect();
  const login = await client.request(CMD.LOGIN, buildLoginPayload(hash));
  if (login.payload.readInt32LE(0) !== 0) { console.error('login failed'); process.exit(1); }
  const r = await client.request(CMD.GET_CLIENT_LIST);
  printClients(r.payload);
  client.close();
  process.exit(0);
}

// --------------------------------------------------------------- extract ----
if (cmd === 'extract') {
  const file = args[1];
  if (!file) {
    console.error('Usage: node tenda-nova.mjs extract <PCAPdroid_xxx.pcap>');
    process.exit(2);
  }
  let tokens;
  try { tokens = extractLoginTokens(file); }
  catch (e) { console.error(`Failed to parse the dump: ${e.message}`); process.exit(1); }
  if (!tokens.length) {
    console.error('No login requests (cmd 0x0118) found in the dump. Make sure PCAPdroid was capturing while the Tenda WiFi app was signing in.');
    process.exit(1);
  }
  console.log(`Login attempts found: ${tokens.length}`);
  const ok = tokens.filter(t => t.status === 0);
  for (const t of tokens) {
    const mark = t.status === 0 ? '  <-- WORKING TOKEN (status 0)' : t.status === -1 ? '  (rejected, status -1)' : `  (status ${t.status})`;
    console.log(`  ${t.token}${mark}`);
  }
  if (ok.length) {
    console.log(`\nUse it: node tenda-nova.mjs info --host 192.168.5.1 --hash ${ok[0].token}`);
  } else {
    console.log('\nNo attempt returned status 0 — such a token cannot be used. Capture a new dump while signing in to the app successfully.');
    process.exit(1);
  }
  process.exit(0);
}

// ----------------------------------------------------------------- raw ------
if (cmd === 'raw') {
  const cmdHex = args[1];
  if (!cmdHex) { console.error('Usage: node tenda-nova.mjs raw <cmdHex> [--payload <hex>]'); process.exit(2); }
  const cmdId = Number(BigInt(cmdHex));
  const payloadHex = flag('payload', '');
  const payload = typeof payloadHex === 'string' && payloadHex ? Buffer.from(payloadHex.replace(/[^0-9a-fA-F]/g, ''), 'hex') : null;
  const client = new NovaClient({ host: flag('host', '192.168.5.1') });
  await client.connect();
  const resp = await client.request(cmdId, payload);
  dumpFrame(resp);
  client.close();
  process.exit(0);
}

console.error(`Usage:
  node tenda-nova.mjs extract  <PCAPdroid_xxx.pcap>
  node tenda-nova.mjs verify   --password <password> --hash <hex32> [--sn <SN>]
  node tenda-nova.mjs info     [--host 192.168.5.1] --hash <hex32>
  node tenda-nova.mjs features [--host 192.168.5.1 --hash <hex32>]
  node tenda-nova.mjs clients  [--host 192.168.5.1 --hash <hex32>]
  node tenda-nova.mjs raw      <cmdHex> [--payload <hex> --host 192.168.5.1 --hash <hex32>]

The hash token can also be passed via the TENDA_NOVA_HASH environment variable instead of --hash.`);
process.exit(2);
