#!/usr/bin/env node
// ============================================================================
// Tenda Nova — консольный клиент (локальный протокол TCP 9000)
//
//   node tenda-nova.mjs verify --password <пароль>
//       офлайн: подбирает формулу хеша логина против хешей из дампа
//       (роутер не нужен)
//
//   node tenda-nova.mjs info [--host 192.168.5.1] [--password <пароль>|--hash <hex32>]
//       живой обмен: GetBaseInfo -> Login -> GetNodeStatus (hex+protobuf-дампы)
//
//   node tenda-nova.mjs raw <cmdHex> [--payload <hex>]
//       отправить произвольную команду и напечатать ответ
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

// Таблица узлов из ответа GetNodeStatus (0x0011)
// Узел: f1 SN, f2 флаг мастер-точки, f3 доступен(1)/офлайн(0), f4 имя, f6 модель,
//       f7 версия прошивки, f8 ip, f9 mac, f10..f12 MAC радиомодулей, f13 соседи с RSSI
function printNodes(payload) {
  let root;
  try {
    const st = payload.readInt32LE(0);
    root = pbDecode(payload.subarray(4));
    if (st !== 0) return;
  } catch { return; }
  const nodes = root.fields[1]?.filter(v => typeof v === 'object' && v?.fields) ?? [];
  if (!nodes.length) return;
  console.log('\n# Узлы сети:');
  for (const n of nodes) {
    const g = k => n.fields[k]?.[0];
    const ver = (typeof g(7) === 'string' && g(7)) ? g(7) : '(нет — офлайн)';
    const role = g(2) === 1 ? 'мастер' : 'точка';
    console.log(`  • ${String(g(4) ?? '')} — ${ver}  [${g(6) ?? ''} ${g(8) ?? ''} ${g(9) ?? ''}] ${role}, ${g(3) === 1 ? 'доступен' : 'офлайн'}`);
  }
}

// Таблица клиентов из GetClientList (0x0014)
function printClients(payload) {
  let root;
  try {
    const st = payload.readInt32LE(0);
    root = pbDecode(payload.subarray(4));
    if (st !== 0) return;
  } catch { return; }
  const clients = root.fields[1]?.filter(v => typeof v === 'object' && v?.fields) ?? [];
  if (!clients.length) return;
  console.log('\n# Клиенты:');
  for (const k of clients) {
    const g = i => k.fields[i]?.[0];
    const iface = g(3) === 0 ? 'провод' : g(3) === 1 ? '2.4G' : '5G';
    const rssi = typeof g(9) === 'number' ? ` rssi ${g(9)}` : '';
    const secs = typeof g(5) === 'number' ? ` ${Math.floor(g(5) / 3600)}ч${Math.floor((g(5) % 3600) / 60)}м` : '';
    console.log(`  • ${String(g(10) ?? '—')} — ${g(1)} (${g(2)})  узел ${g(4)}  ${iface}${rssi}${secs}`);
  }
}

// Карта живых модулей прошивки из base info (0100) — таблица modes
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
  1: 'система (базовые сведения)', 8: 'старое Wi-Fi семейство (08xx)', 15: 'mesh id (15xx)',
  16: 'хосты (10xx)', 17: 'узлы (17xx)', 18: 'WAN (18xx)', 19: 'Wi-Fi (19xx)', 20: 'метки хостов (20xx)',
  21: 'фильтр MAC (21xx)', 22: 'родительский контроль (22xx)', 23: 'доп. функции (23xx)', 24: 'вход (24xx)',
};

function printFeatureMap(basePayload) {
  let data;
  try {
    const root = pbDecode(basePayload);
    data = root.fields[2]?.[0];
  } catch { return; }
  if (!data?.fields?.[3]) return;
  const modeEntries = data.fields[3].filter(v => typeof v === 'object' && v?.fields);
  console.log(`\n# Поддерживаемые функции прошивки (${modeEntries.length} модулей):`);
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
      console.log(`  • ${MODULE_NAMES[i] ?? `модуль ${i}`}: ${named}`);
    }
  });
}

function dumpFrame(f, indent = '  ') {
  console.log(`${indent}${describeFrame(f)}`);
  if (!f.payload.length) return;
  // Для 0x0118 первые 4Б — статус (LE int32); для остальных статус — proto f1 varint
  if (f.cmd === CMD.LOGIN) {
    const st = f.payload.readInt32LE(0);
    console.log(`${indent}  status=${st}${st === 0 ? ' (OK)' : st === -1 ? ' (неверный хеш/доступ)' : ''}`);
    return;
  }
  if (f.cmd === CMD.GET_LOGIN_MODE || f.cmd === CMD.GET_WIFI_INFO) {
    const st = f.payload.readInt32LE(0);
    console.log(`${indent}  status=${st}`);
    if (f.payload.length > 4) {
      const tail = f.payload.subarray(4);
      console.log(`${indent}  proto-хвост: ${tail.toString('hex')}`);
      try { console.log(`${indent}  decoded: ${JSON.stringify(pbDecode(tail))}`); } catch (e) { console.log(`${indent}  (не protobuf: ${e.message})`); }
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
    console.error('Использование: node tenda-nova.mjs verify --password <пароль управления> --hash <ваш захват. хеш> [--sn <SN>]');
    console.error('Хеш берётся из команды extract (токен со статусом 0) или переменной окружения TENDA_NOVA_HASH.');
    process.exit(2);
  }
  const targets = targetHash.split(',').map(h => h.trim().toLowerCase()).filter(Boolean);
  console.log(`Проверяю ${targets.length} хеш(ей) из вашего дампа против ~формул:\n`);
  const hits = verifyPassword(password, targets, { sn: typeof sn === 'string' ? sn : '' });
  if (!Object.keys(hits).length) {
    console.log('Ни одна из известных формул не совпала. Возможные причины:');
    console.log(' - пароль управления отличается от указанного;');
    console.log(' - хеш зависит от секрета приложения/облака (частый случай при входе через аккаунт Tenda).');
    process.exit(1);
  }
  for (const [hash, candidates] of Object.entries(hits)) {
    console.log(`СОВПАДЕНИЕ (${hash}): ${candidates.map(c => c.name).join(', ')}`);
  }
  process.exit(0);
}

// ----------------------------------------------------------------- info -----
if (cmd === 'info') {
  const host = flag('host', '192.168.5.1');
  const client = new NovaClient({ host });

  await client.connect();
  console.log(`# подключено к ${host}:${client.port}\n`);

  // 1) базовые сведения (как это делает приложение)
  const base = await client.request(CMD.GET_BASE_INFO);
  dumpFrame(base);
  let sn = null, name = null;
  try {
    const d = pbDecode(base.payload);
    const data = d.fields[2]?.[0];
    sn = data?.fields[1]?.[0] ?? null;
    name = data?.fields[9]?.[0] ?? null;
    if (sn) console.log(`\n  SN мастер-точки: ${sn}, имя: ${name}`);
  } catch { }

  // 2) режим входа
  const mode = await client.request(CMD.GET_LOGIN_MODE);
  dumpFrame(mode);

  // 3) вход — только по хеш-токену (--hash или TENDA_NOVA_HASH)
  const rawHash = flag('hash');
  const hash = typeof rawHash === 'string' ? rawHash : process.env.TENDA_NOVA_HASH;
  if (typeof hash !== 'string' || !hash) {
    console.error('Нужен хеш-токен: --hash <hex32> или переменная окружения TENDA_NOVA_HASH.');
    console.error('Как получить токен — см. раздел «Как получить хеш-токен» в README.');
    process.exit(2);
  }
  const login = await client.request(CMD.LOGIN, buildLoginPayload(hash));
  dumpFrame(login);
  const loginStatus = login.payload.readInt32LE(0);
  if (loginStatus !== 0) {
    console.error('\n# вход не удался, дальше сервер отвечает ошибкой 18 «требуется вход».');
    process.exit(1);
  }

  // 4) статус узлов (только после входа; до входа — ошибка 18)
  try {
    const nodeStatus = await client.request(CMD.GET_NODE_STATUS);
    dumpFrame(nodeStatus);
    const st = pbDecode(nodeStatus.payload).fields[1]?.[0];
    if (typeof st === 'bigint' && st !== 0n) {
      console.error(`\n# GetNodeStatus: статус ${st} — сервер считает сессию недействительной.`);
    }
    printNodes(nodeStatus.payload);
  } catch (e) { console.error(`# GetNodeStatus: ${e.message}`); }

  // 5) сохранённые Wi-Fi (как у приложения)
  try {
    const wifi = await client.request(CMD.GET_WIFI_INFO);
    dumpFrame(wifi);
  } catch (e) { console.error(`# GetWifiInfo: ${e.message}`); }

  // 6) список клиентов (основa для привязки IP↔MAC)
  try {
    const clients = await client.request(CMD.GET_CLIENT_LIST);
    printClients(clients.payload);
  } catch (e) { console.error(`# GetClientList: ${e.message}`); }

  // 7) карта функций прошивки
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
  if (typeof hash !== 'string') { console.error('Нужен --hash <hex32>'); process.exit(2); }
  const client = new NovaClient({ host });
  await client.connect();
  const login = await client.request(CMD.LOGIN, buildLoginPayload(hash));
  if (login.payload.readInt32LE(0) !== 0) { console.error('вход не удался'); process.exit(1); }
  const base = await client.request(CMD.GET_BASE_INFO, Buffer.alloc(0));
  printFeatureMap(base.payload);
  client.close();
  process.exit(0);
}

// --------------------------------------------------------------- clients ----
if (cmd === 'clients') {
  const host = flag('host', '192.168.5.1');
  const hash = flag('hash');
  if (typeof hash !== 'string') { console.error('Нужен --hash <hex32>'); process.exit(2); }
  const client = new NovaClient({ host });
  await client.connect();
  const login = await client.request(CMD.LOGIN, buildLoginPayload(hash));
  if (login.payload.readInt32LE(0) !== 0) { console.error('вход не удался'); process.exit(1); }
  const r = await client.request(CMD.GET_CLIENT_LIST);
  printClients(r.payload);
  client.close();
  process.exit(0);
}

// --------------------------------------------------------------- extract ----
if (cmd === 'extract') {
  const file = args[1];
  if (!file) {
    console.error('Использование: node tenda-nova.mjs extract <PCAPdroid_xxx.pcap>');
    process.exit(2);
  }
  let tokens;
  try { tokens = extractLoginTokens(file); }
  catch (e) { console.error(`Не удалось разобрать дамп: ${e.message}`); process.exit(1); }
  if (!tokens.length) {
    console.error('В дампе нет запросов входа (cmd 0x0118). Убедитесь, что PCAPdroid записывал во время входа в приложение Tenda WiFi.');
    process.exit(1);
  }
  console.log(`Найдено попыток входа: ${tokens.length}`);
  const ok = tokens.filter(t => t.status === 0);
  for (const t of tokens) {
    const mark = t.status === 0 ? '  <-- РАБОЧИЙ ТОКЕН (статус 0)' : t.status === -1 ? '  (отклонён, статус -1)' : `  (статус ${t.status})`;
    console.log(`  ${t.token}${mark}`);
  }
  if (ok.length) {
    console.log(`\nИспользуйте: node tenda-nova.mjs info --host 192.168.5.1 --hash ${ok[0].token}`);
  } else {
    console.log('\nНи одна попытка не завершилась статусом 0 — такой токен использовать нельзя. Запишите дамп заново во время успешного входа в приложение.');
    process.exit(1);
  }
  process.exit(0);
}

// ----------------------------------------------------------------- raw ------
if (cmd === 'raw') {
  const cmdHex = args[1];
  if (!cmdHex) { console.error('Использование: node tenda-nova.mjs raw <cmdHex> [--payload <hex>]'); process.exit(2); }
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

console.error(`Использование:
  node tenda-nova.mjs extract  <PCAPdroid_xxx.pcap>
  node tenda-nova.mjs verify   --password <пароль> --hash <hex32> [--sn <SN>]
  node tenda-nova.mjs info     [--host 192.168.5.1] --hash <hex32>
  node tenda-nova.mjs features [--host 192.168.5.1 --hash <hex32>]
  node tenda-nova.mjs clients  [--host 192.168.5.1 --hash <hex32>]
  node tenda-nova.mjs raw      <cmdHex> [--payload <hex> --host 192.168.5.1 --hash <hex32>]

Хеш-токен можно передавать переменной окружения TENDA_NOVA_HASH вместо --hash.`);
process.exit(2);