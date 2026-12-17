// ============================================================================
// Tenda Nova — master node local protocol (TCP 9000)
//
// Frame format (from PCAPdroid dumps captured on 2026-12-17):
//   +0  24 00      magic "$\0"
//   +2  T S        T: 0x07 request / 0x06 response;  S: seq 0x80+ (echoed)
//   +4  00 d5      constant (version/flags, identical in every frame)
//   +6  LL LL      payload length, big-endian
//   +8  cmd        u32 LE   (0x0001, 0x0011, 0x0018, 0x0113, 0x0118 …)
//   +12 id         u32 LE   (1 from client, 0 from server)
//   +16 payload    protobuf
//
// Commands:
//   0x0001 GetBaseInfo  — response: proto { f1: status, f2: { f1: SN, … f8: mode, f9: name } }
//   0x0011 GetNodeStatus— before login returns status 18 ("login required")
//   0x0018 GetLoginMode — response: 4B status (LE) + proto { f1: mode } (2 = Tenda account)
//   0x0113 GetWifiInfo  — response: 4B status + proto { f1: [ { f1: priority, f2: SSID, f3: password } … ] }
//   0x0118 Login        — request proto { f1: "<md5hex32>", f2: "" };
//                         response: 4B status: 0 — success, -1 — invalid hash, 18 — login required
// ============================================================================

import net from 'node:net';
import crypto from 'node:crypto';
import { Buffer } from 'node:buffer';

// Does the buffer look like text (printable ASCII, \t\n\r or valid UTF-8)?
const utf8 = new TextDecoder('utf-8', { fatal: true });
function isText(b) {
  if (!b.length) return true;
  for (const x of b) {
    const printable = (x >= 0x20 && x < 0x7f) || x === 0x09 || x === 0x0a || x === 0x0d || x >= 0x80;
    if (!printable) return false;
  }
  try { utf8.decode(b); return true; } catch { return false; }
}

export const MAGIC = Buffer.from([0x24, 0x00]);
export const CMD = {
  GET_BASE_INFO: 0x0001,
  GET_NODE_STATUS: 0x0011,
  GET_LAN_CFG: 0x0012,
  GET_CLIENT_LIST: 0x0014,
  GET_LOGIN_MODE: 0x0018,
  GET_WIFI_INFO: 0x0113,
  LOGIN: 0x0118,
};

const CMD_NAMES = Object.fromEntries(Object.entries(CMD).map(([k, v]) => [v, k]));

// --- frames -----------------------------------------------------------------

// Request: seq is chosen by us (0x80+n), payload is protobuf
export function encodeRequest(cmd, seq, payload = null) {
  const body = payload ?? Buffer.alloc(0);
  const head = Buffer.alloc(16);
  MAGIC.copy(head, 0);
  head[2] = 0x07;                     // request
  head[3] = seq & 0xff;
  head[4] = 0x00; head[5] = 0xd5;     // constant from captures
  head.writeUInt16BE(body.length, 6);
  head.writeUInt32LE(cmd, 8);
  head.writeUInt32LE(1, 12);          // 1 = client frame
  return Buffer.concat([head, body]);
}

// Split an incoming stream into frames (a stream = concatenated payloads of one direction)
export function* iterateFrames(stream) {
  let o = 0;
  while (o + 16 <= stream.length) {
    if (stream[o] !== 0x24 || stream[o + 1] !== 0x00) {
      throw new Error(`bad magic at offset ${o}: ${stream.subarray(o, o + 8).toString('hex')}`);
    }
    const type = stream[o + 2];
    const seq = stream[o + 3];
    const magic2 = stream.readUInt16BE(o + 4);
    const len = stream.readUInt16BE(o + 6);
    const cmd = stream.readUInt32LE(o + 8);
    const id = stream.readUInt32LE(o + 12);
    if (o + 16 + len > stream.length) break; // wait for the rest
    const payload = stream.subarray(o + 16, o + 16 + len);
    o += 16 + len;
    yield { type, seq, magic2, cmd, id, payload };
  }
}

// --- protobuf: bare minimum for protocol messages ----------------------------

export function pbTag(field, wire) { return (field << 3) | wire; }

export function pbVarint(value) {
  let v = BigInt(value);
  if (v < 0n) v = BigInt.asUintN(64, v);
  const out = [];
  do { let b = Number(v & 0x7fn); v >>= 7n; if (v) b |= 0x80; out.push(b); } while (v);
  return Buffer.from(out);
}

export function pbString(field, str) {
  const s = Buffer.from(str, 'utf8');
  return Buffer.concat([Buffer.from([pbTag(field, 2)]), pbVarint(s.length), s]);
}

// Protobuf decoder into a tree: { field: [ values ] }; strings — utf8, nested — objects
export function pbDecode(buf, depth = 0) {
  const out = { fields: {} };
  let o = 0;
  while (o < buf.length) {
    // tag
    let tag;
    try { tag = readPbVarint(buf, o); } catch (e) { throw new Error(`tag: ${e.message}`); }
    o = tag.o;
    const field = Number(tag.v >> 3n);
    const wire = Number(tag.v & 7n);
    if (wire === 0) {
      const v = readPbVarint(buf, o); o = v.o;
      // int64 semantics: values >= 2^63 are negative
      const val = tag.v < 0n ? tag.v : (v.v >= 1n << 63n ? BigInt.asIntN(64, v.v) : v.v);
      push(out, field, pbNum(val));
    } else if (wire === 2) {
      const len = readPbVarint(buf, o); o = len.o;
      const l = Number(len.v);
      if (o + l > buf.length) throw new Error('length overflow');
      const data = buf.subarray(o, o + l); o += l;
      if (l === 0) { push(out, field, ''); continue; }
      if (isText(data)) {
        push(out, field, data.toString('utf8'));
      } else if (looksProto(data)) {
        try {
          push(out, field, pbDecode(data, depth + 1));
        } catch {
          push(out, field, '0x' + data.toString('hex'));
        }
      } else {
        push(out, field, '0x' + data.toString('hex'));
      }
    } else if (wire === 5) { push(out, field, buf.readUInt32LE(o)); o += 4; }
    else if (wire === 1) { push(out, field, '0x' + buf.subarray(o, o + 8).toString('hex')); o += 8; }
    else throw new Error(`unsupported wire type ${wire}`);
  }
  return out;
}
// BigInt -> Number where safe
function pbNum(v) {
  if (typeof v === 'bigint') {
    return v >= -9007199254740991n && v <= 9007199254740991n ? Number(v) : v.toString();
  }
  return v;
}
function readPbVarint(buf, o) {
  let v = 0n, i = 0;
  while (true) {
    if (o + i >= buf.length) throw new Error('truncated varint');
    const b = buf[o + i];
    if (i < 9) v |= BigInt(b & 0x7f) << BigInt(i * 7);
    else v |= BigInt(b & 0x01) << 63n;
    i++;
    if (!(b & 0x80)) return { v, o: o + i };
    if (i >= 10) throw new Error('varint too long');
  }
}
function push(obj, field, value) { (obj.fields[field] ??= []).push(value); }
function looksProto(buf) {
  if (!buf.length) return false;
  const b = buf[0];
  const field = b >> 3, wire = b & 7;
  return field > 0 && field < 32 && wire !== 3 && wire !== 4 && wire < 6;
}

// --- status codes (LE int32 at the start of the response or proto f1) --------

export function readStatusLE(payload) {
  if (payload.length >= 4) return payload.readInt32LE(0);
  return null;
}
// 0x0118 response — a 4B status only; 0x0018/0x0113 responses — 4B status + proto
export function splitStatusAndProto(payload) {
  return { status: payload.readInt32LE(0), proto: payload.subarray(4) };
}

// --- password hashes ---------------------------------------------------------
//
// From the captures: the app sends TWO 32-char md5-like hashes in a row:
//   first  -> status -1,
//   second -> status 0 (success, accepted by the firmware).
// Both are computed locally — a fallback of two hashing schemes.
//
// When signed in with a Tenda account (mode 2), the hash is tied to the app's
// cloud session, so the client accepts a ready-made hash "token" — capture it
// with a packet sniffer (PCAPdroid) and use it as-is.
//
// For researchers: `verify` tries known formulas (md5 with salts) against
// YOUR captured token — offline, no router needed.

const md5hex = s => crypto.createHash('md5').update(s, 'utf8').digest('hex');

export function hashCandidates(password, { sn = '', name = '' } = {}) {
  const P = String(password);
  const salts = ['', 'tenda', 'Tenda', 'TENDA', 'tendawifi', 'TendaWiFi', 'nova', 'Nova', 'mesh', 'Mesh',
    'admin', 'router', '12345678'];
  if (sn) salts.push(sn, sn.toLowerCase(), sn.toUpperCase());
  if (name) salts.push(name, sn ? sn + name : '', name ? name + sn : '');
  const list = [];
  for (const S of salts) {
    list.push({ name: `md5(P+"${S}")`, f: () => md5hex(P + S) });
    list.push({ name: `md5("${S}"+P)`, f: () => md5hex(S + P) });
  }
  list.push({ name: 'md5(md5(P))', f: () => md5hex(md5hex(P)) });
  if (sn) {
    list.push({ name: 'md5(md5(P)+SN)', f: () => md5hex(md5hex(P) + sn) });
    list.push({ name: 'md5(SN+md5(P))', f: () => md5hex(sn + md5hex(P)) });
    list.push({ name: 'md5(P+SN+P)', f: () => md5hex(P + sn + P) });
  }
  return list;
}

// Check: returns { '<matching hash>': [candidates] }
export function verifyPassword(password, targets, opts) {
  const hits = {};
  for (const c of hashCandidates(password, opts)) {
    const h = c.f();
    for (const target of targets) {
      if (h === target) (hits[target] ??= []).push({ name: c.name, f: c.f });
    }
  }
  return hits;
}

// --- client ------------------------------------------------------------------

export class NovaClient {
  constructor({ host = '192.168.5.1', port = 9000, timeoutMs = 5000 } = {}) {
    this.host = host;
    this.port = port;
    this.timeoutMs = timeoutMs;
    this.seq = 0x80;
    this.socket = null;
    this.buffer = Buffer.alloc(0);
    this.pending = new Map(); // seq -> resolve
  }

  connect() {
    return new Promise((resolve, reject) => {
      const s = net.createConnection({ host: this.host, port: this.port });
      const t = setTimeout(() => { s.destroy(); reject(new Error('connect timeout')); }, this.timeoutMs);
      s.once('connect', () => { clearTimeout(t); this.socket = s; resolve(); });
      s.once('error', (e) => { clearTimeout(t); reject(e); });
      s.on('data', (chunk) => this._onData(chunk));
      s.on('close', () => { this.socket = null; for (const r of this.pending.values()) r.reject(new Error('connection closed')); this.pending.clear(); });
    });
  }

  close() { this.socket?.end(); }

  _onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    for (;;) {
      if (this.buffer.length < 16) return;
      if (this.buffer[0] !== 0x24 || this.buffer[1] !== 0x00) {
        const waiter = [...this.pending.values()].find(w => !w.done);
        if (waiter) waiter.reject(new Error(`bad magic in stream: ${this.buffer.subarray(0, 8).toString('hex')}`));
        this.pending.clear();
        return;
      }
      const type = this.buffer[2];
      const seq = this.buffer[3];
      const magic2 = this.buffer.readUInt16BE(4);
      const len = this.buffer.readUInt16BE(6);
      const cmd = this.buffer.readUInt32LE(8);
      const id = this.buffer.readUInt32LE(12);
      if (this.buffer.length < 16 + len) return; // wait for the rest
      const payload = this.buffer.subarray(16, 16 + len);
      this.buffer = this.buffer.subarray(16 + len);
      const frame = { type, seq, magic2, cmd, id, payload };
      const waiter = this.pending.get(seq);
      if (waiter) { this.pending.delete(seq); waiter.resolve(frame); }
      else console.warn(`[tenda] unsolicited frame: type=0x${type.toString(16)} seq=0x${seq.toString(16)} cmd=0x${cmd.toString(16)} len=${len}`);
    }
  }

  async request(cmd, payload = null) {
    if (!this.socket) throw new Error('not connected');
    const seq = ++this.seq & 0xff;
    const p = new Promise((resolve, reject) => {
      this.pending.set(seq, { resolve, reject });
      setTimeout(() => {
        if (this.pending.has(seq)) {
          this.pending.delete(seq);
          reject(new Error(`timeout waiting response for cmd 0x${cmd.toString(16)}`));
        }
      }, this.timeoutMs);
    });
    this.socket.write(encodeRequest(cmd, seq, payload));
    return p;
  }
}

// --- convenience helpers -----------------------------------------------------

export function buildLoginPayload(hashHex) {
  // proto { f1: "<32-hex>", f2: "" }
  return Buffer.concat([pbString(1, hashHex), pbString(2, '')]);
}

export function describeFrame(f) {
  const name = CMD_NAMES[f.cmd] ?? `0x${f.cmd.toString(16).padStart(4, '0')}`;
  return `type=0x${f.type.toString(16)} seq=0x${f.seq.toString(16)} cmd=${name} len=${f.payload.length}`;
}