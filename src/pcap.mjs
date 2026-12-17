// Extract login tokens (cmd 0x0118) from a PCAPdroid capture (.pcap)
import fs from 'node:fs';

function parsePcapHeader(buf) {
  if (buf.length < 24) throw new Error('file is too small to be a pcap');
  const magic = buf.readUInt32BE(0);
  let swap = false;
  if (magic === 0xa1b2c3d4 || magic === 0xa1b23c4d) swap = false;
  else if (magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1) swap = true;
  else throw new Error('not a pcap file (magic ' + magic.toString(16) + '); PCAPdroid saves classic .pcap');
  const linktype = buf.readUInt32LE(20);
  return { linktype };
}

function parsePackets(buf, linktype) {
  const pkts = [];
  let off = 24;
  while (off + 16 <= buf.length) {
    const inclLen = buf.readUInt32LE(off + 8);
    off += 16;
    pkts.push(buf.subarray(off, off + inclLen));
    off += inclLen;
  }
  return pkts;
}

function parseIp(d, o) {
  if (d.length < o + 20) return null;
  const v = d[o] >> 4;
  if (v === 4) {
    const ihl = (d[o] & 15) * 4;
    const proto = d[o + 9];
    const src = `${d[o+12]}.${d[o+13]}.${d[o+14]}.${d[o+15]}`;
    const dst = `${d[o+16]}.${d[o+17]}.${d[o+18]}.${d[o+19]}`;
    return { proto, src, dst, off: o + ihl };
  }
  return null;
}
function parseTcp(d, o) {
  if (d.length < o + 20) return null;
  const sport = d.readUInt16BE(o), dport = d.readUInt16BE(o + 2);
  const doff = (d[o + 12] >> 4) * 4;
  return { sport, dport, off: o + doff };
}

// Reassemble TCP streams on port 9000, return { client: Buffer, server: Buffer }
function reassembleStreams(pkts, linktype, port) {
  const flows = new Map();
  for (const d of pkts) {
    const ipOff = (linktype === 101 || linktype === 12) ? 0 : 14; // raw IP or Ethernet
    const ip = parseIp(d, ipOff);
    if (!ip || ip.proto !== 6) continue;
    const t = parseTcp(d, ip.off);
    if (!t || (t.dport !== port && t.sport !== port)) continue;
    const payload = d.subarray(t.off);
    if (!payload.length) continue;
    const keyAB = `${ip.src}:${t.sport}>${ip.dst}:${t.dport}`;
    const key = [keyAB, `${ip.dst}:${t.dport}>${ip.src}:${t.sport}`].sort().join('|');
    if (!flows.has(key)) flows.set(key, { clientFirst: keyAB, client: [], server: [] });
    const f = flows.get(key);
    if (keyAB === f.clientFirst) f.client.push(payload); else f.server.push(payload);
  }
  return [...flows.values()].map(f => ({
    client: Buffer.concat(f.client),
    server: Buffer.concat(f.server),
  }));
}

// protobuf { f1: string } — decoder just for the login request
function parseLoginRequest(payload) {
  // 0a <len> <hash> 12 00
  if (payload.length < 3 || payload[0] !== 0x0a) return null;
  const len = payload[1];
  if (payload.length < 2 + len) return null;
  const hash = payload.subarray(2, 2 + len).toString('ascii');
  return hash;
}

export function extractLoginTokens(pcapPath) {
  const buf = fs.readFileSync(pcapPath);
  const { linktype } = parsePcapHeader(buf);
  const pkts = parsePackets(buf, linktype);
  const streams = reassembleStreams(pkts, linktype, 9000);
  const results = [];
  for (const { client, server } of streams) {
    // requests: frame type 0x07; responses: frame type 0x06
    let o = 0;
    const requests = new Map(); // seq -> { cmd, payload }
    while (o + 16 <= client.length) {
      if (client[o] !== 0x24 || client[o + 1] !== 0x00) break;
      const type = client[o + 2], seq = client[o + 3];
      const len = client.readUInt16BE(o + 6);
      const cmd = client.readUInt32LE(o + 8);
      const payload = client.subarray(o + 16, o + 16 + len);
      if (type === 0x07 && cmd === 0x0118) {
        const hash = parseLoginRequest(payload);
        if (hash) requests.set(seq, hash);
      }
      o += 16 + len;
    }
    o = 0;
    while (o + 16 <= server.length) {
      if (server[o] !== 0x24 || server[o + 1] !== 0x00) break;
      const type = server[o + 2], seq = server[o + 3];
      const len = server.readUInt16BE(o + 6);
      const cmd = server.readUInt32LE(o + 8);
      const payload = server.subarray(o + 16, o + 16 + len);
      if (type === 0x06 && cmd === 0x0118 && requests.has(seq)) {
        const status = payload.length >= 4 ? payload.readInt32LE(0) : null;
        results.push({ token: requests.get(seq), status });
      }
      o += 16 + len;
    }
  }
  return results;
}
