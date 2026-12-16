// qnap-snmp: Valet card for a QNAP NAS over SNMP v3 (read-only: GET/GETBULK only, never SET).
// A community plugin (cards) for Valet, https://github.com/askvalet/valet
// Self-contained: a pure-JS DES, because Node 17+ (OpenSSL 3) refuses des-cbc and QTS offers only CBC-DES for v3 privacy.
// OIDs come from QNAP's NAS.mib (enterprises 55062). MIT License, see LICENSE.
import dgram from 'node:dgram';
import crypto from 'node:crypto';
const PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4];
const PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32];
const SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
const IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7];
const FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25];
const E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1];
const P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25];
const S = [
  [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
  [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
  [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
  [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
  [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
  [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
  [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
  [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
];
const bits = buf => { const b = []; for (const x of buf) for (let i = 7; i >= 0; i--) b.push((x >> i) & 1); return b; };
const bytes = b => { const out = Buffer.alloc(b.length / 8); for (let i = 0; i < b.length; i++) out[i >> 3] |= b[i] << (7 - (i & 7)); return out; };
const perm = (b, t) => t.map(i => b[i - 1]);

function subkeys(key) {
  const k = perm(bits(key), PC1); let c = k.slice(0, 28), d = k.slice(28); const ks = [];
  for (const s of SHIFTS) { c = c.slice(s).concat(c.slice(0, s)); d = d.slice(s).concat(d.slice(0, s)); ks.push(perm(c.concat(d), PC2)); }
  return ks;
}
function block(b8, ks) {
  const b = perm(bits(b8), IP); let l = b.slice(0, 32), r = b.slice(32);
  for (const k of ks) {
    const x = perm(r, E).map((v, i) => v ^ k[i]), f = [];
    for (let i = 0; i < 8; i++) { const s = x.slice(i * 6, i * 6 + 6), row = (s[0] << 1) | s[5], col = (s[1] << 3) | (s[2] << 2) | (s[3] << 1) | s[4], v = S[i][row * 16 + col]; f.push((v >> 3) & 1, (v >> 2) & 1, (v >> 1) & 1, v & 1); }
    const nr = perm(f, P).map((v, i) => v ^ l[i]); l = r; r = nr;
  }
  return bytes(perm(r.concat(l), FP));
}
const xor8 = (a, b) => Buffer.from(a.map((x, i) => x ^ b[i]));

function desCbcEncrypt(key, iv, data) {
  const ks = subkeys(key), out = []; let prev = Buffer.from(iv);
  for (let i = 0; i < data.length; i += 8) { prev = block(xor8(data.subarray(i, i + 8), prev), ks); out.push(prev); }
  return Buffer.concat(out);
}
function desCbcDecrypt(key, iv, data) {
  const ks = subkeys(key).reverse(), out = []; let prev = Buffer.from(iv);
  for (let i = 0; i < data.length; i += 8) { const c = data.subarray(i, i + 8); out.push(xor8(block(c, ks), prev)); prev = c; }
  return Buffer.concat(out);
}

// ---------- BER ----------
const len = n => n < 0x80 ? Buffer.from([n]) : (() => { const b = []; while (n > 0) { b.unshift(n & 0xff); n >>>= 8; } return Buffer.from([0x80 | b.length, ...b]); })();
const tlv = (tag, body) => Buffer.concat([Buffer.from([tag]), len(body.length), body]);
const seq = (...xs) => tlv(0x30, Buffer.concat(xs));
const int = n => { const b = []; let v = n; do { b.unshift(v & 0xff); v = Math.floor(v / 256); } while (v > 0); if (b[0] & 0x80) b.unshift(0); return tlv(0x02, Buffer.from(b)); };
const oct = b => tlv(0x04, Buffer.isBuffer(b) ? b : Buffer.from(b ?? ''));
const nul = () => Buffer.from([0x05, 0x00]);
const oid = s => { const p = s.split('.').map(Number); const out = [40 * p[0] + p[1]];
  for (const n of p.slice(2)) { const b = [n & 0x7f]; let v = Math.floor(n / 128); while (v > 0) { b.unshift((v & 0x7f) | 0x80); v = Math.floor(v / 128); } out.push(...b); }
  return tlv(0x06, Buffer.from(out)); };

function read(buf, i = 0) {
  const tag = buf[i]; let l = buf[i + 1], o = i + 2;
  if (l & 0x80) { const k = l & 0x7f; l = 0; for (let j = 0; j < k; j++) l = l * 256 + buf[o + j]; o += k; }
  return { tag, start: o, end: o + l, body: buf.subarray(o, o + l), next: o + l };
}
const kids = b => { const out = []; let i = 0; while (i < b.length) { const t = read(b, i); out.push(t); i = t.next; } return out; };
const uint = b => { let v = 0; for (const x of b) v = v * 256 + x; return v; };
const sint = b => { let v = uint(b); if (b.length && b[0] & 0x80) v -= 2 ** (8 * b.length); return v; };
const oidStr = b => { const p = [Math.floor(b[0] / 40), b[0] % 40]; let v = 0; for (const x of b.subarray(1)) { v = v * 128 + (x & 0x7f); if (!(x & 0x80)) { p.push(v); v = 0; } } return p.join('.'); };
function value(t) {
  switch (t.tag) {
    case 0x02: return sint(t.body);
    case 0x04: return t.body.toString('utf8');
    case 0x06: return oidStr(t.body);
    case 0x40: return [...t.body].join('.');
    case 0x41: case 0x42: case 0x43: case 0x46: return uint(t.body);
    case 0x05: case 0x80: case 0x81: case 0x82: return undefined;
    default: return t.body.toString('hex');
  }
}

// ---------- USM keys (RFC 3414 / 3826) ----------
const H = a => (a === 'MD5' ? 'md5' : 'sha1');
function localize(alg, pass, engineID) {
  const h = crypto.createHash(H(alg)), pw = Buffer.from(pass), chunk = Buffer.alloc(64);
  for (let n = 0; n < 1048576; n += 64) { for (let j = 0; j < 64; j++) chunk[j] = pw[(n + j) % pw.length]; h.update(chunk); }
  const ku = h.digest();
  return crypto.createHash(H(alg)).update(Buffer.concat([ku, engineID, ku])).digest();
}

function createSnmp3({ host, port = 161, user, authProto = 'SHA', authPass, privProto = 'AES', privPass, timeout = 4000, retries = 1 }) {
  const level = privPass ? 3 : authPass ? 1 : 0;          // msgFlags: 1 auth, 2 priv, 4 reportable
  let eng = null, reqId = crypto.randomInt(1, 2 ** 30), salt = BigInt(crypto.randomInt(1, 2 ** 30));
  let keys = null;

  function send(msg) {
    return new Promise((resolve, reject) => {
      const s = dgram.createSocket('udp4'); let tries = 0, timer;
      const go = () => { s.send(msg, port, host, e => e && done(e)); timer = setTimeout(() => (++tries > retries ? done(new Error(`no SNMP answer from ${host}:${port}`)) : go()), timeout); };
      const done = (e, r) => { clearTimeout(timer); s.close(); e ? reject(e) : resolve(r); };
      s.on('message', r => done(null, r)); s.on('error', e => done(e)); go();
    });
  }

  function build(pdu, discovery) {
    const id = ++reqId;
    const flags = discovery ? 4 : 4 | level;
    const engineID = discovery ? Buffer.alloc(0) : eng.id;
    let scoped = seq(oct(engineID), oct(''), pdu(id)), privParams = Buffer.alloc(0);
    if (!discovery && level === 3) {
      salt++; const s8 = Buffer.alloc(8); s8.writeBigUInt64BE(salt & 0xffffffffffffffffn);
      if (privProto === 'AES') {
        const iv = Buffer.concat([Buffer.alloc(4), Buffer.alloc(4), s8]); iv.writeUInt32BE(eng.boots, 0); iv.writeUInt32BE(eng.time(), 4);
        const c = crypto.createCipheriv('aes-128-cfb', keys.priv.subarray(0, 16), iv);
        scoped = oct(Buffer.concat([c.update(scoped), c.final()])); privParams = s8;
      } else {
        const sl = Buffer.alloc(8); sl.writeUInt32BE(eng.boots, 0); sl.writeUInt32BE(Number(salt & 0xffffffffn), 4);
        const iv = Buffer.from(keys.priv.subarray(8, 16).map((b, i) => b ^ sl[i]));
        const pad = Buffer.alloc((8 - (scoped.length % 8)) % 8);
        scoped = oct(desCbcEncrypt(keys.priv.subarray(0, 8), iv, Buffer.concat([scoped, pad]))); privParams = sl;
      }
    }
    const authPlace = Buffer.alloc(!discovery && level ? 12 : 0);
    const usm = seq(oct(engineID), int(discovery ? 0 : eng.boots), int(discovery ? 0 : eng.time()), oct(discovery ? '' : user), oct(authPlace), oct(privParams));
    const msg = seq(int(3), seq(int(id), int(65507), oct(Buffer.from([flags])), int(3)), oct(usm), scoped);
    if (!discovery && level) {
      const mac = crypto.createHmac(H(authProto), keys.auth).update(msg).digest().subarray(0, 12);
      const at = msg.indexOf(authPlace.length ? Buffer.concat([Buffer.from([0x04, 0x0c]), authPlace]) : Buffer.alloc(0));
      mac.copy(msg, at + 2);
    }
    return { id, msg };
  }

  function parse(buf) {
    const [, , secT, data] = kids(read(buf).body);
    const [eid, boots, time, , , privP] = kids(read(secT.body).body);
    let scoped = data;
    if (data.tag === 0x04) {                                   // encrypted
      const enc = data.body, b = uint(boots.body), t = uint(time.body);
      if (privProto === 'AES') { const iv = Buffer.concat([Buffer.alloc(8), privP.body]); iv.writeUInt32BE(b, 0); iv.writeUInt32BE(t, 4);
        const d = crypto.createDecipheriv('aes-128-cfb', keys.priv.subarray(0, 16), iv); scoped = read(Buffer.concat([d.update(enc), d.final()]));
      } else { const iv = Buffer.from(keys.priv.subarray(8, 16).map((x, i) => x ^ privP.body[i]));
        scoped = read(desCbcDecrypt(keys.priv.subarray(0, 8), iv, enc)); }
    }
    const [, , pdu] = kids(scoped.body);
    const [rid, errStat, errIdx, vbl] = kids(pdu.body);
    const vbs = kids(vbl.body).map(v => { const [o, x] = kids(v.body); return { oid: oidStr(o.body), type: x.tag, value: value(x) }; });
    return { engine: { id: Buffer.from(eid.body), boots: uint(boots.body), time: uint(time.body) }, pduType: pdu.tag, reqId: sint(rid.body), error: sint(errStat.body), errorIndex: sint(errIdx.body), vbs };
  }

  async function discover() {
    const { msg } = build(id => tlv(0xa0, Buffer.concat([int(id), int(0), int(0), seq()])), true);
    const r = parse(await send(msg));
    const t0 = Date.now(), base = r.engine.time;
    eng = { id: r.engine.id, boots: r.engine.boots, time: () => base + Math.floor((Date.now() - t0) / 1000) };
    if (level && !keys) keys = { auth: localize(authProto, authPass, eng.id), priv: level === 3 ? localize(authProto, privPass, eng.id) : null };
  }

  const REPORTS = { '1.3.6.1.6.3.15.1.1.3.0': 'unknown user name', '1.3.6.1.6.3.15.1.1.5.0': 'wrong authentication password or protocol',
    '1.3.6.1.6.3.15.1.1.6.0': 'decryption failed (wrong privacy password or protocol)', '1.3.6.1.6.3.15.1.1.1.0': 'security level not supported for this user',
    '1.3.6.1.6.3.15.1.1.2.0': 'not in time window', '1.3.6.1.6.3.15.1.1.4.0': 'unknown engine ID' };

  async function request(pdu, again = true) {
    if (!eng) await discover();
    const { msg } = build(pdu);
    let r;
    try { r = parse(await send(msg)); } catch (e) { if (/no SNMP answer/.test(e.message)) throw new Error(`${e.message} (wrong privacy settings are silently dropped by some agents)`); throw e; }
    if (r.pduType === 0xa8) {                                  // Report
      const why = REPORTS[r.vbs[0]?.oid] ?? `SNMP report ${r.vbs[0]?.oid}`;
      if (again && /time window|engine ID/.test(why)) { eng = null; return request(pdu, false); }
      throw new Error(`SNMPv3: ${why}`);
    }
    if (r.error) throw new Error(`SNMP error status ${r.error}`);
    return r.vbs;
  }

  const get = oids => request(id => tlv(0xa0, Buffer.concat([int(id), int(0), int(0), seq(...oids.map(o => seq(oid(o), nul())))])));

  async function walk(root, max = 2000) {
    const out = []; let cur = root;
    while (out.length < max) {
      const vbs = await request(id => tlv(0xa5, Buffer.concat([int(id), int(0), int(25), seq(seq(oid(cur), nul()))])));
      let stop = false;
      for (const v of vbs) { if (v.type === 0x82 || !v.oid.startsWith(root + '.')) { stop = true; break; } out.push(v); cur = v.oid; }
      if (stop || !vbs.length) break;
    }
    return out;
  }

  return { get, walk, discover };
}

// ---------- Valet integration ----------
const Q = '1.3.6.1.4.1.55062.1.10', T = '1.3.6.1.4.1.55062.1.12';
const gb = b => b >= 1e12 ? `${(b / 1e12).toFixed(1)} TB` : `${Math.round(b / 1e9)} GB`;
const table = (vbs, base) => { const rows = {}; for (const v of vbs) { const [col, idx] = v.oid.slice(base.length + 1).split('.'); (rows[idx] ??= {})[col] = v.value; } return Object.values(rows); };

export default ({ z, defineIntegration }) => defineIntegration({
  type: 'qnap-snmp',
  name: 'QNAP NAS (SNMP v3)',
  config: z.object({
    host: z.string(),
    port: z.number().default(161),
    user: z.string(),
    authProto: z.enum(['SHA', 'MD5']).default('SHA'),
    authPass: z.string(),
    privProto: z.enum(['DES', 'AES']).default('DES'),
    privPass: z.string().optional(),
    href: z.string().optional(),
    title: z.string().default('NAS'),
    warnPct: z.number().default(80),
    badPct: z.number().default(90),
    hotDiskC: z.number().default(50),
    interval: z.number().default(120_000),
  }).strict(),
  create(cfg) {
    const snmp = createSnmp3({ host: cfg.host, port: cfg.port, user: cfg.user, authProto: cfg.authProto, authPass: cfg.authPass, privProto: cfg.privProto, privPass: cfg.privPass });
    async function read() {
      const [sys, vols, raids, disks] = [
        await snmp.get([`${T}.11.0`, `${T}.12.0`, `${T}.13.0`, `${T}.14.0`]).catch(() => []),
        await snmp.walk(`${Q}.9.1`), await snmp.walk(`${Q}.5.1`), await snmp.walk(`${Q}.2.1`)];
      const num = s => parseFloat(String(s ?? '').replace(/[^\d.]/g, '')) || 0;
      const sv = Object.fromEntries(sys.map(v => [v.oid.split('.').at(-2), v.value]));
      // volumeTable sizes are in KB; raid/disk sizes in bytes
      const volumes = table(vols, `${Q}.9.1`).map(r => { const total = r['3'] * 1024, free = r['4'] * 1024, pct = total ? Math.round((1 - free / total) * 100) : 0;
        return { name: r['8'], status: r['5'], total, free, used: total - free, pct }; });
      const raid = table(raids, `${Q}.5.1`).map(r => ({ name: r['3'], status: r['4'], size: r['5'], level: r['7'] }));
      const disk = table(disks, `${Q}.2.1`).map(r => ({ slot: r['2'], model: r['4'], status: r['7'], tempC: r['8'], size: r['9'] }));
      const memTotal = num(sv['13']), memFree = num(sv['14']);
      return { volumes, raid, disk, cpuPct: num(sv['12']), sysTemp: sv['11'], memPct: memTotal ? Math.round((1 - memFree / memTotal) * 100) : null };
    }
    function card(d) {
      const tonePct = p => p >= cfg.badPct ? 'bad' : p >= cfg.warnPct ? 'warn' : 'good';
      const okState = s => /^(ready|good)$/i.test(s);
      const items = [
        ...d.volumes.map(v => ({ title: v.name, subtitle: `${gb(v.used)} of ${gb(v.total)} used${okState(v.status) ? '' : ` · ${v.status}`}`, meta: `${v.pct}%`, pct: v.pct / 100, tone: okState(v.status) ? tonePct(v.pct) : 'warn' })),
        ...d.raid.map(r => ({ title: `RAID ${r.level} ${r.name.replace('/dev/', '')}`, subtitle: `${gb(r.size)} · ${r.status}`, dot: okState(r.status) ? 'good' : 'bad', tone: okState(r.status) ? 'good' : 'bad' })),
        ...d.disk.map(k => ({ title: `Disk ${k.slot}`, subtitle: `${k.model} · ${gb(k.size)} · ${k.status}`, meta: `${k.tempC}°C`, dot: okState(k.status) ? (k.tempC >= cfg.hotDiskC ? 'warn' : 'good') : 'warn', tone: okState(k.status) ? (k.tempC >= cfg.hotDiskC ? 'warn' : 'good') : 'warn' })),
        { title: 'CPU / memory', subtitle: `CPU ${d.cpuPct}% · memory ${d.memPct ?? "?"}% used · system ${d.sysTemp ?? "?"}°C`, pct: d.memPct != null ? d.memPct / 100 : undefined, tone: 'neutral' },
      ];
      const bad = [...d.raid.filter(r => !okState(r.status)).map(r => `${r.name.replace('/dev/', '')} ${r.status.toLowerCase()}`),
        ...d.disk.filter(k => !okState(k.status)).map(k => `disk ${k.slot} ${k.status.toLowerCase()}`),
        ...d.volumes.filter(v => !okState(v.status)).map(v => `${v.name} ${v.status.toLowerCase()}`)];
      const fullest = d.volumes.reduce((a, v) => (v.pct > (a?.pct ?? -1) ? v : a), null);
      const tone = d.raid.some(r => !okState(r.status)) ? 'bad' : bad.length ? 'warn' : fullest ? tonePct(fullest.pct) : 'good';
      return { type: 'list', title: cfg.title, icon: 'disk', href: cfg.href, items,
        summary: { label: cfg.title, icon: 'disk', value: fullest ? `${fullest.pct}%` : '?', pct: fullest ? fullest.pct / 100 : undefined, tone,
          sub: bad.length ? bad.join(', ') : `fullest: ${fullest?.name ?? '?'}`, detail: `CPU ${d.cpuPct}% · mem ${d.memPct}%` } };
    }
    return {
      widgets: {
        storage: { title: cfg.title, interval: cfg.interval, card: 'list', async fetch() { return card(await read()); } },
      },
      tools: {
        nas_storage: {
          live: true, label: 'Checked the NAS',
          description: 'QNAP NAS health over SNMP: % full and status of each volume, RAID group status (flags a degraded mirror), each disk with temperature and SMART status, CPU and memory use.',
          access: 'read', input: z.object({}),
          async run() { const d = await read(); return { data: d, card: card(d) }; },
        },
      },
    };
  },
});
