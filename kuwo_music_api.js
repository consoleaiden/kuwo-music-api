#!/usr/bin/env node
/*
 * kuwo_music_api.js —— 酷我车机版 API 独立封装（单文件，零第三方依赖，Node.js >= 14）
 *
 * 功能：传入 歌曲名 + 歌手 + 音质名称/代码 ->
 *   ① WBD 搜索 API（AES-128-ECB 加密请求 + AES 加密响应，签名 sign=MD5(appId+b64+time)）
 *      取匹配度最高的歌曲 rid（通常为第一条）
 *   ② music.pay 取各音质 token + 服务端 timestamp（明文 form POST）
 *   ③ 按音质构造 mobi.s 明文 query -> kpk 加密（AES-128-ECB key="14505b09374869d9"，
 *      PKCS7，URL-safe Base64，'.' 填充）-> mobi.s?f=kwxs&q=... -> 播放直链
 *
 * 用法一（命令行）：
 *   node kuwo_music_api.js "晴天" "周杰伦" 320k
 *   node kuwo_music_api.js "晴天" "周杰伦" lossless --json
 *
 * 用法二（作为模块）：
 *   const kw = require('./kuwo_music_api.js');
 *   const r = await kw.getPlayUrl({ song: '晴天', artist: '周杰伦', quality: '320k' });
 *   // r.ok, r.match.rid, r.play.url, r.play.format, r.play.bitrate ...
 *
 * 用法三（作为 HTTP 接口服务，供其它 app 调用）：
 *   node kuwo_music_api.js --serve 8787 [--host 0.0.0.0]
 *   GET  /api/playurl?song=晴天&artist=周杰伦&quality=320k
 *   POST /api/playurl   JSON: {"song":"晴天","artist":"周杰伦","quality":"320k"}
 *   GET  /api/health
 *
 * 音质名称/代码（quality 参数，不区分大小写）：
 *   48kaac（48k AAC） | 128k（标准 MP3） | 320k（高品 MP3） | lossless（无损 FLAC）
 *   hires（Hi-Res mflac） | db（DB 超品 mflac） | vip（VIP kmgg）
 *   别名：48k/aac -> 48kaac, 128/128kmp3/mp3/标准 -> 128k, 320/320kmp3/高品 -> 320k,
 *         flac/无损 -> lossless, hi-res -> hires, 超品 -> db, kmgg -> vip
 */

'use strict';

const http = require('http');
const https = require('https');
const zlib = require('zlib');
const crypto = require('crypto');

// ---------------------------------------------------------------------------
// 1. 加密体系（与酷我车机版 7.6.6.21 对齐）
// ---------------------------------------------------------------------------

// WBD 通道（搜索等 /api/bd/*）：AES-128-ECB + PKCS7，密钥 hex
const WBD_KEY = Buffer.from('c3e269fdfa33ed31f8c3db395958fe90', 'hex');
const WBD_APP_ID = 'w7nzekj4dkgq';

// kpk 取链通道（mobi.s）：AES-128-ECB + PKCS7，密钥 ASCII
const KPK_KEY = Buffer.from('14505b09374869d9', 'ascii');
const KPK_SUFFIX = '&source=kwradio_ar_6.0.0.9_B_jiakong_vh.apk';

function aesEcbEncrypt(buf, key) {
  const c = crypto.createCipheriv('aes-128-ecb', key, null);
  c.setAutoPadding(true); // PKCS7
  return Buffer.concat([c.update(buf), c.final()]);
}

function aesEcbDecryptRaw(buf, key) {
  // 与真机/Python 一致：截断到 16 字节整数倍，不自动去填充，后续按 zlib/PKCS7 处理
  const n = Math.floor(buf.length / 16) * 16;
  const c = crypto.createDecipheriv('aes-128-ecb', key, null);
  c.setAutoPadding(false);
  return Buffer.concat([c.update(buf.subarray(0, n)), c.final()]);
}

function md5Hex(s) {
  return crypto.createHash('md5').update(s, 'utf8').digest('hex');
}

// kpk 加密：明文 query + 固定后缀 -> PKCS7 -> AES-128-ECB -> URL-safe Base64 -> '=' 替换为 '.'
function kpkEncryptQuery(query) {
  const pt = query + (query ? KPK_SUFFIX : KPK_SUFFIX.slice(1));
  const ct = aesEcbEncrypt(Buffer.from(pt, 'utf8'), KPK_KEY);
  return ct.toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, (m) => '.'.repeat(m.length));
}

// WBD 响应解密：URL 解码 -> Base64 -> AES-128-ECB 解密 -> 尝试 gunzip/zlib/raw-deflate -> 失败则去 PKCS7
function wbdInflate(p) {
  // 密文 = AES(gzip/zlib/raw-deflate/JSON + PKCS7 填充)，填充字节最多 16 个。
  // Node 的 zlib 遇到尾部 PKCS7 填充会报错，而 Python decompressobj 会忽略，故逐级裁剪重试。
  const attempts = [zlib.gunzipSync, zlib.inflateSync, zlib.inflateRawSync];
  const tryAll = (buf) => {
    for (const fn of attempts) {
      try {
        const out = fn(buf);
        if (out && out.length) return out;
      } catch (e) { /* try next */ }
    }
    return null;
  };
  let out = tryAll(p);
  if (out) return out;
  const last = p.length ? p[p.length - 1] : 0;
  const cuts = [];
  if (last > 0 && last <= 16 && last < p.length) cuts.push(last);
  for (let c = 1; c <= 16 && c < p.length; c++) if (cuts.indexOf(c) < 0) cuts.push(c);
  for (const cut of cuts) {
    out = tryAll(p.subarray(0, p.length - cut));
    if (out) return out;
  }
  // 未压缩 JSON：去 PKCS7 填充
  const pad = last;
  if (pad > 0 && pad <= 16 && pad <= p.length) {
    let ok = true;
    for (let i = p.length - pad; i < p.length; i++) {
      if (p[i] !== pad) { ok = false; break; }
    }
    if (ok) return p.subarray(0, p.length - pad);
  }
  return p;
}

function wbdDecrypt(text) {
  let s = decodeURIComponent(String(text || '').trim())
    .replace(/-/g, '+')
    .replace(/_/g, '/');
  s += '='.repeat((4 - (s.length % 4)) % 4);
  const plain = wbdInflate(aesEcbDecryptRaw(Buffer.from(s, 'base64'), WBD_KEY));
  return plain.toString('utf8');
}

// 构造 WBD 请求 query string：data=<AES(JSON) 的 Base64 URL 编码>&sign=MD5(appId+b64+time).upper()
const WBD_DEV = {
  uid: '543406530',
  sid: '2023176429',
  loginUid: '543406530',
  loginSid: '2023176429',
  devId: 'C_APK_guanwang_96af64b7d6c046b9a08625e40f7d68cd',
  appUid: '2971736474',
  sFrom: 'kuwo_sdk',
  platform: 'car',
  q36: 'eb1ed930ebf1d5339783d20010001c01ab17',
  channel: 'C_APK_guanwang',
  version: '7.6.6.21',
  user_type: 'AP',
  carSource: 'kwplayercar_ar_7.6.6.21_C_APK_guanwang.apk',
  virtualUid: -1,
  virtualSid: '',
};

function wbdBuildQuery(params) {
  const payload = Object.assign({}, WBD_DEV, params || {});
  // 紧凑 JSON（无空格），UTF-8 原文（中文不转义），与客户端/Python 一致
  const raw = Buffer.from(JSON.stringify(payload), 'utf8');
  const b64 = aesEcbEncrypt(raw, WBD_KEY).toString('base64');
  const ts = String(Date.now());
  const sign = md5Hex(WBD_APP_ID + b64 + ts).toUpperCase();
  const data = encodeURIComponent(b64);
  return 'data=' + data + '&sign=' + sign + '&appId=' + WBD_APP_ID +
    '&time=' + ts + '&q36=' + WBD_DEV.q36 + '&encv=v2';
}

// ---------------------------------------------------------------------------
// 2. 公共参数 / 音质表（酷我车机版取链）
// ---------------------------------------------------------------------------

const UA_DEFAULT = 'kwplayercar_ar_7.6.6.21';
const UA_WBD = 'Dalvik/2.1.0 (Linux; U; Android 15; 2211133C Build/3e273e2.2)';

const PAY_COMMON_QS =
  'user=C_APK_guanwang_13ccdd33cce64d5fb7ec3e00c2084801' +
  '&randomcode=13ccdd33cce64d5fb7ec3e00c2084801' +
  '&prod=kwplayercar_ar_7.6.6.21&corp=kuwo&vipver=7.6.6.21' +
  '&source=kwplayercar_ar_7.6.6.21_C_APK_guanwang.apk' +
  '&packageName=cn.kuwo.kwmusiccar' +
  '&packageSign=c29a5a2ca235f326a4800335ecafbf31ace2d0a2' +
  '&q36=eb1ed930ebf1d5339783d20010001c01ab17' +
  '&appuid=2970277524&loginUid=543406530&loginSid=2098061016' +
  '&localUid=-1&carModel=null';

const PAY_COOKIE =
  'user=C_APK_guanwang_13ccdd33cce64d5fb7ec3e00c2084801,ct=21,cv=76621,' +
  'chid=kwplayercar_ar_7.6.6.21_C_APK_guanwang.apk,os_ver=35,' +
  'QIMEI36=eb1ed930ebf1d5339783d20010001c01ab17,loginUid=543406530,' +
  'loginSid=2098061016,tmeAppID=kwplayercar,nettype=WIFI,appUid=2970277524,' +
  'rom=Xiaomi/2211133C/fuxi';

const KW_SOURCE = 'kwradio_ar_6.0.0.9_B_jiakong_vh.apk';
const KW_COMMON_QS =
  'user=C_APK_guanwang_13ccdd33cce64d5fb7ec3e00c2084801' +
  '&randomcode=13ccdd33cce64d5fb7ec3e00c2084801' +
  '&prod=kwplayercar_ar_7.6.6.21&corp=kuwo&vipver=7.6.6.21' +
  '&source=' + KW_SOURCE +
  '&packageName=cn.kuwo.kwmusiccar' +
  '&packageSign=c29a5a2ca235f326a4800335ecafbf31ace2d0a2' +
  '&q36=eb1ed930ebf1d5339783d20010001c01ab17' +
  '&appuid=2970277524&loginUid=543406530&loginSid=2098061016' +
  '&localUid=-1&carModel=null';

const QUALITIES = {
  '48kaac': { code: '48kaac', name: '48k AAC', br: '48kaac', fmt: 'aac|mp3', tokenKey: 'L', expectBitrate: 48 },
  '128k': { code: '128k', name: '标准 128k MP3', br: '128kmp3', fmt: 'mp3|aac', tokenKey: 'H', expectBitrate: 128 },
  '320k': { code: '320k', name: '高品 320k MP3', br: '320kmp3', fmt: 'mp3|aac', tokenKey: 'S', expectBitrate: 320 },
  'lossless': { code: 'lossless', name: '无损 FLAC', br: '2000kflac', fmt: 'flac|mp3|aac', tokenKey: 'F', expectBitrate: 2000 },
  'hires': { code: 'hires', name: 'Hi-Res mflac', br: '20201kmflac', fmt: 'flac|mp3|aac', tokenKey: 'ZPGA201', expectBitrate: 20201 },
  'db': { code: 'db', name: 'DB 超品 mflac', br: '20900kmflac', fmt: 'flac|mp3|aac', tokenKey: 'ZPLY', expectBitrate: 20900 },
  'vip': { code: 'vip', name: 'VIP kmgg', br: '24000kmgg', fmt: 'mgg|flac|mp3|aac', tokenKey: 'ZPGA714', expectBitrate: 24000 },
};

const QUALITY_ALIASES = {
  '48k': '48kaac', '48': '48kaac', 'aac': '48kaac',
  '128': '128k', '128kmp3': '128k', 'mp3': '128k', '标准': '128k', 'standard': '128k',
  '320': '320k', '320kmp3': '320k', '高品': '320k', '高品质': '320k', 'high': '320k',
  'flac': 'lossless', '无损': 'lossless', '2000kflac': 'lossless',
  'hi-res': 'hires', 'hi_res': 'hires', 'hires': 'hires', '20201kmflac': 'hires',
  '超品': 'db', 'db超品': 'db', '20900kmflac': 'db',
  'kmgg': 'vip', '24000kmgg': 'vip', '臻品': 'vip',
};

function resolveQuality(q) {
  const raw = String(q == null ? '' : q).trim();
  const key = raw.toLowerCase();
  let code = QUALITIES[key] ? key : QUALITY_ALIASES[key];
  if (!code) {
    // 容错：允许 "320k mp3" / "高品 320k" 等带说明的写法
    for (const k of Object.keys(QUALITIES)) {
      if (key.includes(k)) { code = k; break; }
    }
  }
  if (!code && !raw) code = '320k'; // 默认高品 320k MP3
  if (!code) {
    const err = new Error('不支持的音质: "' + raw + '"；可选: ' + Object.keys(QUALITIES).join(', '));
    err.code = 'BAD_QUALITY';
    throw err;
  }
  return QUALITIES[code];
}

// ---------------------------------------------------------------------------
// 3. HTTP 请求封装（Node 内置 http/https，支持重定向）
// ---------------------------------------------------------------------------

function request(url, opts, redirects) {
  opts = opts || {};
  redirects = redirects || 0;
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(url); } catch (e) { return reject(new Error('无效 URL: ' + url)); }
    const lib = u.protocol === 'https:' ? https : http;
    const headers = Object.assign({
      'User-Agent': UA_DEFAULT,
      'Accept-Encoding': 'identity',
    }, opts.headers || {});
    const method = (opts.method || 'GET').toUpperCase();
    const body = opts.body == null ? null : Buffer.isBuffer(opts.body) ? opts.body : Buffer.from(String(opts.body), 'utf8');
    if (body) headers['Content-Length'] = Buffer.byteLength(body);
    const req = lib.request({
      protocol: u.protocol,
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      method: method,
      headers: headers,
      timeout: opts.timeout || 20000,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        const loc = res.headers.location;
        if ([301, 302, 303, 307, 308].indexOf(res.statusCode) >= 0 && loc && redirects < 5) {
          const next = new URL(loc, url).toString();
          const nextMethod = (res.statusCode === 303 || ((res.statusCode === 301 || res.statusCode === 302) && method === 'POST')) ? 'GET' : method;
          return resolve(request(next, Object.assign({}, opts, { method: nextMethod, body: nextMethod === 'GET' ? null : body }), redirects + 1));
        }
        resolve({ status: res.statusCode, headers: res.headers, body: buf });
      });
    });
    req.on('timeout', () => req.destroy(new Error('请求超时: ' + u.hostname)));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

// ---------------------------------------------------------------------------
// 4. 业务接口
// ---------------------------------------------------------------------------

// 4.1 WBD 加密搜索（搜索歌曲）
async function wbdSearchMusic(key, page, rn) {
  const params = { key: key, songName: key, pn: page || 0, rn: rn || 20 };
  const qs = wbdBuildQuery(params);
  const url = 'http://wbd.kuwo.cn/api/bd/music/search_music?' + qs;
  const res = await request(url, { method: 'GET', headers: { 'User-Agent': UA_WBD } });
  if (res.status !== 200) throw new Error('搜索接口 HTTP ' + res.status);
  // 响应体可能是 URL 编码过的 Base64 密文
  const plainText = wbdDecrypt(res.body.toString('utf8'));
  let obj;
  try { obj = JSON.parse(plainText); }
  catch (e) { throw new Error('搜索响应解析失败: ' + plainText.slice(0, 160)); }
  if (String(obj.code) !== '200') {
    throw new Error('搜索接口返回错误 code=' + obj.code + ' msg=' + (obj.msg || obj.message || ''));
  }
  const data = obj.data || {};
  const list = Array.isArray(data.list) ? data.list : (Array.isArray(obj.data) ? obj.data : []);
  return { list: list, total: data.total != null ? data.total : list.length, raw: obj };
}

// 4.2 匹配度打分（歌名 + 歌手）
function normText(s) {
  return String(s == null ? '' : s).toLowerCase()
    .replace(/\([^)]*\)|（[^）]*）|\[[^\]]*\]|【[^】]*】/g, '') // 去括号备注
    .replace(/[\s\u3000·•・\-_—–/\\&+,，。.!！?？'"“”‘’:：;；、~～|]/g, '');
}

function bigramDice(a, b) {
  if (!a || !b) return 0;
  if (a === b) return 1;
  if (a.length < 2 || b.length < 2) return a === b ? 1 : 0;
  const map = new Map();
  for (let i = 0; i < a.length - 1; i++) {
    const g = a.slice(i, i + 2);
    map.set(g, (map.get(g) || 0) + 1);
  }
  let hit = 0;
  for (let i = 0; i < b.length - 1; i++) {
    const g = b.slice(i, i + 2);
    const c = map.get(g) || 0;
    if (c > 0) { hit++; map.set(g, c - 1); }
  }
  return (2 * hit) / ((a.length - 1) + (b.length - 1));
}

function textSim(a, b) {
  const x = normText(a), y = normText(b);
  if (!x || !y) return 0;
  if (x === y) return 1;
  if (x.includes(y) || y.includes(x)) {
    const ratio = Math.min(x.length, y.length) / Math.max(x.length, y.length);
    // 包含关系只在长度占比 >= 50% 时给高分；否则（长串里碰巧含短片段）仅按 bigram 计算
    if (ratio >= 0.5) return 0.75 + 0.2 * ratio;
    return bigramDice(x, y) * 0.9;
  }
  return bigramDice(x, y);
}

function artistSim(want, got) {
  const w = normText(want);
  const g = normText(got);
  if (!w) return 0;
  if (!g) return 0;
  if (w === g) return 1;
  if (g.includes(w) || w.includes(g)) {
    return 0.85 + 0.1 * (Math.min(w.length, g.length) / Math.max(w.length, g.length));
  }
  // 多歌手用 & / , 分隔：取各段最佳
  const parts = String(got).split(/\s*(?:&|,|，|\/|、|;|；)\s*/).filter(Boolean);
  let best = 0;
  for (const p of parts) {
    const n = normText(p);
    if (!n) continue;
    if (n === w || n.includes(w) || w.includes(n)) best = Math.max(best, 0.9);
    else best = Math.max(best, bigramDice(w, n));
  }
  return best;
}

function scoreCandidate(want, item) {
  const name = item.name || item.songName || item.title || '';
  const artist = item.artist || item.artistName || item.singer || '';
  const ts = textSim(want.song, name);
  const as = want.artist ? artistSim(want.artist, artist) : 0;
  // 歌名权重 0.72，歌手权重 0.28；无歌手输入时只看歌名
  const score = want.artist ? (ts * 0.72 + as * 0.28) : ts;
  return { score: Math.round(score * 10000) / 10000, titleSim: ts, artistSim: as, name: name, artist: artist };
}

function pickBest(want, list) {
  let best = null;
  for (let i = 0; i < list.length; i++) {
    const it = list[i] || {};
    const sc = scoreCandidate(want, it);
    if (sc.titleSim < 0.6) continue; // 歌名相似度过低直接丢弃，避免返回无关歌曲
    const rid = it.id != null ? it.id : (it.rid != null ? it.rid : it.musicrid);
    if (rid == null) continue;
    // 分数相同时保留更靠前的结果（搜索排序本身即相关度）
    if (!best || sc.score > best.score + 1e-9) {
      best = {
        rid: String(rid).replace(/^MUSIC_/i, ''),
        name: sc.name,
        artist: sc.artist,
        album: it.album || it.albumName || '',
        score: sc.score,
        titleSim: sc.titleSim,
        artistSim: sc.artistSim,
        index: i,
        listTotal: list.length,
      };
    }
  }
  return best;
}

// 4.3 music.pay：取各音质 token + 服务端 timestamp
async function musicPay(rid) {
  const body =
    'uid=543406530&sid=2098061016&ver=7.6.6.21' +
    '&src=kwplayercar_ar_7.6.6.21_C_APK_guanwang.apk' +
    '&op=query&action=play&signver=new&filter=no' +
    '&playQuality=4' +
    '&carSource=kwplayercar_ar_7.6.6.21_C_APK_guanwang.apk' +
    '&source=kwplayercar_ar_7.6.6.21_C_APK_guanwang.apk' +
    '&ids=' + encodeURIComponent(rid);
  const url = 'http://musicpaycar.kuwo.cn/music.pay?' + PAY_COMMON_QS +
    '&randomcode=13ccdd33cce64d5fb7ec3e00c2084801&clienttimestamp=' + Date.now();
  const res = await request(url, {
    method: 'POST',
    headers: {
      'User-Agent': 'Mozilla/5.0',
      'Content-Type': 'application/x-www-form-urlencoded',
      'Cookie': PAY_COOKIE,
    },
    body: body,
  });
  if (res.status !== 200) throw new Error('music.pay HTTP ' + res.status);
  let j;
  try { j = JSON.parse(res.body.toString('utf8')); }
  catch (e) { throw new Error('music.pay 响应非 JSON: ' + res.body.toString('utf8').slice(0, 160)); }
  const song = (j.songs && j.songs[0]) || {};
  return {
    tokens: song.token || {},
    timestamp: j.timestamp || 0,
    name: song.name || '',
    errormsg: j.errormsg || '',
    raw: j,
  };
}

// 4.4 构造 mobi.s 明文 query
function buildQuery(rid, br, fmt, mode, token, srvTs, bctoken) {
  return KW_COMMON_QS +
    '&type=convert_url_with_sign&br=' + br +
    '&format=' + fmt + '&sig=0&rid=' + rid +
    '&bc_token=' + bctoken + '&priority=bitrate&network=WIFI&mode=' + mode +
    '&uid=2970277524' +
    (token ? '&token=' + token : '') +
    (srvTs ? '&timestamp=' + srvTs : '') +
    '&surl=1';
}

// 4.5 取播放直链：kpk 加密 query -> mobi.s
async function takePlayUrl(rid, quality, pay) {
  pay = pay || await musicPay(rid);
  const toks = pay.tokens || {};
  const srvTs = pay.timestamp || 0;
  const bc = toks.F || crypto.randomBytes(16).toString('hex');
  const token = toks[quality.tokenKey] || '';
  const queryPlain = buildQuery(rid, quality.br, quality.fmt, 'play', token, srvTs, bc);
  const qCipher = kpkEncryptQuery(queryPlain);
  const url = 'https://mobi.kuwo.cn/mobi.s?f=kwxs&q=' + qCipher;
  const res = await request(url, { method: 'GET', headers: { 'User-Agent': UA_DEFAULT } });
  if (res.status !== 200) throw new Error('mobi.s HTTP ' + res.status);
  let obj;
  try { obj = JSON.parse(res.body.toString('utf8')); }
  catch (e) { throw new Error('mobi.s 响应非 JSON: ' + res.body.toString('utf8').slice(0, 160)); }
  const d = obj.data || {};
  if (String(obj.code) !== '200' || !d.url) {
    return { ok: false, code: obj.code, msg: obj.msg || obj.errormsg || '未返回播放地址', url: null, raw: obj, queryPlain: queryPlain };
  }
  return {
    ok: true,
    url: d.url,
    format: d.format || '',
    bitrate: d.bitrate != null ? Number(d.bitrate) : null,
    expectBitrate: quality.expectBitrate,
    downgraded: d.bitrate != null && Number(d.bitrate) !== quality.expectBitrate,
    duration: d.duration != null ? Number(d.duration) : null,
    ekey: d.ekey || '',
    quality: quality.code,
    raw: obj,
    queryPlain: queryPlain,
  };
}

// ---------------------------------------------------------------------------
// 5. 统一对外入口
// ---------------------------------------------------------------------------

/**
 * 传入歌曲名 + 歌手 + 音质名称/代码，返回匹配歌曲的播放直链。
 * @param {Object|string} input {song, artist, quality} 或直接传 song 字符串
 * @param {string} [artist]
 * @param {string} [quality]
 * @param {Object} [options] { debug:boolean }
 * @returns {Promise<Object>}
 */
async function getPlayUrl(input, artist, quality, options) {
  let req;
  if (input && typeof input === 'object') {
    req = { song: input.song || input.name || input.title, artist: input.artist || input.singer || '', quality: input.quality || input.q || '320k' };
    options = input.options || options || {};
  } else {
    req = { song: input, artist: artist || '', quality: quality || '320k' };
    options = options || {};
  }
  const t0 = Date.now();
  try {
    if (!req.song || !String(req.song).trim()) {
      return { ok: false, error: '缺少 song 参数', code: 'BAD_PARAM' };
    }
    const want = { song: String(req.song).trim(), artist: String(req.artist || '').trim() };
    const q = resolveQuality(req.quality);

    // ① 搜索：优先「歌名 + 歌手」，无结果再退化为「歌名」
    let searchKey = want.artist ? (want.song + ' ' + want.artist) : want.song;
    let sr = await wbdSearchMusic(searchKey, 0, 20);
    let best = pickBest(want, sr.list);
    if (!best && want.artist) {
      searchKey = want.song;
      sr = await wbdSearchMusic(searchKey, 0, 20);
      best = pickBest(want, sr.list);
    }
    if (!best) {
      return { ok: false, error: '未搜索到匹配歌曲: ' + searchKey, code: 'NO_MATCH', query: want, quality: q.code, elapsedMs: Date.now() - t0 };
    }

    // ② music.pay + ③ kpk 取链
    const pay = await musicPay(best.rid);
    const play = await takePlayUrl(best.rid, q, pay);

    const out = {
      ok: !!play.ok,
      query: { song: want.song, artist: want.artist, quality: q.code, qualityName: q.name },
      match: Object.assign({}, best, { searchKey: searchKey, total: sr.total, nameInPay: pay.name, errormsg: pay.errormsg || '' }),
      play: play.ok ? {
        url: play.url,
        format: play.format,
        bitrate: play.bitrate,
        expectBitrate: play.expectBitrate,
        downgraded: play.downgraded,
        duration: play.duration,
        ekey: play.ekey,
        quality: play.quality,
      } : { error: play.msg, code: play.code, raw: play.raw },
      elapsedMs: Date.now() - t0,
    };
    if (!play.ok) out.error = '取链失败: ' + (play.msg || ('code=' + play.code));
    if (options && options.debug) {
      out.debug = {
        payTokens: Object.keys(pay.tokens || {}),
        payTimestamp: pay.timestamp,
        queryPlain: play.queryPlain,
      };
    }
    return out;
  } catch (e) {
    return {
      ok: false,
      error: e && e.message ? e.message : String(e),
      code: (e && e.code) || 'ERROR',
      elapsedMs: Date.now() - t0,
    };
  }
}

// 兼容别名
const searchAndGetPlayUrl = getPlayUrl;

// ---------------------------------------------------------------------------
// 6. HTTP 接口服务（--serve）
// ---------------------------------------------------------------------------

function startServer(port, host) {
  port = port || 8787;
  host = host || '127.0.0.1';
  const server = http.createServer((req, res) => {
    const send = (status, obj) => {
      const body = Buffer.from(JSON.stringify(obj, null, 2), 'utf8');
      res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': body.length,
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
      });
      res.end(body);
    };
    const u = new URL(req.url, 'http://' + (req.headers.host || 'localhost'));
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
      });
      return res.end();
    }
    if (u.pathname === '/api/health') {
      return send(200, { ok: true, service: 'kuwo_music_api', qualities: Object.keys(QUALITIES), time: new Date().toISOString() });
    }
    if (u.pathname === '/api/playurl') {
      if (req.method === 'GET') {
        const song = u.searchParams.get('song') || u.searchParams.get('name') || '';
        const artist = u.searchParams.get('artist') || u.searchParams.get('singer') || '';
        const quality = u.searchParams.get('quality') || u.searchParams.get('q') || '320k';
        const debug = u.searchParams.get('debug') === '1';
        return getPlayUrl({ song, artist, quality, options: { debug } })
          .then((r) => send(r.ok ? 200 : (r.code === 'BAD_PARAM' || r.code === 'BAD_QUALITY' ? 400 : 404), r));
      }
      if (req.method === 'POST') {
        let chunks = [];
        let size = 0;
        req.on('data', (c) => { size += c.length; if (size <= 1024 * 1024) chunks.push(c); });
        req.on('end', () => {
          let body = {};
          const raw = Buffer.concat(chunks).toString('utf8').trim();
          if (raw) {
            try { body = JSON.parse(raw); }
            catch (e) {
              // 兼容 form 提交
              const sp = new URLSearchParams(raw);
              body = { song: sp.get('song'), artist: sp.get('artist'), quality: sp.get('quality') };
            }
          }
          const song = body.song || body.name || '';
          const artist = body.artist || body.singer || '';
          const quality = body.quality || body.q || '320k';
          getPlayUrl({ song, artist, quality, options: { debug: !!body.debug } })
            .then((r) => send(r.ok ? 200 : (r.code === 'BAD_PARAM' || r.code === 'BAD_QUALITY' ? 400 : 404), r));
        });
        return;
      }
      return send(405, { ok: false, error: 'method not allowed' });
    }
    send(404, { ok: false, error: 'not found', endpoints: ['/api/playurl', '/api/health'] });
  });
  server.on('error', (e) => {
    if (e && e.code === 'EADDRINUSE') {
      console.error('端口 ' + port + ' 已被占用，请换一个端口，例如: node kuwo_music_api.js --serve 18080');
    } else {
      console.error('服务启动失败: ' + (e && e.message ? e.message : e));
    }
    process.exitCode = 1;
  });
  server.listen(port, host, () => {
    console.log('kuwo_music_api listening on http://' + host + ':' + port);
    console.log('  GET  /api/playurl?song=晴天&artist=周杰伦&quality=320k');
    console.log('  POST /api/playurl  {"song":"晴天","artist":"周杰伦","quality":"320k"}');
    console.log('  GET  /api/health');
  });
  return server;
}

// ---------------------------------------------------------------------------
// 7. 命令行入口 / 模块导出
// ---------------------------------------------------------------------------

const api = {
  getPlayUrl,
  searchAndGetPlayUrl,
  // 以下为分步能力，便于其它 app 按需组合
  searchMusic: wbdSearchMusic,
  pickBest,
  musicPay,
  takePlayUrl,
  buildQuery,
  kpkEncryptQuery,
  wbdBuildQuery,
  wbdDecrypt,
  resolveQuality,
  QUALITIES,
  startServer,
};

module.exports = api;

if (require.main === module) {
  const argv = process.argv.slice(2);
  if (argv[0] === '--serve' || argv[0] === '-s') {
    const port = parseInt(argv[1], 10) || 8787;
    const hostIdx = argv.indexOf('--host');
    const host = hostIdx >= 0 ? argv[hostIdx + 1] : '127.0.0.1';
    startServer(port, host);
  } else {
    const args = argv.filter((a) => a !== '--json');
    const debug = argv.includes('--debug');
    const song = args[0];
    const artist = args[1] || '';
    const quality = args[2] || '320k';
    if (!song) {
      console.log('用法:');
      console.log('  node kuwo_music_api.js "<歌曲名>" ["<歌手>"] ["<音质>"] [--json] [--debug]');
      console.log('  node kuwo_music_api.js --serve [端口] [--host 0.0.0.0]');
      console.log('音质: ' + Object.keys(QUALITIES).join(' | '));
      process.exit(1);
    }
    getPlayUrl({ song, artist, quality }, undefined, undefined, { debug })
      .then((r) => { console.log(JSON.stringify(r, null, 2)); process.exit(r.ok ? 0 : 2); })
      .catch((e) => { console.log(JSON.stringify({ ok: false, error: String(e && e.stack || e) }, null, 2)); process.exit(1); });
  }
}
