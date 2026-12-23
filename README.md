# kuwo-music-api

酷我音乐 API 独立封装：**输入歌曲名 + 歌手 + 音质 → 搜索匹配度最高的歌曲 rid → 获取播放直链**。

单文件 `kuwo_music_api.js`，Node.js >= 14，零第三方依赖（仅用内置 `crypto` / `http` / `https` / `zlib`）。

## 目录

| 文件 | 说明 |
| --- | --- |
| `kuwo_music_api.js` | 核心接口（CLI / CommonJS 模块 / HTTP 服务三种用法） |
| `docs/recommend-api-analysis.md` | 推荐页与首页卡片 API 逆向抓包分析报告 |
| `docs/kuwo_car_api_docs.html` | 车机版加密方案参考文档（原始附件） |

## 音质代码

| `quality` | 说明 | 期望码率 |
| --- | --- | --- |
| `48kaac` | 48k AAC | 48 kbps |
| `128k` | 标准 MP3 | 128 kbps |
| `320k` | 高品 MP3（默认） | 320 kbps |
| `lossless` | 无损 FLAC | 2000 kbps |
| `hires` | Hi-Res mflac | 20201 kbps |
| `db` | DB 超品 mflac | 20900 kbps |
| `vip` | VIP kmgg | 24000 kbps |

别名不区分大小写：`48k`/`aac`、`128`/`mp3`/`标准`、`320`/`高品`、`flac`/`无损`、`hi-res`、`超品`、`kmgg`/`臻品`。

## 用法一：命令行

```bash
node kuwo_music_api.js "晴天" "周杰伦" 320k
node kuwo_music_api.js "晴天" "周杰伦" lossless --json
node kuwo_music_api.js "晴天" "周杰伦" 320k --debug
```

## 用法二：作为模块

```js
const kw = require('./kuwo_music_api.js');

const r = await kw.getPlayUrl({ song: '晴天', artist: '周杰伦', quality: '320k' });
console.log(r.ok, r.match.rid, r.play.url);
```

分步能力：`searchMusic`、`pickBest`、`musicPay`、`takePlayUrl`、`buildQuery`、`kpkEncryptQuery`、`wbdBuildQuery`、`wbdDecrypt`、`resolveQuality`、`startServer`。

## 用法三：HTTP 服务（供其它 app 调用）

```bash
node kuwo_music_api.js --serve 8787 [--host 0.0.0.0]
```

```text
GET  /api/playurl?song=晴天&artist=周杰伦&quality=320k
POST /api/playurl    {"song":"晴天","artist":"周杰伦","quality":"320k"}
GET  /api/health
```

## 返回结构

```json
{
  "ok": true,
  "query": { "song": "晴天", "artist": "周杰伦", "quality": "320k" },
  "match": { "rid": "228908", "name": "晴天", "artist": "周杰伦", "album": "叶惠美", "score": 1, "titleSim": 1, "artistSim": 1, "index": 0, "listTotal": 20, "total": "5883" },
  "play": { "url": "https://...", "format": "mp3", "bitrate": 320, "expectBitrate": 320, "downgraded": false, "duration": 269, "ekey": "...", "quality": "320k" },
  "elapsedMs": 0
}
```

失败：`{ "ok": false, "error": "...", "code": "NO_MATCH" | "BAD_PARAM" | "BAD_QUALITY" }`。

## 接口与加密体系

1. **WBD 搜索**（`/api/bd/*`）：请求 `AES-128-ECB + PKCS7`（key `c3e269fdfa33ed31f8c3db395958fe90`），签名 `sign = MD5(appId + base64 + time).toUpperCase()`；响应 AES + gzip，按候选标题/歌手相似度打分取最优 rid。
2. **music.pay**（`musicpaycar.kuwo.cn/music.pay`）：明文 form POST，取各音质 token 与服务端 timestamp。
3. **kpk 取链**（`mobi.kuwo.cn/mobi.s?f=kwxs&q=`）：query 用 `AES-128-ECB + PKCS7`（key `14505b09374869d9`）+ URL-safe Base64 + `.` 填充加密，解析返回播放直链；目标音质不可用时按 `format` 降级。

> 说明：消费版 `cn.kuwo.player` 推荐页全部为明文 API，无需解密；本封装采用车机版 WBD + kpk 体系完成搜索与取链，详见 `docs/recommend-api-analysis.md`。
