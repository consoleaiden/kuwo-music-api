# 酷我音乐「推荐」页 API 逆向 + 抓包分析报告

## 0. 目标与方法

- **目标**：`mobile.apk` → `cn.kuwo.player` 12.2.2.0（酷我音乐消费版，非车机版 `cn.kuwo.kwmusiccar` 7.6.6.21）。
- **设备**：MuMu 模拟器 `127.0.0.1:7555`，Android 15 / x86_64，已安装该 App。
- **方法**：REA CLI 静态检查（受限于缺少 JADX provider JAR，改用自带 DEX 扫描）+ Frida 实时 Hook（okhttp3 / 系统 OkHttp2）+ logcat + 抓包 URL 重放验证。
- **抓包时间**：2026-11-30 16:25–16:34（本地时间）。
- **证据文件**：
  - `analysis_out/http_v3.jsonl`：Frida 抓包原始记录（请求 URL / 响应体）。
  - `analysis_out/replays2/`：抓包 URL 重放得到的响应体。
  - `analysis_out/capture_hook.js`、`analysis_out/attach_pid.py`：Hook 脚本与抓包守护。
  - `analysis_out/rec_strings.txt`、`analysis_out/classes.txt`：DEX 字符串与类加载列表。

## 1. 关键结论：加密方案不适用

提供的 `api_docs.html` 描述的是 **车机版 7.6.6.21** 的四套加密（WBD-AES、WAPI-DES/AES、kwDES、kpk）。本次实测 `cn.kuwo.player` 12.2.2.0 的推荐页：

| 检查项                                    | 结果                                      |
| -------------------------------------- | --------------------------------------- |
| URL 是否存在 `data=` / `sign=` / `q=` 密文参数 | 否；全部为明文 query                           |
| 请求体                                    | 全部 GET，无 body                           |
| 响应体                                    | XML 或 JSON 明文，无 AES/DES 密文              |
| `user` / `android_id` 参数               | 16 字节二进制的 Base64（设备标识混淆值，非请求加密）；不影响接口调用 |
| 文档解密方案是否用得上                            | **用不上**；无需解密即可直接读取请求/响应                 |

DE X 静态检查确认 `KuwoUrl$UrlDef` 中定义了 `http://homepages.kuwo.cn/mgxh.s?`、`http://wapi.kuwo.cn/...`、`http://gxh2.kuwo.cn/newradio.nr?` 等端点；抓包命中了其中实际被调用的部分。

## 2. 推荐页调用的 API 清单

### 2.1 核心内容 API（决定截图中的卡片与列表）

#### ① `homepages.kuwo.cn/mobi_default.html?type=tuijian11`

- **作用**：推荐页顶部卡片与导航区（截图中的「每日推荐」「猜你喜欢」「百万收藏」「新歌推荐」以及「歌手/榜单/儿童」入口）。
- **方法**：GET；**请求体**：无。
- **关键请求参数**（完整 41 项见抓包文件）：
  - `type=tuijian11`（固定，推荐页标识）
  - `start=0`、`count=30`
  - `uid=2972553221`、`appuid=2972553221`、`loginUid`/`loginSid`（游客时为 `0`）
  - `q36=a0fdf8a63ace2e7ca79fa779100019b1ab1b`
  - `user`/`android_id`=`WUBGW2gHDFM%2BXFNLCUARVg%3D%3D`
  - `prod=kwplayer_ar_12.2.2.0`、`source=kwplayer_ar_12.2.2.0_newpcguanwangmobile.apk`
  - `apiv=2`、`lite_version=1`、`jfencv=user%2Candroid_id`
- **响应**：明文 XML（27,005 字节）。主要 section：
  - `r10_square3_scroll`：每日推荐、猜你喜欢
  - `business_hot`：歌手 / 榜单 / 歌单 / 儿童
  - `scroll_songlist` ×3：歌单卡片
  - `rcm_page_end`：结束标记

#### ② `homepages.kuwo.cn/mgxh.s?type=tuijian11`

- **作用**：推荐页主信息流（截图中的「你的歌曲补给站」「超好听的单曲」及后续歌曲列表）。
- **方法**：GET；**请求体**：无。
- **关键请求参数**：
  - `type=tuijian11`、`page=1`、`active_refresh=0`（首次）或 `1`（下拉刷新）
  - `dailyrec=1`、`gray3=1`、`apiv=23`、`focus16x9=1`
  - `uid=2972553221`、`loginUid`/`loginSid`
  - `kugouid=075A1B...`（hex 串）、`isFanxingLive=1`、`isDiQianUser`
  - 分页时 `page` 递增（抓到 page=18/19/20/21，配合 `screen` 递增）
  - 公共参数同 ①。
- **响应**：明文 XML（首屏 223,843 字节）。主要 section：
  - `userinfolabel`：登录提示条
  - `banner`、`big_business`（每日推荐 / 猜你喜欢 / 百万收藏 / 新歌推荐）
  - `caption_songlist` ×2（歌曲列表，含 `rid`、`name`、`artist`、`album` 等）
  - `scroll_songlist`、`mask_ad`、`r10_dynamic_ad`

#### ③ `homepages.kuwo.cn/mgxh.s?type=rec_hifi`

- **作用**：HiFi 推荐位数据（顶部「猜你喜欢」卡片之外的 HiFi 内容）。
- **请求**：GET，`type=rec_hifi`、`apiv=3`、`mobileType=ar`、`uid=2972553221` + 公共参数。
- **响应**：明文 XML（242,890 字节），section 包括 `hifi_tiles`、`hifi_pick`（60 首）、`hifi_playlist`、`hifi_artist_album` 等。

#### ④ `wapi.kuwo.cn/openapi/v2/album/myRec/vipMusic`

- **作用**：会员歌曲推荐模块（「邀你免费听会员歌曲」）。
- **请求**：GET，明文 query：`loginUid`、`loginSid`、`sid`、`uid=2972553221`、`prod`、`source`、`q36`、`vipver`、`newver`、`allpay=1`、`vipMode=0` 等。
- **响应**：明文 JSON（21,535 字节），`data.vipRecModule.vipRec.child[].child[]` 为歌曲数组，含 `rid`、`name`、`artist`、`album`、`minfo`（音质档位）等。

### 2.2 辅助 API（同页触发，非内容主体）

| API                                                                                                     | 作用                | 加密/响应   |
| ------------------------------------------------------------------------------------------------------- | ----------------- | ------- |
| `homepages.kuwo.cn/mgxh.s?type=hotpage`                                                                 | 切到「热门」Tab 时使用的内容流 | XML 明文  |
| `searchrecterm.kuwo.cn/recterm.s?encoding=utf8...`                                                      | 搜索框热搜词            | JSON 明文 |
| `loginserver.kuwo.cn/u.s?type=new_validate_ext`                                                         | 登录态校验             | JSON 明文 |
| `appi.kuwo.cn/devkit/hippy/pack`                                                                        | Hippy 动态包清单       | JSON 明文 |
| `rich.kuwo.cn/ecom/kaiping/getCache` / `adInfo`、`mobilead.kuwo.cn/EcomResourceServer/AdHomeShow/adinfo` | 广告位配置             | JSON 明文 |
| `abapi.kuwo.cn/openapi/v1/ab/index/info`                                                                | AB 实验配置           | JSON 明文 |
| `timing.kuwo.cn/limitfree.timing`                                                                       | 限免配置              | JSON 明文 |
| `integralapi.kuwo.cn/api/v1/online/sign/new/playEntryV1`                                                | 签到入口              | JSON 明文 |
| `log.kuwo.cn/music.yl`、`g.kuwo.cn/g.real`                                                               | 埋点上报              | 明文      |

## 3. 请求体与响应体解密结论

- **请求体**：所有推荐页 API 均为 GET，无请求体；URL 参数明文可读，无 `data`/`sign`/`q` 加密字段。
- **响应体**：XML/JSON 明文，无需解密。抽样重放验证：
  - `mobi_default.html` → 27,005 B XML，含「每日推荐」「猜你喜欢」；
  - `mgxh.s?type=tuijian11` → 223,843 B XML，含「你的歌曲补给站」等完整信息流；
  - `myRec/vipMusic` → 21,535 B JSON，code=200，含完整歌曲元数据。
- **文档优先级检查**：先查 `api_docs.html`，其 WBD/WAPI/kwDES/kpk 均针对车机版；再查 `kwplayercar-76621-re` 目录已有实现（wdb_client.py / wapi_client.py / kwDES 等）；均不适用于本次消费版抓包。因此无需逆向新的解密算法。
- **唯一疑似混淆字段**：`user`/`android_id` 是 16 字节二进制 Base64，属于设备标识（如 `5940465b68070c533e5c534b09401156`），不是业务请求加密；不影响接口复现。

## 4. 复现要点

1. 直接重放抓包 URL 即可返回当前有效数据（部分接口需有效 `loginSid`，游客态用 `loginUid=0`/`loginSid=0`）。
2. 推荐流分页通过 `mgxh.s?type=tuijian11` 的 `page` 参数递增实现，非 `start/count`。
3. `homepages.kuwo.cn/mobi_default.html` 与 `mgxh.s` 共用一套公共参数；`type` 决定页面区域。

## 5. 限制与风险说明

- Frida 注入会触发该 App 的反调试，进程可能在数分钟后被杀；本次通过「先启动 App、再附加」的方式完成抓包。早期尝试 `spawn` 模式均导致进程立即退出。
- 为获取干净的首屏请求，执行过一次 `pm clear cn.kuwo.player`；此后 App 以游客态进入推荐页（登录态参数变为 0）。带登录态的推荐数据仅来自清理前的抓包样本。
- REA MCP 工具未在当前会话注册，CLI 静态检查因缺少 `jadx-headless-mcp` JAR 无法做完整类反编译；端点归属改用 DEX 字符串 + 方法引用扫描确定，已由抓包与重放双向验证。

---

## 6. 四张首页卡片点击后加载数据的 API（2026-11-30 16:54–16:58 补充）

抓包方式：先用 `uiautomator dump` 取得卡片精确点击区域（FrameLayout clickable），再逐张点击；每次点击前记录 `http_cards.jsonl` 行数作为基线，只归因点击后新增的请求。

| 卡片 | 点击行为 | 核心数据 API（GET，明文） | 响应 |
| --- | --- | --- | --- |
| 每日推荐 | 打开「每日推荐」歌单页 | `wapi.kuwo.cn/openapi/v1/recommend/daily/main?type=rcm_discover&num=50` | JSON 170,462 B，30 首 |
| 猜你喜欢 | 直接播放个性化电台（不打开列表页） | `gxh2.kuwo.cn/newradio.nr?type=4&size=20&offset=0` | JSON 15,847 B，首屏 5 首、`offset=5` 可续拉 |
| 百万收藏 | 打开「百万收藏」歌单页 | `wapi.kuwo.cn/openapi/v1/recommend/songlist/getRecSonglist?type=rcm_discover_hot&num=50` | JSON 282,295 B，50 首 |
| 新歌推荐 | 打开「新歌推荐」歌单页 | `wapi.kuwo.cn/openapi/v1/recommend/songlist/getRecSonglist?type=rcm_discover_new&num=50` | JSON 249,479 B，50 首 |

### 6.1 三个歌单页 API（daily/main 与 getRecSonglist）

两者参数模板完全一致，仅 `type` 不同；无请求体，18 个明文 query 参数：

- `kweexVersion=1.3.4`、`f=web`、`apiv=5`
- `num=50`（请求上限；实际 daily/main 返回 30 首、其余 50 首）
- `type`：`rcm_discover`（每日推荐）/ `rcm_discover_hot`（百万收藏）/ `rcm_discover_new`（新歌推荐）
- `vip_member=0`、`vipType=0`、`isVip=0`、`notrace=0`、`oaid=`
- `q36=a0fdf8a63ace2e7ca79fa779100019b1ab1b`
- `uid=2972553221`、`appuid=2972553221`、`loginUid=0`、`loginSid=`（游客态）
- `isKuikly=1`、`platform=ar`、`plat=ar`、`prod=kwplayer_ar_12.2.2.0`
- `source=kwplayer_ar_12.2.2.0_newpcguanwangmobile.apk`

响应结构：`{"child":[{"title":"每日精选好歌|百万收藏|新歌推荐", ..., "child":[ ...song ]}]}`，歌曲对象关键字段：

- `title` / `subtitle`（歌名 / 歌手）、`album`、`duration`、`img`
- `data.rid` / `musicdata.rid`（歌曲 rid，取链用）
- `musicdata.TMEMINFO`、`data.minfo`（音质档位串）
- `commentcnt`、`listencnt`、`stype=music`

实测 three 个列表页向下滚动到底 **没有触发新的数据接口**，歌曲一次性随首屏返回，无分页参数。

### 6.2 猜你喜欢（电台播放链路）

卡片本身不打开列表页，而是直接播放个性化电台；首屏数据接口：

```
https://gxh2.kuwo.cn/newradio.nr?type=4&uid=0&login=0&localUid=-1
  &ver=kwplayer_ar_12.2.2.0_newpcguanwangmobile.apk&allpay=0&notrace=0
  &vipMode=0&q36=a0fdf8a63ace2e7ca79fa779100019b1ab1b
  &fid=-26711&size=20&mid=595898177&cover_rid=595898177
  &kid=2972553221&version=3&locationid=1&play_dur=0&paytag=1&m=1
  &encode=utf8&offset=0
```

- `mid` / `cover_rid` = 卡片上显示的歌曲 rid（本次为 `595898177`，即「踏马寻花向自由(雷鬼版)」，来自首页 `mobi_default.html` 的 `r10_square3_scroll`，点击前已渲染）。
- `fid=-26711` 为电台流水号，`offset=0` 起拉；响应 `{"size":5,"offset":5,"lists":[...],"state":"success"}`，续播时 `offset` 递增。
- `lists[]` 歌曲字段：`id`、`songname`、`artist`、`album`、`albumid`、`artistid`、`duration`、`payInfo`、`minfo`、`token`、`sig1`/`sig2`、`mediacode` 等。

播放同时还会触发一批**辅助/取链请求**（非卡片内容本身）：

| 端点 | 作用 | 参数加密情况 |
| --- | --- | --- |
| `mobilebasedata.kuwo.cn/api/music/info?f=kuwo&q=…` | 歌曲批量详情 | `q` 为密文（见下） |
| `mlyric.kuwo.cn/mobi.s?f=kuwo&q=…` | 歌词/取链 | `q` 为密文（见下） |
| `musicpay.kuwo.cn/music.pay` / `wapi…/recLongAlbum` | 播放 token / 长音频推荐 | 明文 |
| `kwkg.kuwo.cn/api/openapi/v1/kg/musicInfo`、`ncomment.kuwo.cn/com.s`、`fvedio.kuwo.cn/rec.s`、`mobilead.kuwo.cn/ecom/AdLyric/info` | K歌信息 / 评论数 / 推荐开关 / 歌词广告 | 明文 |

**关于上述 `q=` 密文的解密尝试**：优先按 `api_docs.html` 的方案验证——kpk（`AES-128-ECB`，key 为 ASCII `14505b09374869d9`，URL-safe Base64、`.` 代 `=`）与 WBD（key 为 hex `c3e269fdfa33ed31f8c3db395958fe90`）均无法解出可读明文；`kwplayercar-76621-re` 中已有实现同样只覆盖车机版端点。这两条属于消费版 12.2.2.0 的播放链路，使用文档未记录的其他密钥/算法，**不影响四张卡片本身的数据接口**（卡片数据均为明文）。

### 6.3 证据文件（本轮新增）

- `analysis_out/http_cards.jsonl`：四张卡片点击全过程 Frida 抓包（1,016 行）。
- `analysis_out/card_daily_main.json`、`card_million_getRecSonglist.json`、`card_new_getRecSonglist.json`、`card_guess_newradio.bin`：四条响应重放样本。
- `analysis_out/attach_cards.py`：本轮专用抓包守护（写入独立文件，避免与首页抓包混淆）。
- `analysis_out/s0.png`–`s6.png`：每张卡片点击前后的界面截图，用于确认点击落点与目标页。

---

## 7. 首页中部「今日为你推荐」歌单区（2026-11-30 18:30–18:55 补充）

### 7.1 结论

该区块是推荐流 `mgxh.s?type=tuijian11` 中的 **`scroll_songlist` 分区（`section_id=21`、`psrc=主题歌单`）**，不是独立接口。

- 卡片数据字段：`id`（歌单 id）、`dis_name`/`name`（标题）、`listencnt`（播放量，UI 上显示为「4.4万」）、`img`（封面）、`pl_corner_img`、`desc`、`uid`、`favorcnt`、`traceid`、`digest=8`、`modtype`、`status`。
- 实测命中：`3676956801 / 这就是"情歌天后"邓丽君 / listencnt=44989`，对应截图中「4.4万」的第一张卡片；`desc` 与详情页简介逐字一致。
- 该分区在不同分页 `label` 会轮换为 `今日歌单漫游`、`偶遇心动歌单`、`发现宝藏歌单`、`精选歌单推荐`、`专属歌单推荐`，另有 `feed_square_2s`（`更多为你推荐`）为两列卡片样式。**所有标题均不在 DEX 中，由服务端下发**；同一 section 的 `label` 会随 `page` 变化，因此 UI 文案不能作为接口判定依据，应使用 `section_id=21` + `psrc=主题歌单` + `digest=8` 定位。
- 分页：`page` 递增、`screen` 递增（`page=12` 时为 `screen=0`），`active_refresh=0` 为加载更多，`1` 为下拉刷新。

请求示例（节选，公共参数与第 2 节一致）：

```
https://homepages.kuwo.cn/mgxh.s?type=tuijian11&page=12&screen=0&active_refresh=0
  &uid=2972553221&loginUid=0&isVip=0&dailyrec=1&gray3=1&apiv=23&lite_version=1
  &user=WUBGW2gHDFM%2BXFNLCUARVg%3D%3D&android_id=...&q36=a0fdf8a63ace2e7ca79fa779100019b1ab1b
  &prod=kwplayer_ar_12.2.2.0&source=kwplayer_ar_12.2.2.0_newpcguanwangmobile.apk
```

### 7.2 点击卡片后的详情页接口（明文，无需解密）

点击任意歌单卡片进入详情页，触发两条接口：

| 端点 | 作用 | 关键参数 | 响应 |
| --- | --- | --- | --- |
| `mobilebasedata.kuwo.cn/basedata.s?type=get_songlist_info2` | 歌单元信息（标题、简介、封面、作者、标签、收藏/评论数） | `id=3676956801`、`pos=-1`、`apiv=3`、`aapiver=1`、`newuigroup=1` | JSON 1,044 B，`sl_data.{title,desc,big_pic,uname,upic,tag,total,ct,share_num,play_num,vip}` |
| `mobilist.kuwo.cn/list.s?type=songlist` | 歌单曲目列表 | `id=3676956801`、`pn=0`、`rn=100`、`sorttype=8`、`entry=topic`、`digest=8`、`hasmv=1`、`hasinner=1`、`hasad=1`、`isvip=0` | JSON 135,855 B，`data.count=45`，`data.musiclist[]` 含 `rid`、`name`、`artist`、`album`、`duration`、`minfo`、`aLevelInfo` |

补充：`list.s` 的 `entry=topic`、`traceid` 为服务端下发的推荐溯源串（来源即第 7.1 节卡片中的 `traceid`），原样回传即可；`rn=100` 覆盖本次 45 首，超出需按 `pn` 翻页。

同时还会请求 `mobilead.kuwo.cn/EcomResourceServer/adRankList/adinfo`（详情页广告位，明文 JSON），与内容无关。

### 7.3 复现验证

- `basedata.s` 重放：`title=这就是"情歌天后"邓丽君`、`tag=经典,华语`、`ct=61`、`desc` 与页面简介一致。
- `list.s` 重放：`count=45`、`musiclist` 45 条，与详情页「全部播放 45」完全一致。
- 说明两张卡片的数据链路与截图一一对应，无需解密。

### 7.4 证据文件（本轮新增）

- `analysis_out/today_recs_page12.xml`：命中目标卡片的推荐流原始响应（page=12，含 `section_id=21`）。
- `analysis_out/today_recs_cards.json`：该分区 12 张卡片的精简清单（id / 标题 / 播放量）。
- `analysis_out/today_detail_basedata.bin`、`today_detail_list.bin`：详情页两条接口的响应样本。
- `analysis_out/feed_p1.xml`–`feed_p16.xml`：各分页响应，用于确认 `label` 轮换规律。
- `analysis_out/s0.png`–`s6.png`、`t*.png`、`v0.png`：界面截图证据。

### 7.5 未决项

抓包层（okhttp3 `Response$Builder`）对 `mgxh.s` 的 `respBody` 偶发为空（分块读取时机问题），因此区块定位以「抓到的完整 URL + 本地重放」为准；请求本身已被完整记录，复现不受影响。
