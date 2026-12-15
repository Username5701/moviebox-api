"""
MovieBox API — FastAPI wrapper around the MovieBox web (movieboxonline.net) backend.
Reverse-engineered upstream endpoints:
  - Web BFF : https://h5-api.aoneroom.com/wefeed-h5api-bff  (no auth: home, filter, suggest, related)
  - Mobile  : https://api3.aoneroom.com/wefeed-mobile-bff   (signed requests + guest JWT: search, detail, episodes, streams, captions)
"""
import base64, hashlib, hmac, json, os, re, secrets, time
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse

SECRET_KEY_DEFAULT_B64 = "NzZpUmwwN3MweFNOOWpxbUVXQXQ3OUVCSlp1bElRSXNWNjRGWnIyTw=="
SECRET_KEY_ALT_B64 = "WHFuMm5uTzQxL0w5Mm8xaXVYaFNMSFRiWHZZNFo1Wlo2Mm04bVNMQQ=="
MODERN_USER_AGENT = "com.community.mbox.in/50020130 (Linux; U; Android 14; en_IN; Pixel 8; Build/UD1A.230803.041; Cronet/145.0.7582.0)"
WEB_USER_AGENT = "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Mobile Safari/537.36"
API_BASE = "https://h5-api.aoneroom.com/wefeed-h5api-bff"
NATIVE_API_BASE = "https://api3.aoneroom.com"
BOOTSTRAP_HOST = "https://apig.inmoviebox.com"
BOOTSTRAP_URL = f"{BOOTSTRAP_HOST}/wefeed-mobile-bff/tab/ranking-list?tabId=0&categoryType=4516404531735022304&page=1&perPage=1"
WEB_DOMAINS = [
    "https://movieboxonline.net",
    "https://123moviesfree.club",
    "https://movie-box.co",
    "https://h5-api.aoneroom.com",
]

app = FastAPI(
    title="MovieBox API",
    description="Unofficial API for movieboxonline.net — home feed, movies, TV shows, search, details, episodes, streams (MP4/DASH), downloads, subtitles and dubs.",
    version="1.0.0",
)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


# ---------------------------------------------------------------- crypto/auth
def _b64decode(s: str) -> bytes:
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)

def get_secret_bytes(use_alt_key: bool = False) -> bytes:
    inner = _b64decode(SECRET_KEY_ALT_B64 if use_alt_key else SECRET_KEY_DEFAULT_B64).decode("utf-8")
    return _b64decode(inner)

def md5_hex(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()

def generate_device_id() -> str:
    return secrets.token_hex(16)

def generate_x_client_token(timestamp: int) -> str:
    ts_str = str(timestamp)
    return f"{ts_str},{md5_hex(ts_str[::-1].encode('utf-8'))}"

def generate_client_info(device_id: str) -> str:
    return json.dumps({
        "package_name": "com.community.mbox.in", "version_name": "4.0.03.0920.03",
        "version_code": 50020130, "os": "android", "os_version": "14",
        "device_id": device_id, "install_store": "official",
        "gaid": "1b2212c1-dadf-43c3-a0c8-bd6ce48ae22d", "brand": "Google",
        "model": "Pixel 8", "system_language": "en", "net": "NETWORK_WIFI",
        "region": "IN", "timezone": "Asia/Calcutta", "sp_code": "",
    }, separators=(",", ":"))

def build_canonical_string(method, accept, content_type, url, body, timestamp):
    parsed = urlsplit(url)
    path = parsed.path or "/"
    if parsed.query:
        pairs = []
        for segment in parsed.query.split("&"):
            if not segment:
                continue
            k, _, v = segment.partition("=")
            pairs.append((k, v))
        pairs.sort(key=lambda kv: kv[0])
        path = f"{path}?" + "&".join(f"{k}={v}" for k, v in pairs)
    body_bytes = body.encode("utf-8") if body is not None else None
    body_length = str(len(body_bytes)) if body_bytes else ""
    body_hash = md5_hex(body_bytes[:102400]) if body_bytes else ""
    return "\n".join([method.upper(), accept or "", content_type or "", body_length, str(timestamp), body_hash, path])

def generate_x_tr_signature(method, accept, content_type, url, body, timestamp, use_alt_key=False):
    canonical = build_canonical_string(method, accept, content_type, url, body, timestamp)
    key = get_secret_bytes(use_alt_key)
    sig = base64.b64encode(hmac.new(key, canonical.encode("utf-8"), hashlib.md5).digest()).decode("ascii")
    return f"{timestamp}|2|{sig}"

def build_auth_headers(method, url, body=None, token=None, device_id=None, use_alt_key=False,
                       content_type="application/json", accept="application/json"):
    ts = int(time.time() * 1000)
    headers = {
        "user-agent": MODERN_USER_AGENT, "accept": accept, "content-type": content_type,
        "connection": "keep-alive", "x-client-token": generate_x_client_token(ts),
        "x-tr-signature": generate_x_tr_signature(method, accept, content_type, url, body, ts, use_alt_key),
        "x-client-info": generate_client_info(device_id or generate_device_id()),
        "x-client-status": "0",
    }
    if token:
        headers["authorization"] = f"Bearer {token}"
    return headers

def extract_policy_resource(sign_cookie: Optional[str]) -> Optional[str]:
    if not sign_cookie:
        return None
    m = re.search(r"Edge-Cache-Cookie=urlprefix=([^:;\s]+)", sign_cookie)
    if m:
        try:
            return _b64decode(m.group(1)).decode("utf-8").rstrip("/") + "/index.mpd"
        except Exception:
            pass
    m = re.search(r"CloudFront-Policy=([^;]+)", sign_cookie)
    if m:
        raw = m.group(1)
        for t in ("cf", "std"):
            try:
                b = raw.replace("-", "+").replace("_", "=") if t == "cf" else raw
                data = json.loads(base64.b64decode(b + "=" * (-len(b) % 4)).decode("utf-8"))
                for stmt in data.get("Statement", []):
                    if stmt.get("Resource"):
                        return stmt["Resource"].rstrip("*").rstrip("/") + "/index.mpd"
            except Exception:
                pass
    return None


# ---------------------------------------------------------------- engine
class MovieBoxEngine:
    def __init__(self):
        self.device_id = generate_device_id()
        self.bearer_token: Optional[str] = None
        self.session = httpx.Client(timeout=25, follow_redirects=True)

    def bootstrap_token(self, force=False) -> str:
        if self.bearer_token and not force:
            return self.bearer_token
        resp = self.session.get(BOOTSTRAP_URL, headers=build_auth_headers("GET", BOOTSTRAP_URL, device_id=self.device_id))
        x_user = resp.headers.get("x-user")
        if not x_user:
            raise HTTPException(status_code=502, detail="Failed to bootstrap MovieBox token")
        token = json.loads(x_user).get("token")
        if not token:
            raise HTTPException(status_code=502, detail="Empty token in upstream header")
        self.bearer_token = token
        return token

    def api_request(self, method, path_or_url, body_dict=None, use_token=True, retry_auth=True) -> Dict[str, Any]:
        full_url = path_or_url if path_or_url.startswith("http") else f"{NATIVE_API_BASE}{path_or_url}"
        if use_token and not self.bearer_token:
            self.bootstrap_token()
        body_str = json.dumps(body_dict, separators=(",", ":")) if body_dict is not None else None
        headers = build_auth_headers(method, full_url, body=body_str, token=self.bearer_token if use_token else None, device_id=self.device_id)
        if method.upper() == "POST":
            resp = self.session.post(full_url, headers=headers, content=body_str.encode() if body_str else None)
        else:
            resp = self.session.get(full_url, headers=headers)
        if resp.status_code in (401, 441) and retry_auth:
            self.bootstrap_token(force=True)
            return self.api_request(method, path_or_url, body_dict, use_token, retry_auth=False)
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail=f"API returned HTTP {resp.status_code}")
        return resp.json()

    def web_request(self, method, url, payload=None) -> Dict[str, Any]:
        headers = {"User-Agent": WEB_USER_AGENT, "Referer": "https://movieboxonline.net/",
                   "Accept": "application/json", "x-request-lang": "en"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
            resp = self.session.post(url, headers=headers, json=payload)
        else:
            resp = self.session.get(url, headers=headers)
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Upstream HTTP {resp.status_code}")
        return resp.json()

    # ---------- catalog ----------
    def home(self):
        return self.web_request("GET", f"{API_BASE}/home?host=movieboxonline.net").get("data", {})

    def ranking(self, tab_id=0, category_type=4516404531735022304, page=1, per_page=24):
        url = f"{API_BASE}/tab/ranking-list?tabId={tab_id}&categoryType={category_type}&page={page}&perPage={per_page}"
        return self._filtered_items(self.web_request("GET", url).get("data", {}))

    def filter(self, tab_id, page=1, per_page=24, sort="RECOMMEND"):
        url = f"{API_BASE}/subject/filter"
        payload = {"tabId": tab_id,
                   "filter": {"sort": sort, "genre": "ALL", "country": "ALL", "year": "ALL", "language": "ALL"},
                   "page": page, "perPage": per_page}
        return self._filtered_items(self.web_request("POST", url, payload).get("data", {}))

    def _filtered_items(self, data) -> Dict[str, Any]:
        raw = data.get("items") or data.get("subjects") or []
        pager = data.get("pager", {}) or {}
        return {"total": pager.get("totalCount"), "has_more": pager.get("hasMore"),
                "items": [self._item(s) for s in raw]}

    @staticmethod
    def _item(s):
        cover = s.get("cover") if isinstance(s.get("cover"), dict) else {}
        return {
            "subject_id": str(s.get("subjectId")), "title": s.get("title"),
            "type": "Movie" if s.get("subjectType") == 1 else ("Series" if s.get("subjectType") == 2 else f"type-{s.get('subjectType')}"),
            "release_date": s.get("releaseDate"), "year": (s.get("releaseDate") or "")[:4] or None,
            "imdb_rating": s.get("imdbRatingValue"), "genre": s.get("genre"),
            "country": s.get("countryName"), "language": s.get("language"),
            "subtitles": s.get("subtitles"), "cover": cover.get("url"),
            "detail_path": (s.get("detailPath") or "").rstrip("/") or None,
            "detail_url": f"https://movieboxonline.net/movies/{(s.get('detailPath') or '').strip('/')}",
        }

    # ---------- search ----------
    def search(self, query, page=1, per_page=20):
        data = self.api_request("POST", "/wefeed-mobile-bff/subject-api/search",
                                {"keyword": query, "page": page, "perPage": per_page}).get("data", {})
        raw = data.get("items", []) or data.get("list", [])
        return [self._item(i.get("subject", i)) for i in raw if isinstance(i, (dict,))]

    def suggest(self, query, per_page=10):
        url = f"{API_BASE}/subject/search-suggest"
        raw = self.web_request("POST", url, {"keyword": query, "perPage": per_page}).get("data", {}).get("items", [])
        return [{"title": (i.get("subject") or {}).get("title") or i.get("word"),
                 "subject_id": str((i.get("subject") or {}).get("subjectId")) if (i.get("subject") or {}).get("subjectId") else None}
                for i in raw]

    # ---------- detail / episodes / dubs ----------
    def details(self, subject_id):
        data = self.api_request("GET", f"/wefeed-mobile-bff/subject-api/get?subjectId={subject_id}").get("data", {})
        dp = (data.get("detailUrl", "").split("/")[-1] if "/" in data.get("detailUrl", "") else data.get("detailUrl", ""))
        item = self._item(data)
        if dp:
            item["detail_path"] = dp
            item["detail_url"] = f"https://movieboxonline.net/movies/{dp}"
        item.update({
            "description": data.get("description"), "duration_sec": data.get("duration"),
            "dubs": [{"subject_id": str(d.get("subjectId")), "language": d.get("lanName")}
                     for d in (data.get("dubs") or []) if isinstance(d, dict)],
            "detail_path": dp or None,
        })
        return item

    def episodes(self, subject_id):
        res = self.api_request("GET", f"/wefeed-mobile-bff/subject-api/season-info?subjectId={subject_id}")
        return [{"season": s.get("se", 1), "episode_count": s.get("maxEp", 1),
                 "resolutions": s.get("resolutions", [])} for s in res.get("data", {}).get("seasons", [])]

    def related(self, subject_id, page=1, per_page=12):
        data = self.web_request("GET", f"{API_BASE}/subject/detail-rec?subjectId={subject_id}&page={page}&perPage={per_page}").get("data", {})
        return self._filtered_items(data)

    # ---------- streams / download / captions ----------
    def _quality_of(self, res_str):
        res_str = str(res_str)
        for q in (2160, 1440, 1080, 720, 480, 360, 240):
            if str(q) in res_str:
                return q
        return 0

    def _parse_stream(self, st, source):
        url = st.get("url")
        if not url:
            return None
        cookie = st.get("signCookie")
        final = (extract_policy_resource(cookie) if cookie else None) or url
        q = self._quality_of(st.get("resolutions", ""))
        size = int(st.get("size") or 0)
        return {
            "source": source, "stream_id": str(st.get("id")) if st.get("id") else None,
            "format": "DASH" if (cookie and ".mpd" in final) else st.get("format", "MP4"),
            "quality": f"{q}p" if q else (str(st.get("resolutions")) or "Default"),
            "quality_value": q, "url": final,
            "size_mb": round(size / (1024 * 1024), 1) if size else 0,
            "codec": st.get("codecName"), "duration_sec": st.get("duration"),
            "headers": {"User-Agent": WEB_USER_AGENT if source.startswith("Web") else MODERN_USER_AGENT,
                        "Referer": "https://movieboxonline.net/"},
        }

    def streams(self, subject_id, season=0, episode=0, detail_path=None):
        streams, seen = [], set()
        # 1) Web BFF play endpoint, tried across mirror domains
        if not detail_path:
            try:
                detail_path = self.details(subject_id).get("detail_path") or ""
            except Exception:
                detail_path = ""
        for domain in WEB_DOMAINS:
            play_url = (f"{domain}/wefeed-h5api-bff/subject/play?subjectId={subject_id}&se={season}&ep={episode}"
                        f"&detailPath={detail_path}&streamSignType=1&supportCodecs%5Bhevc%5D=1&supportCodecs%5Bh264%5D=1")
            headers = {
                "User-Agent": WEB_USER_AGENT, "Referer": f"{domain}/movies/{detail_path}?id={subject_id}&type=/movie/detail&lang=en",
                "Accept": "application/json", "x-client-info": '{"timezone":"Asia/Calcutta"}',
                "x-request-lang": "en", "x-vip-restrict": "0", "x-no-high-risk-restrict": "0", "x-source": "moviebox",
                "Authorization": f"Bearer {self.bootstrap_token()}",
            }
            try:
                resp = self.session.get(play_url, headers=headers, timeout=12)
                if resp.status_code != 200:
                    continue
                data = resp.json().get("data", {})
                for st in data.get("streams", []):
                    parsed = self._parse_stream(st, f"Web CDN ({domain})")
                    if parsed and parsed["url"] not in seen:
                        seen.add(parsed["url"]); streams.append(parsed)
                for d in data.get("dash", []):
                    parsed = self._parse_stream(d, f"Web DASH ({domain})")
                    if parsed and parsed["url"] not in seen:
                        seen.add(parsed["url"]); streams.append(parsed)
                if streams:
                    break
            except Exception:
                continue
        # 2) Native mobile play-info
        try:
            data = self.api_request("GET", f"/wefeed-mobile-bff/subject-api/play-info?subjectId={subject_id}&se={season}&ep={episode}").get("data", {})
            for st in data.get("streams", []):
                parsed = self._parse_stream(st, "Mobile Native CDN")
                if parsed and parsed["url"] not in seen and "b164fbfb4347792950bdfbfb563d39d9" not in parsed["url"]:
                    seen.add(parsed["url"]); streams.append(parsed)
        except Exception:
            pass
        streams.sort(key=lambda s: s["quality_value"], reverse=True)
        return streams

    def download(self, subject_id, season=0, episode=0):
        mp4s = [s for s in self.streams(subject_id, season, episode)
                if s["format"].upper().startswith("MP4") or ".mp4" in s["url"]]
        return mp4s[0] if mp4s else (self.streams(subject_id, season, episode) or [None])[0]

    def captions(self, subject_id, stream_id=None, season=0, episode=0):
        subs, seen = [], set()

        def add(item):
            u = item.get("url")
            if u and u not in seen:
                seen.add(u)
                subs.append({"id": str(item.get("id", "")),
                             "language": item.get("lanName") or item.get("language") or "English",
                             "code": item.get("lan", ""), "url": u, "size": item.get("size")})

        if not stream_id:
            try:
                data = self.api_request("GET", f"/wefeed-mobile-bff/subject-api/play-info?subjectId={subject_id}&se={season}&ep={episode}").get("data", {})
                sts = data.get("streams", [])
                if sts and sts[0].get("id"):
                    stream_id = str(sts[0]["id"])
            except Exception:
                pass
        for path, tag in [
            (f"/wefeed-mobile-bff/subject-api/get-stream-captions?subjectId={subject_id}&streamId={stream_id}", "stream"),
            (f"/wefeed-mobile-bff/subject-api/get-ext-captions?subjectId={subject_id}&resourceId={stream_id or '0'}&episode={episode}", "ext"),
        ]:
            if tag == "stream" and not stream_id:
                continue
            try:
                data = self.api_request("GET", path).get("data", {})
                caps = data if isinstance(data, list) else (data.get("extCaptions") or data.get("captions") or [])
                for c in caps:
                    if isinstance(c, dict):
                        add(c)
            except Exception:
                pass
        return subs


engine = MovieBoxEngine()


@app.get("/", response_class=HTMLResponse)
def root():
    endpoints = ["/home", "/movies", "/tv-series", "/search?q=", "/search/suggest?q=", "/detail/{subject_id}",
                 "/episodes/{subject_id}", "/related/{subject_id}", "/stream/{subject_id}?se=1&ep=1",
                 "/download/{subject_id}", "/captions/{subject_id}?se=1&ep=1", "/ranking?page=1", "/docs"]
    rows = "".join(f'<tr><td><a href="{e if "{" not in e else "/docs"}">{e}</a></td></tr>' for e in endpoints)
    return HTMLResponse(f"<h1>MovieBox API</h1><p>Unofficial API for movieboxonline.net</p><ul>{rows}</ul>"
                        f"<p><a href='/docs'>Swagger docs</a></p>")


@app.get("/home")
def home():
    """Homepage feed: featured banners, category rows, platform list."""
    return engine.home()


@app.get("/ranking")
def ranking(page: int = 1, per_page: int = 24, tab_id: int = 0, category_type: int = 4516404531735022304):
    """Ranking list (charts)."""
    return engine.ranking(tab_id, category_type, page, per_page)


@app.get("/movies")
def movies(page: int = 1, per_page: int = 24, sort: str = "RECOMMEND"):
    """Movies catalog (paginated, filterable sort)."""
    return engine.filter(2, page, per_page, sort)


@app.get("/tv-series")
def tv_series(page: int = 1, per_page: int = 24, sort: str = "RECOMMEND"):
    """TV shows catalog (paginated, filterable sort)."""
    return engine.filter(5, page, per_page, sort)


@app.get("/search")
def search(q: str = Query(..., min_length=1), page: int = 1, per_page: int = 20):
    return {"query": q, "page": page, "results": engine.search(q, page, per_page)}


@app.get("/search/suggest")
def search_suggest(q: str = Query(..., min_length=1)):
    return {"query": q, "suggestions": engine.suggest(q)}


@app.get("/detail/{subject_id}")
def detail(subject_id: str):
    """Full info for a movie/TV show, including available dubs."""
    return engine.details(subject_id)


@app.get("/episodes/{subject_id}")
def episodes(subject_id: str):
    return {"subject_id": subject_id, "seasons": engine.episodes(subject_id)}


@app.get("/related/{subject_id}")
def related(subject_id: str, page: int = 1, per_page: int = 12):
    return engine.related(subject_id, page, per_page)


@app.get("/stream/{subject_id}")
def stream(subject_id: str, se: int = 0, ep: int = 0, detail_path: Optional[str] = None):
    """All playable streams (MP4 + DASH) for a movie or episode. Pass se/ep for TV shows."""
    streams = engine.streams(subject_id, se, ep, detail_path)
    return {"subject_id": subject_id, "season": se, "episode": ep, "count": len(streams), "streams": streams}


@app.get("/download/{subject_id}")
def download(subject_id: str, se: int = 0, ep: int = 0):
    """Best direct MP4 download URL (highest quality)."""
    link = engine.download(subject_id, se, ep)
    if not link:
        raise HTTPException(status_code=404, detail="No downloadable stream found")
    return link


@app.get("/api/captions")
def api_captions(subject_id: str, detail_path: Optional[str] = None,
                 stream_id: Optional[str] = None, format_type: Optional[str] = None,
                 season: int = 0, episode: int = 0):
    """All subtitles for a movie or episode (query-param style endpoint used by the bot)."""
    subs = engine.captions(subject_id, stream_id, season, episode)
    return {"success": True, "subject_id": subject_id, "detail_path": detail_path,
            "stream_id": stream_id, "format_type": format_type,
            "total": len(subs), "captions": subs}


@app.get("/captions/{subject_id}")
def captions(subject_id: str, se: int = 0, ep: int = 0, stream_id: Optional[str] = None):
    """All subtitles for a movie or episode."""
    subs = engine.captions(subject_id, stream_id, se, ep)
    return {"subject_id": subject_id, "season": se, "episode": ep, "count": len(subs), "captions": subs}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8200)))
