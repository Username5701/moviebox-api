# MovieBox API

Unofficial FastAPI wrapper for https://movieboxonline.net (MovieBox). Reverse-engineered upstream web/mobile BFF endpoints.

## Run
    python3 -m venv venv && venv/bin/pip install fastapi uvicorn httpx
    venv/bin/python main.py   # port 8200

Docs at /docs (Swagger).

## Endpoints
- GET /home — homepage feed (banners, rows, platforms)
- GET /movies?page=&perPage=&sort= — movies catalog
- GET /tv-series?page=&perPage=&sort= — TV catalog
- GET /ranking?page= — charts
- GET /search?q=&page=&perPage= — search
- GET /search/suggest?q= — suggestions
- GET /detail/{subject_id} — full info incl. dubs
- GET /episodes/{subject_id} — seasons & episodes
- GET /related/{subject_id} — recommendations
- GET /stream/{subject_id}?se=&ep= — all MP4/DASH streams
- GET /download/{subject_id}?se=&ep= — best direct MP4
- GET /captions/{subject_id}?se=&ep= — all subtitles
