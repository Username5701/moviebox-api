#!/bin/bash
set -e
test -x /root/moviebox-api/venv/bin/python || python3 -m venv /root/moviebox-api/venv
/root/moviebox-api/venv/bin/pip install -q fastapi uvicorn httpx
/root/moviebox-api/venv/bin/python -c 'import fastapi, uvicorn, httpx; print("deps-ok")'
