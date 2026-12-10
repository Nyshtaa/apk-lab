from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse

from . import db
from .api.apk import router as apk_router
from .api.scan import router as scan_router
from .config import data_dir, load_config, redact

cfg = load_config()
DATA = data_dir(cfg)
DB_PATH = DATA / "apklab.sqlite"
db.init_db(DB_PATH)

WEB_DIR = Path(__file__).parent / "web"

app = FastAPI(title="APK Lab", version="0.1.0")
app.include_router(apk_router)
app.include_router(scan_router)
from .api.evaluation import router as evaluation_router
app.include_router(evaluation_router)
from .api.ai_analysis import router as ai_router
app.include_router(ai_router)


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(WEB_DIR / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "config_source": cfg["_source"]}


@app.get("/api/config")
def get_config():
    return JSONResponse(redact(cfg))
