from __future__ import annotations

import json
import shutil
import uuid
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, UploadFile

from app.services.apk_metadata import extract_metadata
from app.services.apk_validation import (
    MAX_APK_SIZE,
    ApkValidationError,
    validate_apk,
)

router = APIRouter(prefix="/api/apk", tags=["apk"])

# <корінь проєкту>/workspace/apks
ROOT = Path(__file__).resolve().parent.parent.parent
WORKSPACE = ROOT / "workspace" / "apks"
WORKSPACE.mkdir(parents=True, exist_ok=True)


def _apk_dir(apk_id: str) -> Path:
    # захист від path traversal: id має бути суто hex/uuid
    if not apk_id.replace("-", "").isalnum():
        raise HTTPException(status_code=400, detail="Некоректний apk_id")
    return WORKSPACE / apk_id


@router.post("/upload")
async def upload_apk(file: UploadFile = File(...)):
    if not file.filename or not file.filename.lower().endswith(".apk"):
        raise HTTPException(status_code=400, detail="Очікується файл .apk")

    apk_id = uuid.uuid4().hex
    target_dir = _apk_dir(apk_id)
    target_dir.mkdir(parents=True)
    target = target_dir / "app.apk"

    # потокове збереження з обмеженням розміру
    written = 0
    try:
        with target.open("wb") as out:
            while chunk := await file.read(1024 * 1024):
                written += len(chunk)
                if written > MAX_APK_SIZE:
                    raise HTTPException(
                        status_code=413, detail="Файл перевищує ліміт розміру"
                    )
                out.write(chunk)

        result = validate_apk(target)
        metadata = extract_metadata(target)
    except ApkValidationError as exc:
        shutil.rmtree(target_dir, ignore_errors=True)
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except HTTPException:
        shutil.rmtree(target_dir, ignore_errors=True)
        raise
    except Exception as exc:
        shutil.rmtree(target_dir, ignore_errors=True)
        raise HTTPException(
            status_code=500, detail=f"Помилка обробки APK: {exc}"
        ) from exc

    record = {
        "id": apk_id,
        "original_name": file.filename,
        "sha256": result.sha256,
        "size": result.size,
        "metadata": metadata,
    }
    (target_dir / "meta.json").write_text(
        json.dumps(record, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )
    return record


@router.get("")
def list_apks():
    items = []
    for meta_file in sorted(WORKSPACE.glob("*/meta.json")):
        data = json.loads(meta_file.read_text(encoding="utf-8"))
        items.append(
            {
                "id": data["id"],
                "original_name": data["original_name"],
                "package": data["metadata"]["package"],
                "version_name": data["metadata"]["version_name"],
                "sha256": data["sha256"],
                "size": data["size"],
            }
        )
    return items


@router.get("/{apk_id}")
def get_apk(apk_id: str):
    meta_file = _apk_dir(apk_id) / "meta.json"
    if not meta_file.exists():
        raise HTTPException(status_code=404, detail="APK не знайдено")
    return json.loads(meta_file.read_text(encoding="utf-8"))


@router.delete("/{apk_id}")
def delete_apk(apk_id: str):
    d = _apk_dir(apk_id)
    if not d.exists():
        raise HTTPException(status_code=404, detail="APK не знайдено")
    shutil.rmtree(d)
    return {"deleted": apk_id}
