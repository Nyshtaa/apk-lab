from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from dataclasses import asdict, is_dataclass

from fastapi import APIRouter, HTTPException

from app.api.apk import _apk_dir
from app.scanners.scan_all import scan_all

from app.categories import get_category


router = APIRouter(prefix="/api/scan", tags=["scan"])


def _to_dict(obj):
    # перетворює ScanResult і Finding у звичайні словники
    if is_dataclass(obj):
        return asdict(obj)
    return obj


@router.post("/{apk_id}")
def run_scan(apk_id: str):
    apk_dir = _apk_dir(apk_id)
    apk_file = apk_dir / "app.apk"
    if not apk_file.exists():
        raise HTTPException(status_code=404, detail="APK не знайдено")

    run_id = uuid.uuid4().hex
    run_dir = apk_dir / "runs" / run_id
    try:
        data = scan_all(apk_file, run_dir / "scan_raw")
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Помилка сканування: {exc}"
        ) from exc

    result = {
        "apk_id": apk_id,
        "run_id": run_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "results": [_to_dict(r) for r in data["results"]],
        "findings": [_to_dict(f) for f in data["findings"]],
    }
    (run_dir / "scan.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    (apk_dir / "scan.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )
    return result


@router.get("/{apk_id}")
def get_scan(apk_id: str):
    scan_file = _apk_dir(apk_id) / "scan.json"
    if not scan_file.exists():
        raise HTTPException(status_code=404, detail="Сканування ще не запускали")
    return json.loads(scan_file.read_text(encoding="utf-8"))


@router.get("/{apk_id}/compare")
def compare_scan(apk_id: str):
    scan_file = _apk_dir(apk_id) / "scan.json"
    if not scan_file.exists():
        raise HTTPException(status_code=404, detail="Сканування ще не запускали")
    data = json.loads(scan_file.read_text(encoding="utf-8"))

    scanner_status = {result["name"]: result["status"] for result in data.get("results", [])}
    scanners = sorted(set(scanner_status) | {f["scanner"] for f in data["findings"]})
    completed = [name for name in scanners if scanner_status.get(name, "ok") == "ok"]

    # групуємо: тема -> сканер -> кількість знахідок
    groups = {}
    details = {}
    for f in data["findings"]:
        category = get_category(f["rule"])
        by_scanner = groups.setdefault(category, {})
        by_scanner[f["scanner"]] = by_scanner.get(f["scanner"], 0) + 1
        details.setdefault(category, []).append(
            {
                "scanner": f["scanner"],
                "severity": f.get("severity", ""),
                "rule": f["rule"],
                "title": f.get("title", ""),
                "location": f.get("location", ""),
            }
        )


    rows = []
    for category, by_scanner in sorted(groups.items()):
        found_by = [s for s in completed if by_scanner.get(s, 0) > 0]
        if len(completed) > 1 and len(found_by) == len(completed):
            status = "Спільна тема"
        else:
            status = "Тільки " + ", ".join(found_by)
        rows.append(
            {
                "category": category,
                "counts": {s: by_scanner.get(s, 0) if s in completed else None for s in scanners},
                "status": status,
                "findings": details.get(category, []),
            }
        )


    return {"apk_id": apk_id, "scanners": scanners, "rows": rows}
