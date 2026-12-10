
"""Optional Gemini interpretation of aggregate scan data."""

import json
import os
import hashlib
from collections import Counter
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException

from app.api.apk import _apk_dir
from app.config import ROOT
from app.categories import get_category


router = APIRouter(prefix="/api/ai", tags=["ai"])

NAMES = {
    "androguard",
    "semgrep",
    "mobsf",
    "trueseeing"
}

LEVELS = {
    "high",
    "medium",
    "low",
    "info"
}


def aggregate(report, evaluation):
    rows = []

    for r in report["results"]:
        name = r["name"]

        if name not in NAMES:
            continue

        counts = Counter(
            (
                get_category(f["rule"]),
                f["severity"]
                if f["severity"] in LEVELS
                else "unknown"
            )
            for f in report["findings"]
            if f["scanner"] == name
        )

        rows.append({
            "scanner": name,
            "status": (
                r["status"]
                if r["status"] in {
                    "ok",
                    "error",
                    "timeout",
                    "unavailable"
                }
                else "unknown"
            ),
            "duration_s": r["duration_s"],
            "findings_count": r["findings_count"],
            "groups": [
                {
                    "category": c,
                    "severity": s,
                    "count": n
                }
                for (c, s), n in sorted(counts.items())
            ]
        })

    metrics = []
    pairs = []

    if evaluation:
        for r in evaluation.get("metrics", []):
            if r.get("scanner") in NAMES:
                metrics.append({
                    k: r.get(k)
                    for k in (
                        "scanner",
                        "TP",
                        "FP",
                        "FN",
                        "TN",
                        "pending",
                        "precision",
                        "recall",
                        "f1",
                        "coverage"
                    )
                })

        pairs = [
            {
                k: p.get(k)
                for k in ("a", "b", "jaccard")
            }
            for p in evaluation.get("pairs", [])
            if p.get("a") in NAMES
            and p.get("b") in NAMES
        ]

    return {
        "scanners": rows,
        "metrics": metrics,
        "jaccard": pairs,
        "scope": (
            "Reviewed control cases only; "
            "null means unavailable. "
            "Groups are not unique vulnerabilities."
        )
    }


def inputs(apk_id, run_id):
    if (
        len(run_id) != 32
        or any(
            c not in "0123456789abcdef"
            for c in run_id
        )
    ):
        raise HTTPException(
            status_code=400,
            detail="Некоректний ID запуску"
        )

    d = _apk_dir(apk_id) / "runs" / run_id
    scan_path = d / "scan.json"

    if not scan_path.is_file():
        raise HTTPException(
            status_code=404,
            detail="Запуск не знайдено"
        )

    report = json.loads(
        scan_path.read_text(encoding="utf-8")
    )

    evaluation_path = d / "evaluation.json"

    evaluation = (
        json.loads(
            evaluation_path.read_text(encoding="utf-8")
        )
        if evaluation_path.exists()
        else None
    )

    data = aggregate(report, evaluation)

    digest = hashlib.sha256(
        json.dumps(
            data,
            sort_keys=True
        ).encode("utf-8")
    ).hexdigest()

    return d, data, digest


@router.get("/{apk_id}/{run_id}")
def load(apk_id: str, run_id: str):
    d, _, digest = inputs(apk_id, run_id)

    path = d / "ai_analysis.json"

    if not path.exists():
        return {"analysis": None}

    result = json.loads(
        path.read_text(encoding="utf-8")
    )

    return {
        "analysis": result,
        "stale": result["input_sha256"] != digest
    }


@router.post("/{apk_id}/{run_id}")
def generate(apk_id: str, run_id: str):

    print("[Gemini] Analysis started", flush=True)

    d, data, digest = inputs(apk_id, run_id)

    try:
        from dotenv import load_dotenv
        from google import genai

    except ImportError:
        raise HTTPException(
            status_code=503,
            detail=(
                "Встановіть google-genai "
                "та python-dotenv"
            )
        )

    # Завантаження актуальних налаштувань
    env_path = ROOT / ".env"

    load_dotenv(
        dotenv_path=env_path,
        override=True
    )

    key = os.getenv(
        "GEMINI_API_KEY", ""
    ).strip()

    model = os.getenv(
        "GEMINI_MODEL",
        "gemini-3.5-flash-lite"
    ).strip()

    if not key:
        raise HTTPException(
            status_code=503,
            detail="GEMINI_API_KEY не налаштовано"
        )

    if not model:
        raise HTTPException(
            status_code=503,
            detail="GEMINI_MODEL не налаштовано"
        )

    print(
        f"[Gemini] Environment file: {env_path}",
        flush=True
    )

    print(
        f"[Gemini] Selected model: {model}",
        flush=True
    )

    print(
        "[Gemini] API key loaded: True",
        flush=True
    )

    # Формування запиту до мовної моделі
    prompt = """
Ти фахівець із кібербезпеки, статичного аналізу
Android-застосунків та оцінювання ефективності
засобів автоматизованого виявлення вразливостей.

Проаналізуй наведені агреговані результати
сканування Android-застосунку.

Сформуй структурований аналітичний висновок
українською мовою.

Структура відповіді:

1. Загальний огляд результатів

Опиши результати роботи кожного аналізатора,
кількість знахідок, рівні критичності та статуси
виконання сканування.

2. Порівняльний аналіз сканерів

Порівняй результати Androguard, Semgrep,
MobSF та Trueseeing. Визнач спільні категорії
та основні розбіжності.

3. Аналіз потенційних ризиків

Визнач категорії знахідок, які потребують
пріоритетної ручної перевірки.

4. Аналіз показників ефективності

За наявності даних проаналізуй Precision,
Recall, F1-score, Coverage та коефіцієнт
Жаккара.

Якщо показники відсутні, поясни, що для їх
інтерпретації необхідні еталонні контрольні
випадки та ручна верифікація.

5. Рекомендації

Сформуй рекомендації щодо подальшої
перевірки захищеності застосунку.

6. Обмеження аналізу

Опиши обмеження отриманих результатів.

7. Загальний висновок

Сформуй стислий підсумок проведеного аналізу.

Обов'язкові правила:

- Використовуй тільки надані дані.
- Не вигадуй конкретні вразливості.
- Не вигадуй ідентифікатори CWE.
- Не вигадуй розташування вразливостей.
- Не змінюй розраховані метрики.
- Не вважай кількість знахідок показником точності.
- Інформаційні знахідки не є підтвердженими
  вразливостями.
- Помилка сканера не означає відсутність
  вразливостей.
- Значення null означає відсутність даних,
  а не нульове значення.
- Метрики стосуються перевірених контрольних
  випадків.
- Можливі причини розбіжностей позначай
  як гіпотези.
- Результати ШІ потребують ручної перевірки.
- Дотримуйся наукового стилю викладу.

Агреговані результати сканування:
"""

    prompt += json.dumps(
        data,
        ensure_ascii=False,
        indent=2
    )

    print(
        f"[Gemini] Prompt length: {len(prompt)} characters",
        flush=True
    )

    # Запит до Gemini API
    client = None

    try:
        client = genai.Client(api_key=key)

        print(
            f"[Gemini] Sending request to {model}",
            flush=True
        )

        response = client.models.generate_content(
            model=model,
            contents=prompt
        )

        answer = response.text

        print(
            "[Gemini] Response received",
            flush=True
        )

    except Exception as exc:
        code = getattr(exc, "code", None)

        try:
            code = int(code)
        except (TypeError, ValueError):
            pass

        error_type = type(exc).__name__

        print(
            f"[Gemini ERROR] Type: {error_type}",
            flush=True
        )

        print(
            f"[Gemini ERROR] Code: {code}",
            flush=True
        )

        if code == 429:
            raise HTTPException(
                status_code=429,
                detail=(
                    f"Перевищено ліміт Gemini API "
                    f"для моделі {model}."
                )
            ) from None

        if code in (401, 403):
            raise HTTPException(
                status_code=503,
                detail=(
                    "Gemini відхилив доступ. "
                    "Перевірте ключ та дозволи."
                )
            ) from None

        if code == 404:
            raise HTTPException(
                status_code=503,
                detail=(
                    f"Модель {model} недоступна "
                    f"для цього запиту (404)."
                )
            ) from None

        if code == 400:
            raise HTTPException(
                status_code=502,
                detail=(
                    "Gemini відхилив параметри "
                    "запиту (400)."
                )
            ) from None

        if code == 503:
            raise HTTPException(
                status_code=503,
                detail=(
                    "Сервіс Gemini тимчасово "
                    "недоступний (503)."
                )
            ) from None

        raise HTTPException(
            status_code=502,
            detail=(
                f"Помилка Gemini: {error_type}. "
                f"Код: {code}."
            )
        ) from None

    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                print(
                    "[Gemini] Client cleanup failed",
                    flush=True
                )

    if not answer or not answer.strip():
        raise HTTPException(
            status_code=502,
            detail="Gemini повернув порожню відповідь"
        )

    # Збереження аналітичного висновку
    result = {
        "run_id": run_id,
        "model": model,
        "created_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "input_sha256": digest,
        "text": answer,
        "input": data
    }

    output_path = d / "ai_analysis.json"

    output_path.write_text(
        json.dumps(
            result,
            ensure_ascii=False,
            indent=2
        ),
        encoding="utf-8"
    )

    print(
        "[Gemini] Analysis saved successfully",
        flush=True
    )

    return {
        "analysis": result,
        "stale": False
    }
