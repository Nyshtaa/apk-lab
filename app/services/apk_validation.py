from __future__ import annotations

import hashlib
import zipfile
from dataclasses import dataclass
from pathlib import Path

MAX_APK_SIZE = 500 * 1024 * 1024  # 500 МБ
ZIP_MAGIC = b"PK\x03\x04"


class ApkValidationError(Exception):
    """Файл не пройшов перевірку."""


@dataclass
class ValidationResult:
    sha256: str
    size: int


def sha256_of(path: Path, chunk: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


def validate_apk(path: Path) -> ValidationResult:
    if path.suffix.lower() != ".apk":
        raise ApkValidationError("Очікується файл з розширенням .apk")

    size = path.stat().st_size
    if size == 0:
        raise ApkValidationError("Файл порожній")
    if size > MAX_APK_SIZE:
        raise ApkValidationError(
            f"Файл завеликий: {size} байт (ліміт {MAX_APK_SIZE})"
        )

    with path.open("rb") as f:
        if f.read(4) != ZIP_MAGIC:
            raise ApkValidationError("Файл не є ZIP-архівом (немає сигнатури PK)")

    try:
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
            if zf.testzip() is not None:
                raise ApkValidationError("Архів пошкоджений")
    except zipfile.BadZipFile as exc:
        raise ApkValidationError(f"Некоректний ZIP: {exc}") from exc

    if "AndroidManifest.xml" not in names:
        raise ApkValidationError("У архіві немає AndroidManifest.xml")
    if not any(n.startswith("classes") and n.endswith(".dex") for n in names):
        raise ApkValidationError("У архіві немає жодного classes*.dex")

    return ValidationResult(sha256=sha256_of(path), size=size)
