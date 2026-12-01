"""Tipo real de un archivo según sus primeros bytes (magic bytes), no su extensión."""

from __future__ import annotations

import io
import zipfile

FIRMAS: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "exe"),
    (b"\x7fELF", "elf"),
    (b"%PDF-", "pdf"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b", "gzip"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (bytes.fromhex("4c0000000114020000000000c000000000000046"), "lnk"),
)

TIPOS_EJECUTABLES = frozenset({"exe", "elf", "lnk"})
TIPOS_COMPRIMIDOS = frozenset({"zip", "ooxml", "rar", "7z", "gzip", "png", "jpeg", "gif", "pdf"})


def _tipo_zip(datos: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(datos)) as z:
            if "[Content_Types].xml" in z.namelist():
                return "ooxml"
    except (zipfile.BadZipFile, ValueError, OSError):
        pass
    return "zip"


def detectar_tipo(datos: bytes) -> str:
    if datos.startswith(b"PK\x03\x04") or datos.startswith(b"PK\x05\x06"):
        return _tipo_zip(datos)
    for firma, tipo in FIRMAS:
        if datos.startswith(firma):
            return tipo
    muestra = datos[:4096]
    if muestra and b"\x00" not in muestra:
        try:
            muestra.decode("utf-8")
            return "texto"
        except UnicodeDecodeError as e:
            # Un carácter multibyte cortado justo al final de la muestra no cuenta.
            if e.start >= len(muestra) - 3:
                return "texto"
    return "desconocido"
