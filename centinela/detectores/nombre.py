"""Trucos en el nombre del archivo: disfraces, dobles extensiones, RLO."""

from __future__ import annotations

from centinela.modelo import Hallazgo
from centinela.tipos import TIPOS_EJECUTABLES

RLO = chr(0x202E)  # RIGHT-TO-LEFT OVERRIDE

EXT_EJECUTABLES = frozenset({
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe",
    "wsf", "hta", "ps1", "lnk", "jar", "msi", "iso",
})

# Extensiones que la gente abre sin miedo: si esconden un programa, es un disfraz.
EXT_INOFENSIVAS = frozenset({
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
    "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4", "avi", "mov", "wav",
    "zip", "rar", "7z", "odt", "ods",
})

# Tipo real esperado para cada extensión.
TIPO_ESPERADO = {
    "pdf": "pdf", "jpg": "jpeg", "jpeg": "jpeg", "png": "png", "gif": "gif",
    "zip": "zip", "rar": "rar", "7z": "7z", "gz": "gzip",
    "docx": "ooxml", "xlsx": "ooxml", "pptx": "ooxml",
    "docm": "ooxml", "xlsm": "ooxml", "pptm": "ooxml",
    "doc": "ole", "xls": "ole", "ppt": "ole",
    "txt": "texto", "csv": "texto",
}


def _extensiones(nombre: str) -> list[str]:
    partes = nombre.lower().split(".")
    return [p.strip() for p in partes[1:]] if len(partes) > 1 else []


def analizar_nombre(nombre: str, datos: bytes, tipo: str) -> list[Hallazgo]:
    hallazgos: list[Hallazgo] = []
    def anadir(puntos: int, motivo: str) -> None:
        hallazgos.append(Hallazgo(puntos, motivo, "nombre"))

    if RLO in nombre:
        anadir(50, "El nombre contiene un carácter invisible (RLO) que da la vuelta "
                   "al texto para ocultar la extensión real.")

    exts = _extensiones(nombre)
    ext = exts[-1] if exts else ""

    if len(exts) >= 2 and ext in EXT_EJECUTABLES and exts[-2] in EXT_INOFENSIVAS:
        anadir(40, f"Doble extensión: parece un .{exts[-2]} pero en realidad es un .{ext}.")

    if ext in EXT_EJECUTABLES:
        anadir(15, f"La extensión .{ext} ejecuta código al abrirse.")

    if tipo in TIPOS_EJECUTABLES and ext in EXT_INOFENSIVAS:
        anadir(50, f"Dice ser un .{ext} pero por dentro es un programa ({tipo}).")
    elif ext in TIPO_ESPERADO and tipo not in ("desconocido", TIPO_ESPERADO[ext]) \
            and tipo not in TIPOS_EJECUTABLES:
        anadir(15, f"La extensión .{ext} no coincide con el contenido real ({tipo}).")

    return hallazgos
