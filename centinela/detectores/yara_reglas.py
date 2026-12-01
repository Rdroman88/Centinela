"""Reglas YARA (motor YARA-X). Añade más reglas en centinela/reglas/*.yar."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yara_x

from centinela.modelo import Hallazgo

CARPETA_REGLAS = Path(__file__).resolve().parent.parent / "reglas"
PUNTOS_POR_DEFECTO = 10


@lru_cache(maxsize=1)
def _reglas() -> yara_x.Rules:
    compilador = yara_x.Compiler()
    for archivo in sorted(CARPETA_REGLAS.glob("*.yar")):
        compilador.add_source(archivo.read_text(encoding="utf-8"), origin=str(archivo))
    return compilador.build()


def analizar_yara(nombre: str, datos: bytes, tipo: str) -> list[Hallazgo]:
    hallazgos = []
    for regla in _reglas().scan(datos).matching_rules:
        meta = dict(regla.metadata)
        puntos = meta.get("puntos", PUNTOS_POR_DEFECTO)
        descripcion = meta.get("descripcion", f"Coincide con la regla YARA {regla.identifier}.")
        hallazgos.append(Hallazgo(int(puntos), f"{descripcion} [YARA: {regla.identifier}]", "yara"))
    return hallazgos
