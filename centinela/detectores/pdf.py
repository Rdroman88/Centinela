"""Elementos peligrosos dentro de un PDF."""

from __future__ import annotations

import re

from centinela.modelo import Hallazgo

# En PDF, "/J#61vaScript" es lo mismo que "/JavaScript": se normaliza antes de buscar.
_HEX = re.compile(rb"#([0-9a-fA-F]{2})")

REGLAS: tuple[tuple[re.Pattern[bytes], int, str], ...] = (
    (re.compile(rb"/J(?:ava)?S(?:cript)?(?![A-Za-z])"), 35,
     "El PDF lleva JavaScript dentro, algo que un documento normal no necesita."),
    (re.compile(rb"/(?:OpenAction|AA)(?![A-Za-z])"), 15,
     "El PDF hace algo automáticamente al abrirse."),
    (re.compile(rb"/Launch(?![A-Za-z])"), 40,
     "El PDF intenta abrir otros programas o archivos."),
    (re.compile(rb"/EmbeddedFiles?(?![A-Za-z])"), 20,
     "El PDF esconde archivos adjuntos dentro."),
)


def analizar_pdf(nombre: str, datos: bytes, tipo: str) -> list[Hallazgo]:
    if tipo != "pdf":
        return []
    normalizado = _HEX.sub(lambda m: bytes([int(m.group(1), 16)]), datos)
    return [Hallazgo(puntos, motivo, "pdf")
            for patron, puntos, motivo in REGLAS if patron.search(normalizado)]
