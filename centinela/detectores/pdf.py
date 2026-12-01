"""Elementos peligrosos dentro de un PDF."""

from __future__ import annotations

import re

from centinela.modelo import Hallazgo

# En PDF, "/J#61vaScript" es lo mismo que "/JavaScript": se normaliza antes de buscar.
_HEX = re.compile(rb"#([0-9a-fA-F]{2})")

_JS = re.compile(rb"/J(?:ava)?S(?:cript)?(?![A-Za-z])")
_AL_ABRIR = re.compile(rb"/OpenAction(?![A-Za-z])")

# Los formularios normales (Hacienda, bancos) usan JavaScript y /AA para formatear
# campos, así que eso solo no basta para cuarentena. Lo que casi nunca tiene un PDF
# legítimo es JavaScript que se ejecuta nada más abrirlo, o /Launch.
REGLAS: tuple[tuple[re.Pattern[bytes], int, str], ...] = (
    (_JS, 25, "El PDF lleva JavaScript dentro."),
    (_AL_ABRIR, 15, "El PDF hace algo automáticamente al abrirse."),
    (re.compile(rb"/AA(?![A-Za-z])"), 5,
     "El PDF tiene acciones automáticas (habitual en formularios)."),
    (re.compile(rb"/Launch(?![A-Za-z])"), 40,
     "El PDF intenta abrir otros programas o archivos."),
    (re.compile(rb"/EmbeddedFiles?(?![A-Za-z])"), 20,
     "El PDF esconde archivos adjuntos dentro."),
)


def analizar_pdf(nombre: str, datos: bytes, tipo: str) -> list[Hallazgo]:
    if tipo != "pdf":
        return []
    normalizado = _HEX.sub(lambda m: bytes([int(m.group(1), 16)]), datos)
    hallazgos = [Hallazgo(puntos, motivo, "pdf")
                 for patron, puntos, motivo in REGLAS if patron.search(normalizado)]
    if _JS.search(normalizado) and _AL_ABRIR.search(normalizado):
        hallazgos.append(Hallazgo(15, "Ejecuta JavaScript nada más abrir el PDF, "
                                      "algo que un documento normal no necesita.", "pdf"))
    return hallazgos
