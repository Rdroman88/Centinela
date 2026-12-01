"""Macros VBA en documentos de Office (formato antiguo OLE y moderno OOXML)."""

from __future__ import annotations

import io
import logging
import zipfile

from oletools import olevba

from centinela.modelo import Hallazgo

logging.getLogger("olevba").setLevel(logging.CRITICAL)

PUNTOS_VBA = {
    "AutoExec": (25, "La macro se ejecuta sola al abrir el documento ({})."),
    "Suspicious": (20, "La macro usa funciones peligrosas ({})."),
    "IOC": (10, "La macro contiene direcciones o archivos sospechosos ({})."),
}


def puntuar_vba(codigo: str) -> list[Hallazgo]:
    """Puntúa código VBA: cada categoría de olevba cuenta una sola vez."""
    por_tipo: dict[str, list[str]] = {}
    for tipo, palabra, *_ in olevba.VBA_Scanner(codigo).scan():
        if tipo in PUNTOS_VBA:
            por_tipo.setdefault(tipo, []).append(palabra)
    hallazgos = []
    for tipo, palabras in por_tipo.items():
        puntos, motivo = PUNTOS_VBA[tipo]
        ejemplos = ", ".join(dict.fromkeys(palabras[:3]))
        hallazgos.append(Hallazgo(puntos, motivo.format(ejemplos), "office"))
    return hallazgos


def _tiene_vba_ooxml(datos: bytes) -> bool:
    try:
        with zipfile.ZipFile(io.BytesIO(datos)) as z:
            return any(n.lower().endswith("vbaproject.bin") for n in z.namelist())
    except (zipfile.BadZipFile, ValueError, OSError):
        return False


def analizar_office(nombre: str, datos: bytes, tipo: str) -> list[Hallazgo]:
    if tipo not in ("ole", "ooxml"):
        return []
    try:
        if tipo == "ooxml" and not _tiene_vba_ooxml(datos):
            return []
        parser = olevba.VBA_Parser(nombre, data=datos)
        if not parser.detect_vba_macros():
            if tipo == "ooxml":  # hay vbaProject.bin aunque olevba no lo lea
                return [Hallazgo(30, "El documento contiene un proyecto de macros.", "office")]
            return []
        codigo = "\n".join(c for *_, c in parser.extract_macros() if c)
        return [Hallazgo(30, "El documento contiene macros (código que puede "
                             "ejecutarse al abrirlo).", "office")] + puntuar_vba(codigo)
    except Exception:  # oletools lanza muchos tipos distintos con archivos rotos
        if tipo == "ooxml":
            return [Hallazgo(30, "El documento contiene un proyecto de macros.", "office")]
        return [Hallazgo(0, "No se han podido analizar las macros: el documento "
                            "parece dañado.", "office")]
