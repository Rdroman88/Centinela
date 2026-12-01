"""Contenido: firma EICAR, entropía y cadenas sospechosas."""

from __future__ import annotations

import math
import re
from collections import Counter

from centinela.modelo import Hallazgo

# La cadena EICAR se monta por trozos para que el propio código fuente no
# parezca un "virus de prueba" a los antivirus.
_EICAR = "".join([
    r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
    "EICAR-STANDARD-",
    "ANTIVIRUS-TEST-FILE!$H+H*",
]).encode()

UMBRAL_ENTROPIA = 7.2
TAMANO_MINIMO_ENTROPIA = 1024
MUESTRA_ENTROPIA = 8 * 1024 * 1024
TOPE_CADENAS = 50

# Tipos cuyo contenido ya está comprimido: ni la entropía ni las cadenas
# dicen nada útil sobre ellos.
TIPOS_SIN_CADENAS = frozenset({"zip", "ooxml", "rar", "7z", "gzip", "png", "jpeg", "gif"})
TIPOS_ENTROPIA_TEXTO = frozenset({"texto", "desconocido", "ole"})

PATRONES: tuple[tuple[re.Pattern[bytes], int, str], ...] = (
    (re.compile(rb"powershell[^\r\n]{0,100}?\s-(?:e|ec|enc|encodedcommand)\s", re.I), 30,
     "Ejecuta PowerShell con un comando codificado para que no se pueda leer."),
    (re.compile(rb"downloadstring|invoke-webrequest|downloadfile|urldownloadtofile", re.I), 25,
     "Descarga algo de internet desde el propio archivo."),
    (re.compile(rb"certutil[^\r\n]{0,60}-urlcache|bitsadmin", re.I), 25,
     "Usa herramientas de Windows (certutil/bitsadmin) para descargar archivos a escondidas."),
    (re.compile(rb"mshta|regsvr32|rundll32|wscript\.shell", re.I), 15,
     "Usa programas de Windows que el malware aprovecha para ejecutar código."),
    (re.compile(rb"[A-Za-z0-9+/]{200,}={0,2}"), 10,
     "Contiene un bloque largo en base64, una forma habitual de esconder código."),
)


def entropia(datos: bytes) -> float:
    """Entropía de Shannon en bits por byte (0 = repetitivo, 8 = totalmente aleatorio)."""
    if not datos:
        return 0.0
    total = len(datos)
    return -sum(n / total * math.log2(n / total) for n in Counter(datos).values()) or 0.0


def _entropia(datos: bytes, tipo: str) -> list[Hallazgo]:
    if len(datos) < TAMANO_MINIMO_ENTROPIA:
        return []
    valor = entropia(datos[:MUESTRA_ENTROPIA])
    if valor <= UMBRAL_ENTROPIA:
        return []
    if tipo == "exe":
        return [Hallazgo(20, f"Programa casi aleatorio por dentro (entropía {valor:.2f}/8): "
                             "suele estar empaquetado para esconder lo que hace.", "entropia")]
    if tipo in TIPOS_ENTROPIA_TEXTO:
        return [Hallazgo(15, f"Contenido casi aleatorio (entropía {valor:.2f}/8): "
                             "puede estar cifrado u ofuscado.", "entropia")]
    return []


def _cadenas(datos: bytes) -> list[Hallazgo]:
    hallazgos: list[Hallazgo] = []
    restante = TOPE_CADENAS
    for patron, puntos, motivo in PATRONES:
        if restante <= 0:
            break
        if patron.search(datos):
            dados = min(puntos, restante)
            hallazgos.append(Hallazgo(dados, motivo, "cadenas"))
            restante -= dados
    return hallazgos


def analizar_contenido(nombre: str, datos: bytes, tipo: str) -> list[Hallazgo]:
    hallazgos: list[Hallazgo] = []
    if _EICAR in datos:
        hallazgos.append(Hallazgo(100, "Es el archivo de prueba EICAR: todos los antivirus "
                                       "lo detectan como virus a propósito.", "eicar"))
    hallazgos += _entropia(datos, tipo)
    if tipo not in TIPOS_SIN_CADENAS:
        hallazgos += _cadenas(datos)
    return hallazgos
