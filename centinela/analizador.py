"""Une los detectores: tipo real, puntuación y análisis recursivo de ZIP."""

from __future__ import annotations

import hashlib
import io
import zipfile
import zlib
from pathlib import Path, PurePosixPath

from centinela.detectores.contenido import analizar_contenido
from centinela.detectores.nombre import analizar_nombre
from centinela.detectores.office import analizar_office
from centinela.detectores.pdf import analizar_pdf
from centinela.detectores.yara_reglas import analizar_yara
from centinela.modelo import Hallazgo, Informe
from centinela.tipos import detectar_tipo

DETECTORES = (analizar_nombre, analizar_contenido, analizar_office, analizar_pdf, analizar_yara)

MIB = 1024 * 1024
PROFUNDIDAD_MAXIMA = 3
MAX_ENTRADAS = 1000
MAX_DESCOMPRIMIDO = 100 * MIB
MAX_ENTRADA = 25 * MIB
MAX_ARCHIVO = 200 * MIB


class _Presupuesto:
    """Bytes que aún se pueden descomprimir en TODO el árbol de ZIP (no por ZIP)."""

    def __init__(self) -> None:
        self.restante = MAX_DESCOMPRIMIDO

    @property
    def agotado(self) -> bool:
        return self.restante <= 0


def _hallazgo_zip(puntos: int, motivo: str) -> Hallazgo:
    return Hallazgo(puntos, motivo, "zip")


def _bomba() -> Hallazgo:
    return _hallazgo_zip(30, "Posible bomba zip: descomprimido ocuparía muchísimo o tiene "
                             "miles de archivos. No se ha abierto.")


def _analizar_zip(datos: bytes, profundidad: int,
                  presupuesto: _Presupuesto) -> tuple[list[Informe], list[Hallazgo]]:
    try:
        z = zipfile.ZipFile(io.BytesIO(datos))
    except (zipfile.BadZipFile, ValueError, OSError):
        return [], [_hallazgo_zip(0, "ZIP dañado: no se ha podido abrir.")]

    with z:
        entradas = [i for i in z.infolist() if not i.is_dir()]
        if len(entradas) > MAX_ENTRADAS or sum(i.file_size for i in entradas) > MAX_DESCOMPRIMIDO:
            return [], [_bomba()]
        if profundidad >= PROFUNDIDAD_MAXIMA:
            return [], [_hallazgo_zip(10, "ZIP metido dentro de otros ZIP demasiado profundo: "
                                          "se usa para esquivar antivirus. No se ha abierto.")]

        hijos: list[Informe] = []
        hallazgos: list[Hallazgo] = []
        cifrado_avisado = False
        for info in entradas:
            if presupuesto.agotado:  # un ZIP interior ya ha avisado de la bomba
                break
            if info.flag_bits & 0x1:
                if not cifrado_avisado:
                    hallazgos.append(_hallazgo_zip(20, "ZIP con contraseña: técnica habitual "
                                                       "para que los antivirus no vean el contenido."))
                    cifrado_avisado = True
                continue
            if info.file_size > MAX_ENTRADA:
                hallazgos.append(_hallazgo_zip(0, f"No se ha analizado {info.filename}: es demasiado grande."))
                continue
            try:
                with z.open(info) as f:
                    contenido = f.read(min(MAX_ENTRADA, presupuesto.restante) + 1)
            except (zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError, EOFError, OSError):
                hallazgos.append(_hallazgo_zip(0, f"No se ha podido leer {info.filename}: entrada dañada."))
                continue
            presupuesto.restante -= len(contenido)
            if len(contenido) > MAX_ENTRADA or presupuesto.agotado:
                # El tamaño declarado mentía, o entre todos los ZIP se pasan: es una bomba.
                presupuesto.restante = 0
                return hijos, hallazgos + [_bomba()]
            hijos.append(analizar_bytes(info.filename, contenido, profundidad + 1,
                                        _presupuesto=presupuesto))
        return hijos, hallazgos


def analizar_bytes(nombre: str, datos: bytes, profundidad: int = 0,
                   sha256: str | None = None, tamano: int | None = None,
                   _presupuesto: _Presupuesto | None = None) -> Informe:
    tipo = detectar_tipo(datos)
    nombre_base = PurePosixPath(nombre.replace("\\", "/")).name
    hallazgos: list[Hallazgo] = []
    for detector in DETECTORES:
        hallazgos += detector(nombre_base, datos, tipo)
    hijos: list[Informe] = []
    if tipo == "zip":
        hijos, extra = _analizar_zip(datos, profundidad, _presupuesto or _Presupuesto())
        hallazgos += extra
    return Informe(
        nombre=nombre,
        tipo=tipo,
        sha256=sha256 or hashlib.sha256(datos).hexdigest(),
        tamano=len(datos) if tamano is None else tamano,
        hallazgos=hallazgos,
        hijos=hijos,
    )


def analizar_archivo(ruta: Path) -> Informe:
    ruta = Path(ruta)
    tamano = ruta.stat().st_size
    huella = hashlib.sha256()
    with ruta.open("rb") as f:
        datos = f.read(MAX_ARCHIVO)
        huella.update(datos)
        for bloque in iter(lambda: f.read(MIB), b""):
            huella.update(bloque)
    informe = analizar_bytes(str(ruta), datos, sha256=huella.hexdigest(), tamano=tamano)
    if tamano > MAX_ARCHIVO:
        informe.hallazgos.append(Hallazgo(0, "Archivo muy grande: solo se han analizado los "
                                             "primeros 200 MiB.", "analizador"))
    return informe


def _informe_ilegible(ruta: Path, error: OSError) -> Informe:
    return Informe(nombre=str(ruta), tipo="desconocido", sha256="", tamano=0,
                   hallazgos=[Hallazgo(0, f"No se ha podido leer: {error.strerror or error}", "analizador")])


def analizar_ruta(ruta: Path) -> list[Informe]:
    ruta = Path(ruta)
    if not ruta.exists():
        raise FileNotFoundError(f"No existe: {ruta}")
    if ruta.is_file():
        return [analizar_archivo(ruta)]
    informes = []
    for archivo in sorted(p for p in ruta.rglob("*") if p.is_file() and not p.is_symlink()):
        try:
            informes.append(analizar_archivo(archivo))
        except OSError as e:
            informes.append(_informe_ilegible(archivo, e))
    return informes
