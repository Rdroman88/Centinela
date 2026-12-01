"""Vigila una carpeta (por defecto Descargas) y aparta los archivos peligrosos."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from centinela.analizador import analizar_archivo
from centinela.cuarentena import Cuarentena
from centinela.modelo import Informe

# Descargas a medio bajar: se analizarán cuando el navegador les ponga el nombre final.
EXT_PARCIALES = frozenset({".crdownload", ".part", ".tmp", ".download"})


def _esperar_estable(ruta: Path, intervalo: float, maximo: float) -> bool:
    """Espera a que el archivo deje de crecer. False si desaparece o no se estabiliza."""
    limite = time.monotonic() + maximo
    try:
        anterior = ruta.stat().st_size
        while time.monotonic() < limite:
            time.sleep(intervalo)
            actual = ruta.stat().st_size
            if actual == anterior:
                return True
            anterior = actual
    except FileNotFoundError:
        return False
    return False


def procesar(ruta: Path, cuarentena: Cuarentena, umbral: int = 50, *,
             intervalo: float = 1.0, maximo: float = 30.0) -> Informe | None:
    ruta = Path(ruta)
    if ruta.suffix.lower() in EXT_PARCIALES or not ruta.is_file():
        return None
    if not _esperar_estable(ruta, intervalo, maximo):
        return None
    try:
        informe = analizar_archivo(ruta)
        if informe.nota >= umbral:
            cuarentena.meter(ruta, informe)
    except OSError:  # otro programa lo ha movido o bloqueado mientras tanto
        return None
    return informe


class _Manejador(FileSystemEventHandler):
    def __init__(self, cuarentena: Cuarentena, umbral: int,
                 avisar: Callable[[Path, Informe], None]) -> None:
        self.cuarentena = cuarentena
        self.umbral = umbral
        self.avisar = avisar

    def _gestionar(self, ruta: str) -> None:
        informe = procesar(Path(ruta), self.cuarentena, self.umbral)
        if informe is not None:
            self.avisar(Path(ruta), informe)

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._gestionar(str(event.src_path))

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._gestionar(str(event.dest_path))


def vigilar(carpeta: Path, cuarentena: Cuarentena, umbral: int = 50,
            avisar: Callable[[Path, Informe], None] = lambda r, i: None) -> None:
    observador = Observer()
    observador.schedule(_Manejador(cuarentena, umbral, avisar), str(carpeta), recursive=False)
    observador.start()
    try:
        while observador.is_alive():
            observador.join(1)
    except KeyboardInterrupt:
        pass
    finally:
        observador.stop()
        observador.join()
