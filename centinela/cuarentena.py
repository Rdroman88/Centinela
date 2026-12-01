"""Cuarentena: aparta archivos peligrosos sin borrarlos, para poder restaurarlos."""

from __future__ import annotations

import json
import os
import shutil
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from centinela.modelo import Informe

CARPETA_POR_DEFECTO = Path.home() / ".centinela" / "cuarentena"
ESPERA_CERROJO = 10.0     # segundos máximos esperando a otro proceso
CERROJO_ABANDONADO = 60.0  # un cerrojo más viejo que esto es de un proceso que murió


class ErrorCuarentena(Exception):
    """Error pensado para mostrarse tal cual al usuario."""


class Cuarentena:
    def __init__(self, carpeta: Path = CARPETA_POR_DEFECTO) -> None:
        self.carpeta = Path(carpeta)
        self._indice = self.carpeta / "indice.json"
        self._cerrojo = self.carpeta / "indice.lock"

    def contiene(self, ruta: Path) -> bool:
        """True si la ruta está dentro de la carpeta de cuarentena."""
        try:
            return Path(ruta).resolve().is_relative_to(self.carpeta.resolve())
        except OSError:
            return False

    @contextmanager
    def _bloqueado(self) -> Iterator[None]:
        """Cerrojo entre procesos (vigilante y analizar a la vez) sobre el índice."""
        self.carpeta.mkdir(parents=True, exist_ok=True)
        limite = time.monotonic() + ESPERA_CERROJO
        while True:
            try:
                os.close(os.open(self._cerrojo, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
                break
            except (FileExistsError, PermissionError):
                # En Windows, un cerrojo que se está borrando da PermissionError.
                try:
                    if time.time() - self._cerrojo.stat().st_mtime > CERROJO_ABANDONADO:
                        self._cerrojo.unlink(missing_ok=True)
                        continue
                except FileNotFoundError:
                    continue
                except PermissionError:
                    pass
                if time.monotonic() > limite:
                    raise ErrorCuarentena("La cuarentena está ocupada por otro proceso; "
                                          "inténtalo de nuevo.") from None
                time.sleep(0.02)
        try:
            yield
        finally:
            self._cerrojo.unlink(missing_ok=True)

    def _leer(self) -> list[dict]:
        if not self._indice.exists():
            return []
        try:
            entradas = json.loads(self._indice.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise ErrorCuarentena(f"El índice de la cuarentena está dañado ({self._indice}). "
                                  "No se ha movido nada.") from e
        if not isinstance(entradas, list):
            raise ErrorCuarentena(f"El índice de la cuarentena está dañado ({self._indice}). "
                                  "No se ha movido nada.")
        return entradas

    def _guardar(self, entradas: list[dict]) -> None:
        temporal = self._indice.with_suffix(".tmp")
        temporal.write_text(json.dumps(entradas, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temporal, self._indice)

    def meter(self, ruta: Path, informe: Informe) -> str:
        ruta = Path(ruta).resolve()
        if self.contiene(ruta):
            raise ErrorCuarentena(f"{ruta} ya está en la cuarentena.")
        with self._bloqueado():
            # Leer el índice ANTES de mover: si está dañado, el archivo no se toca.
            entradas = self._leer()
            id_ = uuid.uuid4().hex
            # Sin extensión: así nadie lo abre por error con doble clic.
            shutil.move(str(ruta), self.carpeta / id_)
            entradas.append({
                "id": id_,
                "ruta_original": str(ruta),
                "nota": informe.nota,
                "nivel": informe.nivel,
                "sha256": informe.sha256,
                "fecha_iso": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            })
            self._guardar(entradas)
        return id_

    def listar(self) -> list[dict]:
        return self._leer()

    def restaurar(self, id_: str) -> Path:
        with self._bloqueado():
            entradas = self._leer()
            entrada = next((e for e in entradas if e["id"] == id_), None)
            if entrada is None:
                raise ErrorCuarentena(f"No hay ningún archivo en cuarentena con id {id_}.")
            destino = Path(entrada["ruta_original"])
            if destino.exists():
                raise ErrorCuarentena(f"{destino} ya existe: muévelo o renómbralo antes de restaurar.")
            destino.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(self.carpeta / id_), destino)
            self._guardar([e for e in entradas if e["id"] != id_])
        return destino
