"""Cuarentena: aparta archivos peligrosos sin borrarlos, para poder restaurarlos."""

from __future__ import annotations

import json
import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path

from centinela.modelo import Informe

CARPETA_POR_DEFECTO = Path.home() / ".centinela" / "cuarentena"


class ErrorCuarentena(Exception):
    """Error pensado para mostrarse tal cual al usuario."""


class Cuarentena:
    def __init__(self, carpeta: Path = CARPETA_POR_DEFECTO) -> None:
        self.carpeta = Path(carpeta)
        self._indice = self.carpeta / "indice.json"

    def _leer(self) -> list[dict]:
        if not self._indice.exists():
            return []
        return json.loads(self._indice.read_text(encoding="utf-8"))

    def _guardar(self, entradas: list[dict]) -> None:
        temporal = self._indice.with_suffix(".tmp")
        temporal.write_text(json.dumps(entradas, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temporal, self._indice)

    def meter(self, ruta: Path, informe: Informe) -> str:
        ruta = Path(ruta).resolve()
        self.carpeta.mkdir(parents=True, exist_ok=True)
        id_ = uuid.uuid4().hex
        # Sin extensión: así nadie lo abre por error con doble clic.
        shutil.move(str(ruta), self.carpeta / id_)
        entradas = self._leer()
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
