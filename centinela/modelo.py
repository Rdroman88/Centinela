"""Hallazgos e informes: lo que devuelve un análisis."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Hallazgo:
    puntos: int
    motivo: str
    detector: str


NIVELES = ((80, "muy peligroso"), (50, "peligroso"), (20, "sospechoso"), (0, "limpio"))


def nivel(nota: int) -> str:
    for minimo, nombre in NIVELES:
        if nota >= minimo:
            return nombre
    return "limpio"


@dataclass
class Informe:
    nombre: str
    tipo: str
    sha256: str
    tamano: int
    hallazgos: list[Hallazgo] = field(default_factory=list)
    hijos: list[Informe] = field(default_factory=list)

    @property
    def nota(self) -> int:
        propia = sum(h.puntos for h in self.hallazgos)
        peor_hijo = max((h.nota for h in self.hijos), default=0)
        return max(0, min(100, propia + peor_hijo))

    @property
    def nivel(self) -> str:
        return nivel(self.nota)

    def a_dict(self) -> dict:
        return {
            "nombre": self.nombre,
            "tipo": self.tipo,
            "sha256": self.sha256,
            "tamano": self.tamano,
            "nota": self.nota,
            "nivel": self.nivel,
            "hallazgos": [
                {"puntos": h.puntos, "motivo": h.motivo, "detector": h.detector}
                for h in self.hallazgos
            ],
            "hijos": [h.a_dict() for h in self.hijos],
        }
