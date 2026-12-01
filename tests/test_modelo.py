import pytest

from centinela.modelo import Hallazgo, Informe, nivel


def informe(*puntos, hijos=()):
    return Informe(
        nombre="x", tipo="desconocido", sha256="0" * 64, tamano=0,
        hallazgos=[Hallazgo(p, "motivo", "prueba") for p in puntos],
        hijos=list(hijos),
    )


def test_nota_suma_y_tope():
    assert informe(60, 60).nota == 100


def test_nota_incluye_peor_hijo():
    assert informe(10, hijos=[informe(30), informe(70)]).nota == 80


def test_sin_hallazgos_nota_0():
    assert informe().nota == 0


@pytest.mark.parametrize("nota,esperado", [
    (0, "limpio"), (19, "limpio"),
    (20, "sospechoso"), (49, "sospechoso"),
    (50, "peligroso"), (79, "peligroso"),
    (80, "muy peligroso"), (100, "muy peligroso"),
])
def test_niveles(nota, esperado):
    assert nivel(nota) == esperado


def test_a_dict_incluye_nota_nivel_e_hijos():
    d = informe(25, hijos=[informe(5)]).a_dict()
    assert d["nota"] == 30
    assert d["nivel"] == "sospechoso"
    assert d["hijos"][0]["nota"] == 5
    assert d["hallazgos"][0] == {"puntos": 25, "motivo": "motivo", "detector": "prueba"}
