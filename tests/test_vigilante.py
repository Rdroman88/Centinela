import pytest

from centinela.cuarentena import Cuarentena
from centinela.vigilante import procesar


@pytest.fixture
def cuarentena(tmp_path):
    return Cuarentena(tmp_path / "cuarentena")


def test_procesar_mueve_peligroso(tmp_path, cuarentena):
    ruta = tmp_path / "foto.jpg"
    ruta.write_bytes(b"MZ" + b"\x00" * 100)
    informe = procesar(ruta, cuarentena, intervalo=0.01)
    assert informe.nota >= 50
    assert not ruta.exists()
    assert len(cuarentena.listar()) == 1


def test_procesar_deja_limpio(tmp_path, cuarentena):
    ruta = tmp_path / "carta.txt"
    ruta.write_text("Hola")
    assert procesar(ruta, cuarentena, intervalo=0.01).nota == 0
    assert ruta.exists()
    assert cuarentena.listar() == []


@pytest.mark.parametrize("nombre", ["x.crdownload", "x.part", "x.tmp", "x.download"])
def test_ignora_descarga_parcial(tmp_path, cuarentena, nombre):
    ruta = tmp_path / nombre
    ruta.write_bytes(b"MZ" + b"\x00" * 100)
    assert procesar(ruta, cuarentena, intervalo=0.01) is None
    assert ruta.exists()


def test_archivo_desaparecido(tmp_path, cuarentena):
    assert procesar(tmp_path / "ya-no-esta.exe", cuarentena, intervalo=0.01) is None


def test_umbral(tmp_path, cuarentena):
    ruta = tmp_path / "foto.jpg"
    ruta.write_bytes(b"MZ" + b"\x00" * 100)
    procesar(ruta, cuarentena, umbral=101, intervalo=0.01)
    assert ruta.exists()
