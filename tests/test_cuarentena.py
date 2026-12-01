import pytest

from centinela.analizador import analizar_archivo
from centinela.cuarentena import Cuarentena, ErrorCuarentena


@pytest.fixture
def peligroso(tmp_path):
    ruta = tmp_path / "descargas" / "foto.jpg"
    ruta.parent.mkdir()
    ruta.write_bytes(b"MZ" + b"\x00" * 100)
    return ruta


@pytest.fixture
def cuarentena(tmp_path):
    return Cuarentena(tmp_path / "cuarentena")


def test_meter_y_restaurar(peligroso, cuarentena):
    contenido = peligroso.read_bytes()
    id_ = cuarentena.meter(peligroso, analizar_archivo(peligroso))
    assert not peligroso.exists()
    assert cuarentena.restaurar(id_) == peligroso
    assert peligroso.read_bytes() == contenido
    assert cuarentena.listar() == []


def test_archivo_en_cuarentena_sin_extension(peligroso, cuarentena):
    id_ = cuarentena.meter(peligroso, analizar_archivo(peligroso))
    guardado = cuarentena.carpeta / id_
    assert guardado.is_file() and guardado.suffix == ""


def test_listar(peligroso, cuarentena):
    informe = analizar_archivo(peligroso)
    id_ = cuarentena.meter(peligroso, informe)
    [entrada] = cuarentena.listar()
    assert entrada["id"] == id_
    assert entrada["ruta_original"] == str(peligroso)
    assert entrada["nota"] == informe.nota
    assert entrada["nivel"] == informe.nivel
    assert entrada["sha256"] == informe.sha256
    assert "fecha_iso" in entrada


def test_restaurar_no_sobrescribe(peligroso, cuarentena):
    id_ = cuarentena.meter(peligroso, analizar_archivo(peligroso))
    peligroso.write_text("otro archivo con el mismo nombre")
    with pytest.raises(ErrorCuarentena, match="ya existe"):
        cuarentena.restaurar(id_)
    assert peligroso.read_text() == "otro archivo con el mismo nombre"
    assert len(cuarentena.listar()) == 1


def test_id_desconocido(cuarentena):
    with pytest.raises(ErrorCuarentena, match="No hay"):
        cuarentena.restaurar("noexiste")


def test_indice_persiste(peligroso, cuarentena):
    cuarentena.meter(peligroso, analizar_archivo(peligroso))
    assert len(Cuarentena(cuarentena.carpeta).listar()) == 1
