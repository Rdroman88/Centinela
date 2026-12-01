import json

import pytest

from centinela.cli import main


@pytest.fixture
def archivos(tmp_path):
    limpio = tmp_path / "carta.txt"
    limpio.write_text("Hola")
    peligroso = tmp_path / "foto.jpg"
    peligroso.write_bytes(b"MZ" + b"\x00" * 100)
    return limpio, peligroso


def cq(tmp_path):
    return ["--carpeta-cuarentena", str(tmp_path / "cq")]


def test_cli_analizar_codigo_salida(tmp_path, archivos, capsys):
    limpio, peligroso = archivos
    assert main(cq(tmp_path) + ["analizar", str(limpio)]) == 0
    assert main(cq(tmp_path) + ["analizar", str(peligroso)]) == 2
    salida = capsys.readouterr().out
    assert "/100" in salida and "peligroso" in salida


def test_cli_json(tmp_path, archivos, capsys):
    _, peligroso = archivos
    main(cq(tmp_path) + ["analizar", "--json", str(peligroso)])
    [informe] = json.loads(capsys.readouterr().out)
    assert informe["nota"] >= 50 and informe["nivel"] in ("peligroso", "muy peligroso")


def test_cli_cuarentena_listar_y_restaurar(tmp_path, archivos, capsys):
    _, peligroso = archivos
    assert main(cq(tmp_path) + ["analizar", "--cuarentena", str(peligroso)]) == 2
    assert not peligroso.exists()
    capsys.readouterr()

    assert main(cq(tmp_path) + ["cuarentena", "listar"]) == 0
    salida = capsys.readouterr().out
    id_ = salida.split()[0]
    assert "foto.jpg" in salida

    assert main(cq(tmp_path) + ["cuarentena", "restaurar", id_]) == 0
    assert peligroso.exists()


def test_cli_restaurar_id_malo(tmp_path, capsys):
    assert main(cq(tmp_path) + ["cuarentena", "restaurar", "nada"]) == 1


def test_cli_ruta_inexistente(tmp_path, capsys):
    assert main(cq(tmp_path) + ["analizar", str(tmp_path / "no-existe")]) == 1
    assert "No existe" in capsys.readouterr().err
