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


def test_cli_archivo_bloqueado_no_revienta(tmp_path, archivos, monkeypatch, capsys):
    import centinela.analizador as an
    limpio, _ = archivos
    original = an.analizar_ruta
    def falla_en_bloqueado(ruta):
        if ruta.name == "bloqueado.txt":
            raise PermissionError(13, "Permiso denegado", str(ruta))
        return original(ruta)
    monkeypatch.setattr(an, "analizar_ruta", falla_en_bloqueado)
    bloqueado = tmp_path / "bloqueado.txt"
    bloqueado.write_text("x")
    assert main(cq(tmp_path) + ["analizar", str(bloqueado), str(limpio)]) == 1
    salida = capsys.readouterr()
    assert "Permiso denegado" in salida.err
    assert "carta.txt" in salida.out  # sigue con el siguiente


def test_cli_no_recuarentena_la_cuarentena(tmp_path, capsys):
    # Peligroso por su contenido: sigue puntuando aunque pierda la extensión.
    peligroso = tmp_path / "script.txt"
    peligroso.write_bytes(b"powershell -enc AAAA DownloadString certutil -urlcache")
    main(cq(tmp_path) + ["analizar", "--cuarentena", str(peligroso)])
    main(cq(tmp_path) + ["analizar", "--cuarentena", str(tmp_path / "cq")])
    capsys.readouterr()
    main(cq(tmp_path) + ["cuarentena", "listar"])
    [linea] = capsys.readouterr().out.strip().splitlines()
    assert main(cq(tmp_path) + ["cuarentena", "restaurar", linea.split()[0]]) == 0
    assert peligroso.exists()
