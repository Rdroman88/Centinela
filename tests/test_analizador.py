import hashlib
import io
import zipfile

import pytest

from centinela.analizador import analizar_archivo, analizar_bytes, analizar_ruta


def hacer_zip(entradas: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for nombre, datos in entradas.items():
            z.writestr(nombre, datos)
    return buf.getvalue()


def profundidad_maxima(informe, nivel=0):
    return max([nivel] + [profundidad_maxima(h, nivel + 1) for h in informe.hijos])


def motivos(informe):
    return " ".join(h.motivo for h in informe.hallazgos)


@pytest.mark.parametrize("datos", [b"", b"x"])
def test_vacio_nota_0(datos):
    assert analizar_bytes("a.txt", datos).nota == 0


def test_exe_disfrazado_dentro_de_zip():
    informe = analizar_bytes("correo.zip", hacer_zip({"factura.pdf.exe": b"MZ" + b"\x00" * 100}))
    assert informe.nota >= 50
    assert informe.hijos[0].nombre == "factura.pdf.exe"
    assert informe.hijos[0].tipo == "exe"


def test_zip_anidado_respeta_profundidad():
    datos = hacer_zip({"fin.txt": b"hola"})
    for i in range(5):
        datos = hacer_zip({f"nivel{i}.zip": datos})
    informe = analizar_bytes("a.zip", datos)
    assert profundidad_maxima(informe) == 3
    assert "profund" in motivos(informe.hijos[0].hijos[0].hijos[0])


def test_bomba_zip():
    informe = analizar_bytes("a.zip", hacer_zip({f"{i}.txt": b"" for i in range(1001)}))
    assert 30 in [h.puntos for h in informe.hallazgos]
    assert informe.hijos == []


def test_zip_corrupto():
    informe = analizar_bytes("a.zip", b"PK\x03\x04basura")
    assert informe.tipo == "zip"
    assert "dañado" in motivos(informe)


def test_zip_con_contrasena():
    datos = bytearray(hacer_zip({"secreto.exe": b"MZ"}))
    central = datos.find(b"PK\x01\x02")
    datos[central + 8] |= 0x01  # marca la entrada como cifrada
    informe = analizar_bytes("a.zip", bytes(datos))
    assert 20 in [h.puntos for h in informe.hallazgos]
    assert informe.hijos == []


def test_ooxml_no_se_desglosa():
    datos = hacer_zip({"[Content_Types].xml": b"<x/>", "word/document.xml": b"<w/>"})
    informe = analizar_bytes("a.docx", datos)
    assert informe.tipo == "ooxml" and informe.hijos == []


def test_sha256_y_tamano():
    informe = analizar_bytes("a.txt", b"hola")
    assert informe.sha256 == hashlib.sha256(b"hola").hexdigest()
    assert informe.tamano == 4


def test_analizar_archivo(tmp_path):
    ruta = tmp_path / "foto.jpg"
    ruta.write_bytes(b"MZ" + b"\x00" * 100)
    informe = analizar_archivo(ruta)
    assert informe.nombre == str(ruta)
    assert informe.nota >= 50


def test_analizar_carpeta(tmp_path):
    (tmp_path / "a.txt").write_text("hola")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.txt").write_text("adios")
    assert len(analizar_ruta(tmp_path)) == 2


def test_ruta_inexistente(tmp_path):
    with pytest.raises(FileNotFoundError):
        analizar_ruta(tmp_path / "no-existe")


def test_bomba_anidada_comparte_presupuesto(monkeypatch):
    # Cada ZIP interior cabe en el límite, pero entre todos lo superan.
    import centinela.analizador as an
    monkeypatch.setattr(an, "MAX_DESCOMPRIMIDO", 5000)
    interiores = {f"parte{i}.zip": hacer_zip({"datos.txt": b"0" * 3000}) for i in range(4)}
    informe = analizar_bytes("a.zip", hacer_zip(interiores))
    todos = []
    def recoger(i):
        todos.extend(i.hallazgos)
        for h in i.hijos:
            recoger(h)
    recoger(informe)
    assert any("bomba" in h.motivo for h in todos)
    assert len(informe.hijos) < 4
