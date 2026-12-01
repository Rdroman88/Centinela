import io
import zipfile

from centinela.detectores.office import analizar_office, puntuar_vba


def puntos(hallazgos):
    return [h.puntos for h in hallazgos]


def ooxml(entradas: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", b"<Types/>")
        for nombre, datos in entradas.items():
            z.writestr(nombre, datos)
    return buf.getvalue()


def test_vba_autoexec_y_sospechoso():
    p = puntos(puntuar_vba('Sub AutoOpen()\n Shell "cmd /c calc"\nEnd Sub'))
    assert 25 in p and 20 in p


def test_vba_ioc_cuenta_una_vez():
    codigo = 'x = "http://a.example.com/1.exe"\ny = "http://b.example.com/2.exe"'
    assert puntos(puntuar_vba(codigo)).count(10) == 1


def test_vba_inofensivo():
    assert 25 not in puntos(puntuar_vba("Sub Hola()\nMsgBox 1\nEnd Sub"))


def test_ooxml_con_macros():
    datos = ooxml({"word/vbaProject.bin": b"\x00" * 16})
    assert 30 in puntos(analizar_office("a.docm", datos, "ooxml"))


def test_ooxml_sin_macros():
    assert analizar_office("a.docx", ooxml({"word/document.xml": b"<w/>"}), "ooxml") == []


def test_ole_corrupto_no_revienta():
    datos = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 100
    assert sum(puntos(analizar_office("a.doc", datos, "ole"))) == 0


def test_otros_tipos_se_ignoran():
    assert analizar_office("a.txt", b"Sub AutoOpen()", "texto") == []
