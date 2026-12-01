import io
import zipfile

import pytest

from centinela.tipos import detectar_tipo


def zip_en_memoria(entradas: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for nombre, datos in entradas.items():
            z.writestr(nombre, datos)
    return buf.getvalue()


@pytest.mark.parametrize("datos,tipo", [
    (b"MZ\x90\x00" + b"\x00" * 60, "exe"),
    (b"\x7fELF\x02\x01", "elf"),
    (b"%PDF-1.7\n", "pdf"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 8, "ole"),
    (b"Rar!\x1a\x07\x00", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b\x08", "gzip"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff\xe0", "jpeg"),
    (b"GIF89a", "gif"),
    (bytes.fromhex("4c0000000114020000000000c000000000000046"), "lnk"),
    ("hola ñ".encode(), "texto"),
    (b"", "desconocido"),
    (b"\x00\x01\x02\x03", "desconocido"),
])
def test_tipos(datos, tipo):
    assert detectar_tipo(datos) == tipo


def test_zip():
    assert detectar_tipo(zip_en_memoria({"a.txt": b"hola"})) == "zip"


def test_ooxml():
    assert detectar_tipo(zip_en_memoria({"[Content_Types].xml": b"<x/>"})) == "ooxml"
