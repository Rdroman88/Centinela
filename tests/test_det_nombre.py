from centinela.detectores.nombre import analizar_nombre


def puntos(hallazgos):
    return [h.puntos for h in hallazgos]


def test_rlo():
    # "factura<RLO>fdp.exe" se ve como "facturaexe.pdf" en el explorador
    assert 50 in puntos(analizar_nombre("factura" + chr(0x202E) + "fdp.exe", b"MZ", "exe"))


def test_doble_extension():
    assert 40 in puntos(analizar_nombre("factura.pdf.exe", b"MZ", "exe"))


def test_extension_ejecutable():
    assert puntos(analizar_nombre("setup.exe", b"MZ", "exe")) == [15]


def test_exe_disfrazado():
    assert 50 in puntos(analizar_nombre("foto.jpg", b"MZ", "exe"))


def test_extension_no_casa_con_tipo():
    assert puntos(analizar_nombre("informe.pdf", b"PK", "zip")) == [15]


def test_nombre_normal():
    assert analizar_nombre("informe.pdf", b"%PDF-", "pdf") == []


def test_sin_extension():
    assert analizar_nombre("LEEME", b"hola", "texto") == []
