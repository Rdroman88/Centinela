from centinela.detectores.pdf import analizar_pdf


def puntos(hallazgos):
    return sorted(h.puntos for h in hallazgos)


def test_pdf_javascript():
    assert puntos(analizar_pdf("a.pdf", b"%PDF-1.7 /OpenAction /JavaScript", "pdf")) == [15, 15, 25]


def test_pdf_js_corto():
    assert puntos(analizar_pdf("a.pdf", b"%PDF-1.7 << /JS (app.alert(1)) >>", "pdf")) == [25]


def test_pdf_hex_ofuscado():
    assert puntos(analizar_pdf("a.pdf", b"%PDF-1.7 /J#61vaScript", "pdf")) == [25]


def test_pdf_launch_y_adjunto():
    assert puntos(analizar_pdf("a.pdf", b"%PDF-1.7 /Launch /EmbeddedFiles", "pdf")) == [20, 40]


def test_pdf_limpio():
    assert analizar_pdf("a.pdf", b"%PDF-1.7 /Type /Catalog /Pages 2 0 R", "pdf") == []


def test_no_pdf_se_ignora():
    assert analizar_pdf("a.txt", b"/JavaScript", "texto") == []


def test_formulario_normal_no_va_a_cuarentena():
    datos = b"%PDF-1.7 /AcroForm << /AA << /F << /JS (AFNumber_Format(2)) >> >> >>"
    assert sum(puntos(analizar_pdf("modelo100.pdf", datos, "pdf"))) < 50


def test_javascript_al_abrir_es_peligroso():
    datos = b"%PDF-1.7 /OpenAction << /S /JavaScript /JS (this.exportDataObject()) >>"
    assert sum(puntos(analizar_pdf("a.pdf", datos, "pdf"))) >= 50
