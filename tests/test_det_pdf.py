from centinela.detectores.pdf import analizar_pdf


def puntos(hallazgos):
    return sorted(h.puntos for h in hallazgos)


def test_pdf_javascript():
    assert puntos(analizar_pdf("a.pdf", b"%PDF-1.7 /OpenAction /JavaScript", "pdf")) == [15, 35]


def test_pdf_js_corto():
    assert puntos(analizar_pdf("a.pdf", b"%PDF-1.7 << /JS (app.alert(1)) >>", "pdf")) == [35]


def test_pdf_hex_ofuscado():
    assert puntos(analizar_pdf("a.pdf", b"%PDF-1.7 /J#61vaScript", "pdf")) == [35]


def test_pdf_launch_y_adjunto():
    assert puntos(analizar_pdf("a.pdf", b"%PDF-1.7 /Launch /EmbeddedFiles", "pdf")) == [20, 40]


def test_pdf_limpio():
    assert analizar_pdf("a.pdf", b"%PDF-1.7 /Type /Catalog /Pages 2 0 R", "pdf") == []


def test_no_pdf_se_ignora():
    assert analizar_pdf("a.txt", b"/JavaScript", "texto") == []
