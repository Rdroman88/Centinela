# Centinela Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Analizador estático de archivos que puntúa 0–100 su peligrosidad con motivos en español, con vigilante de carpeta y cuarentena restaurable.

**Architecture:** Paquete `centinela/`. Cada detector es una función pura `(nombre, datos, tipo) -> list[Hallazgo]`; `analizador.py` detecta el tipo real, ejecuta todos los detectores y entra en los ZIP de forma recursiva con límites. `cuarentena.py`, `vigilante.py` y `cli.py` se apoyan en `analizar_archivo`.

**Tech Stack:** Python ≥ 3.11, oletools, yara-x, watchdog, pytest; CI con bandit y pip-audit.

**Spec:** `docs/superpowers/specs/2026-12-01-centinela-design.md`

## Global Constraints

- Nunca ejecutar ni abrir el archivo analizado con su programa; solo leer bytes.
- Nunca incluir malware real en el repo. La cadena EICAR se construye por trozos en tiempo de ejecución y se analiza en memoria (Defender borra el archivo si se escribe a disco).
- La cuarentena mueve, nunca borra; todo es restaurable.
- Todos los textos al usuario en español.
- Niveles: 0–19 `limpio`, 20–49 `sospechoso`, 50–79 `peligroso`, 80–100 `muy peligroso`. Umbral de cuarentena por defecto: 50.
- Cuarentena por defecto en `~/.centinela/cuarentena`, índice `indice.json`.

## Review Focus

1. Archivos vacíos o de 1 byte: nota 0, sin excepciones → test en Task 5.
2. ZIP corrupto o con contraseña: no revienta; contraseña suma puntos → tests en Task 5.
3. Bomba zip (muchas entradas o tamaño descomprimido enorme): se detiene y avisa sin descomprimir → test en Task 5.
4. Descargas a medio bajar (`.crdownload`, `.part`, `.tmp`) en el vigilante: se ignoran → test en Task 7.
5. Restaurar cuando ya existe un archivo en la ruta original: se niega, no sobrescribe → test en Task 6.

---

### Task 1: Proyecto, modelo y tipo real

**Files:**
- Create: `pyproject.toml`, `.gitignore`, `centinela/__init__.py`, `centinela/modelo.py`, `centinela/tipos.py`
- Test: `tests/test_modelo.py`, `tests/test_tipos.py`

**Interfaces:**
- Produces:
  - `@dataclass Hallazgo(puntos: int, motivo: str, detector: str)`
  - `@dataclass Informe(nombre: str, tipo: str, sha256: str, tamano: int, hallazgos: list[Hallazgo], hijos: list[Informe])` con `nota -> int` = `min(100, sum(h.puntos) + max(hijo.nota, default=0))` y `nivel -> str`; `a_dict() -> dict` para JSON (incluye nota, nivel e hijos)
  - `nivel(nota: int) -> str`
  - `detectar_tipo(datos: bytes) -> str`, uno de: `exe` (MZ), `elf`, `pdf`, `ole` (D0CF11E0A1B11AE1), `ooxml` (zip con `[Content_Types].xml`), `zip`, `rar`, `7z`, `gzip`, `png`, `jpeg`, `gif`, `lnk` (4C000000 0114020000000000C000000000000046), `texto` (decodifica UTF-8 sin bytes nulos en los primeros 4 KiB), `desconocido`
- pyproject: entry point `centinela = "centinela.cli:main"`; dependencias `oletools`, `yara-x`, `watchdog`; extra `dev` con `pytest`, `bandit`, `pip-audit`; incluir `centinela/reglas/*.yar` como package data.

- [ ] **Step 1: Tests** — `test_nota_suma_y_tope` (hallazgos 60+60 → 100), `test_nota_incluye_peor_hijo` (propio 10, hijos 30 y 70 → 80), `test_niveles` (0,19→limpio; 20,49→sospechoso; 50,79→peligroso; 80,100→muy peligroso); `test_tipos` parametrizado con los magic bytes de cada tipo, un zip en memoria con `[Content_Types].xml` → `ooxml`, `b""` → `desconocido`, `"hola ñ".encode()` → `texto`.
- [ ] **Step 2:** `pytest -q` → FAIL (módulos no existen).
- [ ] **Step 3:** Implementar `modelo.py` y `tipos.py`.
- [ ] **Step 4:** `pytest -q` → PASS.
- [ ] **Step 5:** `git init -b main`, commit `feat: modelo de informe y detección de tipo real`.

### Task 2: Detectores de nombre y contenido

**Files:**
- Create: `centinela/detectores/__init__.py`, `centinela/detectores/nombre.py`, `centinela/detectores/contenido.py`
- Test: `tests/test_det_nombre.py`, `tests/test_det_contenido.py`

**Interfaces:**
- Consumes: `Hallazgo`.
- Produces: `analizar_nombre(nombre, datos, tipo) -> list[Hallazgo]`, `analizar_contenido(nombre, datos, tipo) -> list[Hallazgo]`, `entropia(datos: bytes) -> float` (Shannon, bits/byte, 0–8). Todos los detectores tienen la firma `(nombre: str, datos: bytes, tipo: str) -> list[Hallazgo]`.

Puntos (fijados aquí):
- Nombre: carácter RLO `U+202E` 50; doble extensión con la última ejecutable (`factura.pdf.exe`) 40; extensión ejecutable (`.exe .scr .com .pif .bat .cmd .js .jse .vbs .vbe .wsf .hta .ps1 .lnk .jar .msi .iso`) 15; tipo real `exe`/`elf`/`lnk` con extensión no ejecutable 50; extensión de documento/imagen que no casa con el tipo real (otros casos) 15.
- Contenido: EICAR 100; entropía > 7.2 en `exe` de ≥ 1 KiB 20 (empaquetado); en tipos no comprimidos (`texto`, `desconocido`, `ole`) de ≥ 1 KiB 15 (posible contenido cifrado u ofuscado); patrones (sin distinguir mayúsculas): `powershell` con `-enc`/`-encodedcommand` 30, `downloadstring|invoke-webrequest|downloadfile|urldownloadtofile` 25, `certutil.*-urlcache|bitsadmin` 25, `mshta|regsvr32|rundll32|wscript.shell` 15, bloque base64 ≥ 200 caracteres 10. Tope del detector de cadenas: 50.

- [ ] **Step 1: Tests** — `test_rlo`, `test_doble_extension` (`factura.pdf.exe` → incluye 40), `test_exe_disfrazado` (`foto.jpg` con tipo `exe` → 50), `test_nombre_normal` (`informe.pdf`, tipo `pdf` → []); `test_eicar` (cadena construida por trozos, analizada en memoria → 100), `test_entropia_limites` (`b"a"*1000` → 0.0; `bytes(range(256))*8` → 8.0), `test_exe_empaquetado` (`os.urandom(4096)`, tipo `exe` → incluye 20), `test_zip_alta_entropia_no_puntua`, `test_powershell_codificado` (`b"powershell -enc SQBFAFgA"` → incluye 30), `test_tope_cadenas` (texto con todos los patrones → suma de cadenas ≤ 50), `test_texto_limpio` → [].
- [ ] **Step 2:** `pytest -q` → FAIL.
- [ ] **Step 3:** Implementar ambos módulos.
- [ ] **Step 4:** `pytest -q` → PASS.
- [ ] **Step 5:** Commit `feat: detectores de nombre y contenido`.

### Task 3: Detectores de Office y PDF

**Files:**
- Create: `centinela/detectores/office.py`, `centinela/detectores/pdf.py`
- Test: `tests/test_det_office.py`, `tests/test_det_pdf.py`

**Interfaces:**
- Produces: `analizar_office(nombre, datos, tipo) -> list[Hallazgo]` (solo actúa en `ole`/`ooxml`), `puntuar_vba(codigo: str) -> list[Hallazgo]`, `analizar_pdf(nombre, datos, tipo) -> list[Hallazgo]` (solo en `pdf`).

Puntos: macros presentes 30 (en `ooxml`: entrada `vbaProject.bin`; en `ole`: `olevba.VBA_Parser(nombre, data=datos).detect_vba_macros()`); `puntuar_vba` sobre `olevba.VBA_Scanner(codigo).scan()`: tipo `AutoExec` 25 (una vez), `Suspicious` 20 (una vez), `IOC` 10 (una vez). Errores de oletools → hallazgo de 0 puntos "no se pudo analizar las macros", nunca excepción. PDF (buscar en bytes, también la forma con nombres hex como `/J#61vaScript`, normalizando `#xx`): `/JavaScript` o `/JS` 35, `/OpenAction` o `/AA` 15, `/Launch` 40, `/EmbeddedFile` 20.

- [ ] **Step 1: Tests** — `test_vba_autoexec_y_sospechoso` (`"Sub AutoOpen()\n Shell \"cmd /c calc\"\nEnd Sub"` → incluye 25 y 20), `test_vba_inofensivo` (`"Sub Hola()\nMsgBox 1\nEnd Sub"` → sin AutoExec), `test_ooxml_con_macros` (zip en memoria con `[Content_Types].xml` y `word/vbaProject.bin` → incluye 30), `test_ooxml_sin_macros` → [], `test_ole_corrupto_no_revienta` (`b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00"*100`); `test_pdf_javascript` (`b"%PDF-1.7 /OpenAction /JavaScript"` → 35+15), `test_pdf_hex_ofuscado` (`/J#61vaScript` → 35), `test_pdf_limpio` → [].
- [ ] **Step 2:** `pytest -q` → FAIL.
- [ ] **Step 3:** Implementar.
- [ ] **Step 4:** `pytest -q` → PASS.
- [ ] **Step 5:** Commit `feat: detectores de macros de Office y PDF`.

### Task 4: Reglas YARA

**Files:**
- Create: `centinela/detectores/yara_reglas.py`, `centinela/reglas/centinela.yar`
- Test: `tests/test_det_yara.py`

**Interfaces:**
- Produces: `analizar_yara(nombre, datos, tipo) -> list[Hallazgo]`; cada regla lleva `meta: puntos = <int>` y `descripcion = "<español>"`; el hallazgo usa esos valores. Reglas compiladas una vez (caché a nivel de módulo) desde todos los `.yar` de `centinela/reglas/`.
- Reglas iniciales: `script_descarga_ejecuta` (descarga + ejecución en el mismo script, 30), `lnk_con_powershell` (LNK que llama a powershell/cmd, 40), `hta_con_script` (`<hta:application` + `<script`, 30), `office_dde` (`DDEAUTO` o `DDE "`, 35).

- [ ] **Step 1: Tests** — `test_regla_hta` (`b'<hta:application><script>x</script>'` → hallazgo de 30 con la descripción de la regla), `test_sin_coincidencias` (`b"hola"` → []), `test_todas_las_reglas_tienen_meta` (cada regla compilada expone `puntos` int y `descripcion`).
- [ ] **Step 2:** `pytest -q` → FAIL.
- [ ] **Step 3:** Implementar.
- [ ] **Step 4:** `pytest -q` → PASS.
- [ ] **Step 5:** Commit `feat: reglas YARA`.

### Task 5: Analizador y ZIP

**Files:**
- Create: `centinela/analizador.py`
- Test: `tests/test_analizador.py`

**Interfaces:**
- Consumes: todos los detectores, `detectar_tipo`, `Informe`.
- Produces: `analizar_bytes(nombre: str, datos: bytes, profundidad: int = 0) -> Informe`, `analizar_archivo(ruta: Path) -> Informe`, `analizar_ruta(ruta: Path) -> list[Informe]` (carpeta → recursivo, archivo → uno).

ZIP (`zip` y `ooxml`; en `ooxml` solo se aplican los detectores, sin hijos): profundidad máxima 3; más de 1000 entradas o suma de `file_size` > 100 MiB → hallazgo 30 "posible bomba zip" y no se descomprime nada; entrada cifrada (`flag_bits & 0x1`) → 20 "ZIP con contraseña: técnica habitual para esquivar antivirus" y esa entrada no se lee; `BadZipFile` → hallazgo de 0 puntos "ZIP dañado"; cada entrada se lee con tope de 25 MiB.

- [ ] **Step 1: Tests** — `test_vacio_nota_0` (`b""` y `b"x"`), `test_exe_disfrazado_dentro_de_zip` (zip con `factura.pdf.exe` = `b"MZ"+...` → nota ≥ 50 y el hijo aparece en `hijos`), `test_zip_anidado_respeta_profundidad` (5 niveles → no hay hijos más allá del nivel 3), `test_bomba_zip` (1001 entradas vacías → incluye 30 y `hijos == []`), `test_zip_corrupto` (`b"PK\x03\x04basura"` sin excepción), `test_zip_con_contrasena` (cabecera ajustada a mano con `flag_bits |= 1` → incluye 20), `test_analizar_carpeta` (tmp_path con 2 archivos → 2 informes), `test_sha256`.
- [ ] **Step 2:** `pytest -q` → FAIL.
- [ ] **Step 3:** Implementar.
- [ ] **Step 4:** `pytest -q` → PASS.
- [ ] **Step 5:** Commit `feat: analizador con ZIP recursivo y límites`.

### Task 6: Cuarentena

**Files:**
- Create: `centinela/cuarentena.py`
- Test: `tests/test_cuarentena.py`

**Interfaces:**
- Produces: `class Cuarentena(carpeta: Path = Path.home() / ".centinela" / "cuarentena")` con `meter(ruta: Path, informe: Informe) -> str` (id = uuid4 hex; mueve a `<carpeta>/<id>` sin extensión; guarda en `indice.json` `{id, ruta_original, nota, nivel, sha256, fecha_iso}`), `listar() -> list[dict]`, `restaurar(id: str) -> Path` (lanza `ErrorCuarentena` si el id no existe o si la ruta original ya existe).

- [ ] **Step 1: Tests** — `test_meter_y_restaurar` (contenido idéntico tras restaurar, índice vacío), `test_archivo_en_cuarentena_sin_extension`, `test_listar`, `test_restaurar_no_sobrescribe`, `test_id_desconocido`, `test_indice_persiste` (una segunda instancia sobre la misma carpeta ve las entradas).
- [ ] **Step 2:** `pytest -q` → FAIL.
- [ ] **Step 3:** Implementar (`shutil.move`; índice escrito de forma atómica con `os.replace`).
- [ ] **Step 4:** `pytest -q` → PASS.
- [ ] **Step 5:** Commit `feat: cuarentena restaurable`.

### Task 7: CLI y vigilante

**Files:**
- Create: `centinela/cli.py`, `centinela/__main__.py`, `centinela/vigilante.py`
- Test: `tests/test_cli.py`, `tests/test_vigilante.py`

**Interfaces:**
- Consumes: `analizar_ruta`, `analizar_archivo`, `Cuarentena`.
- Produces:
  - `procesar(ruta: Path, cuarentena: Cuarentena, umbral: int = 50) -> Informe | None` (None si se ignora: extensiones `.crdownload .part .tmp .download`, o el archivo ya no existe; espera a que el tamaño no cambie durante 1 s, máximo 30 s)
  - `vigilar(carpeta: Path, cuarentena: Cuarentena, umbral: int = 50) -> None` (watchdog, eventos de creado y movido; Ctrl+C para salir)
  - `main(argv: list[str] | None = None) -> int`
- Comandos: `centinela analizar RUTA... [--json] [--cuarentena] [--umbral N]` (código de salida 0 si todo < umbral, 2 si alguno ≥ umbral, 1 si hay error); `centinela vigilar [CARPETA] [--umbral N]` (por defecto `~/Downloads`); `centinela cuarentena listar`; `centinela cuarentena restaurar ID`. `--carpeta-cuarentena` global para tests.
- Salida legible por archivo: `nombre — NOTA/100 (nivel)` y debajo cada motivo con sus puntos, ordenados de más a menos; hijos con sangría.

- [ ] **Step 1: Tests** — `test_procesar_mueve_peligroso` (archivo `foto.jpg` con contenido `MZ`+datos → en cuarentena), `test_procesar_deja_limpio`, `test_ignora_descarga_parcial` (`x.crdownload` → None y el archivo sigue en su sitio), `test_cli_analizar_codigo_salida` (limpio → 0, peligroso → 2), `test_cli_json` (salida parseable con `nota` y `nivel`), `test_cli_cuarentena_listar_y_restaurar`, `test_cli_ruta_inexistente` → 1.
- [ ] **Step 2:** `pytest -q` → FAIL.
- [ ] **Step 3:** Implementar.
- [ ] **Step 4:** `pytest -q` → PASS; prueba manual: `python -m centinela analizar .` sobre el propio repo.
- [ ] **Step 5:** Commit `feat: línea de comandos y vigilante de carpeta`.

### Task 8: README, CI y publicación

**Files:**
- Create: `README.md`, `LICENSE` (MIT, "Rodrigo", 2026), `.github/workflows/ci.yml`

- [ ] **Step 1:** CI: Python 3.11/3.12/3.13 en ubuntu; `pip install -e .[dev]`; `pytest -v`; `bandit -r centinela -ll`; `pip-audit`.
- [ ] **Step 2:** README: qué es, instalación, los 4 comandos con ejemplo de salida, tabla de cada detección con sus puntos y por qué es peligrosa, niveles, limitaciones (estático, se puede esquivar, no sustituye a un antivirus), cómo añadir reglas YARA.
- [ ] **Step 3:** `bandit -r centinela -ll` y `pip-audit` en local → sin hallazgos.
- [ ] **Step 4:** Commit, `git remote add origin https://github.com/Rdroman88/Centinela.git`, revisar el contenido remoto antes de subir y `git push -u origin main`.
