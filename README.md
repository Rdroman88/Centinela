# Centinela

**Analizador estático de archivos sospechosos.** Mira un archivo sin abrirlo ni ejecutarlo, le pone una **nota de peligro de 0 a 100** y explica en lenguaje claro por qué. Puede vigilar tu carpeta de Descargas y apartar a una cuarentena lo peligroso en cuanto llega.

```
$ centinela analizar vacaciones.jpg
vacaciones.jpg — 50/100 (peligroso)
  +50  Dice ser un .jpg pero por dentro es un programa (exe).

$ centinela analizar correo.zip
correo.zip — 55/100 (peligroso)
  factura.pdf.exe — 55/100 (peligroso)
    +40  Doble extensión: parece un .pdf pero en realidad es un .exe.
    +15  La extensión .exe ejecuta código al abrirse.
  leeme.txt — 0/100 (limpio)
```

> Proyecto de aprendizaje de ciberseguridad. **No sustituye a un antivirus**: es una segunda opinión que explica el porqué.

## Instalación

```bash
git clone https://github.com/Rdroman88/Centinela.git
cd Centinela
pip install .
```

Necesita Python 3.11 o superior.

## Uso

```bash
centinela analizar archivo.pdf carpeta/      # nota y motivos
centinela analizar --json archivo.pdf        # salida para otros programas
centinela analizar --cuarentena Descargas/   # y aparta lo peligroso
centinela vigilar                            # vigila ~/Downloads en tiempo real
centinela vigilar C:\otra\carpeta --umbral 30
centinela cuarentena listar
centinela cuarentena restaurar <id>
```

`analizar` termina con código **0** si todo está por debajo del umbral, **2** si algún archivo lo supera y **1** si hubo un error. Eso permite usarlo en scripts.

## Niveles

| Nota   | Nivel         |
|--------|---------------|
| 0–19   | limpio        |
| 20–49  | sospechoso    |
| 50–79  | peligroso     |
| 80–100 | muy peligroso |

El umbral de cuarentena por defecto es 50. La nota de un ZIP es la suma de lo que se ve en el propio ZIP más la del peor archivo que contiene, con un máximo de 100.

## Qué detecta y por qué

| Detección | Puntos | Por qué es peligroso |
|---|---|---|
| **Programa disfrazado**: un `.jpg`, `.pdf`, etc. que por dentro es un ejecutable (se mira el tipo real por sus primeros bytes, no por la extensión) | 50 | Es el engaño número uno en adjuntos de correo. |
| **Carácter RLO** en el nombre | 50 | Da la vuelta al texto: `factura[RLO]fdp.exe` se ve como `facturaexe.pdf`. |
| **Doble extensión** (`factura.pdf.exe`) | 40 | Windows oculta la última extensión por defecto. |
| **Extensión que ejecuta código** (`.exe .scr .js .vbs .hta .ps1 .lnk .iso`…) | 15 | Abrirlo es ejecutarlo. |
| **Extensión que no coincide con el contenido** | 15 | Disfraz menor, por ejemplo un ZIP llamado `.pdf`. |
| **Archivo de prueba EICAR** | 100 | El "virus de mentira" estándar para probar antivirus. |
| **Entropía alta** en un programa | 20 | El contenido parece aleatorio: suele estar empaquetado para esconder lo que hace. |
| **Entropía alta** en texto o datos sin formato conocido | 15 | Puede estar cifrado u ofuscado. |
| **PowerShell con comando codificado** (`-enc`) | 30 | Se codifica para que nadie pueda leer qué hace. |
| **Descarga desde el archivo** (`DownloadString`, `URLDownloadToFile`…) | 25 | Es la puerta de entrada al malware de verdad. |
| **certutil / bitsadmin** para descargar | 25 | Herramientas legítimas de Windows usadas para colarse ("LOLBins"). |
| **mshta, regsvr32, rundll32, WScript.Shell** | 15 | Programas de Windows que el malware aprovecha para ejecutar código. |
| **Bloque base64 largo** | 10 | Una forma típica de esconder código. |
| **Macros en Office** | 30 | Código que puede ejecutarse al abrir el documento. |
| …que **se ejecutan solas** (`AutoOpen`, `Document_Open`…) | +25 | No hace falta ni pulsar un botón. |
| …con **funciones peligrosas** (`Shell`, `CreateObject`…) | +20 | Pueden lanzar programas. |
| …con **direcciones o ejecutables** dentro | +10 | Indicios de descarga. |
| **PDF con JavaScript** (incluso ofuscado como `/J#61vaScript`) | 25 | Puede ejecutar código; los formularios lo usan, por eso no basta solo. |
| **PDF que hace algo al abrirse** (`/OpenAction`) | 15 | Actúa sin que hagas nada. |
| …y **lo que hace es ejecutar JavaScript** | +15 | El patrón clásico de PDF malicioso. |
| **PDF con acciones automáticas** (`/AA`) | 5 | Muy habitual en formularios legítimos (Hacienda, bancos). |
| **PDF que lanza programas** (`/Launch`) | 40 | Intenta ejecutar otra cosa. |
| **PDF con archivos adjuntos escondidos** | 20 | Puede llevar un ejecutable dentro. |
| **ZIP con contraseña** | 20 | Así los antivirus no pueden mirar dentro. |
| **Bomba zip** (más de 1000 archivos o más de 100 MiB descomprimido) | 30 | Se diseña para colgar a quien lo abre. No se descomprime. |
| **ZIP anidado** a más de 3 niveles | 10 | Truco para esquivar análisis. |
| **Reglas YARA** (ver abajo) | según regla | Combinaciones típicas del malware real. |

### Reglas YARA

YARA es el lenguaje que usan los analistas de malware para describir patrones. Centinela usa [YARA-X](https://virustotal.github.io/yara-x/), el motor moderno de VirusTotal. Las reglas están en `centinela/reglas/`:

- `script_descarga_ejecuta`: descarga algo y lo ejecuta (30).
- `lnk_con_powershell`: un acceso directo que lanza PowerShell o la consola (40).
- `hta_con_script`: una aplicación HTA con scripts (30).
- `office_dde`: un truco DDE para ejecutar comandos sin macros (35).

Para añadir una regla, crea un `.yar` en esa carpeta. Cada regla necesita `puntos` y `descripcion` en su `meta`:

```yara
rule mi_regla
{
    meta:
        puntos = 25
        descripcion = "Explicación para el usuario."
    strings:
        $a = "algo sospechoso" nocase
    condition:
        $a
}
```

## Cuarentena

Los archivos apartados se **mueven, nunca se borran**, a `~/.centinela/cuarentena`, sin extensión para que nadie los abra con doble clic. Un índice (`indice.json`) guarda de dónde venían, su nota y su huella SHA-256. `restaurar` no sobrescribe nunca: si ya hay un archivo con ese nombre, avisa. Un cerrojo evita que el vigilante y `analizar --cuarentena` se pisen el índice si funcionan a la vez, y lo que ya está en cuarentena nunca se vuelve a meter.

## Limitaciones

- **Es análisis estático.** Busca indicios, no ve lo que el archivo hace al ejecutarse. Un atacante que conozca las reglas puede esquivarlas.
- **No mira dentro de RAR, 7z ni gzip**, solo de ZIP.
- **Los archivos de más de 200 MiB** se analizan solo en sus primeros 200 MiB.
- **El código de Centinela salta con sus propias reglas** (`contenido.py`, `centinela.yar` y los tests), porque lleva escritos los patrones que busca. A las bases de firmas de los antivirus les pasa lo mismo.

## Seguridad del propio proyecto

- Nunca ejecuta ni abre con su programa lo que analiza: solo lee bytes.
- El repositorio no contiene malware real. La cadena EICAR se construye por trozos en memoria y los tests fabrican muestras inofensivas.
- Hay límites de tamaño, de número de archivos y de profundidad para que un archivo malicioso no pueda colgar el análisis.

## Desarrollo

```bash
python -m venv .venv
.venv\Scripts\activate          # en Linux/Mac: source .venv/bin/activate
pip install -e .[dev]
pytest                          # tests
bandit -r centinela -ll         # análisis de seguridad del código
pip-audit --skip-editable       # vulnerabilidades en dependencias
```

GitHub Actions ejecuta todo esto en cada `push`, con Python 3.11, 3.12 y 3.13.

## Licencia

MIT
