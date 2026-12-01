# Centinela: diseño

## Para qué
Proyecto de aprendizaje y portfolio de ciberseguridad del usuario. Un analizador
**estático** de archivos (nunca ejecuta ni abre el archivo con su programa) que da
una nota de peligro 0–100 con motivos en lenguaje claro y aparta los peligrosos a
cuarentena.

## Objetivos
- Comando: `centinela analizar <archivo|carpeta>` → nota, nivel y motivos.
- Comando: `centinela vigilar [carpeta]` → vigila (por defecto Descargas) y mueve a
  cuarentena los archivos con nota alta.
- Comandos de cuarentena: listar y restaurar.
- Detecciones: tipo real vs extensión (magic bytes), doble extensión, carácter RLO,
  extensiones ejecutables/peligrosas, macros en Office (OLE y OOXML), PDF con
  JavaScript/acciones automáticas/adjuntos, entropía alta (empaquetado/cifrado),
  cadenas sospechosas (PowerShell, base64 largo, descargas, LOLBins), reglas YARA,
  ZIP analizado por dentro (con límites contra bombas zip), firma EICAR.
- Salida legible en español y salida `--json`.
- Tests con pytest, CI con bandit y pip-audit, README que explique cada detección.

## No objetivos (por ahora)
- Análisis dinámico / sandbox.
- Consultas online (VirusTotal): extra opcional futuro.
- Interfaz web: puede ir encima del mismo motor más adelante.

## Anti-objetivos
- Usar o subir malware real: solo EICAR y muestras fabricadas inofensivas.
- Borrar archivos del usuario: la cuarentena mueve y se puede restaurar.
- Ejecutar o abrir el contenido analizado.

## Enfoques considerados
- **A. Comando + vigilante de Descargas** (elegido): lo más parecido a un antivirus
  real y lo que más se aprende.
- B. Web de arrastrar archivo: vistosa, pero el esfuerzo se va en la web.
- C. Solo comando: no filtra nada.

## Decisiones del constructor (mías)
- Python ≥ 3.11, paquete `centinela/` con un módulo por detector; cada detector
  devuelve hallazgos `(puntos, motivo)`; la nota es la suma con tope en 100.
- Niveles: 0–19 limpio, 20–49 sospechoso, 50–79 peligroso, 80–100 muy peligroso.
  Cuarentena por defecto desde 50.
- Librerías: `oletools` (macros), `yara-x` (reglas; `yara-python` no compila en
  Python 3.14/Windows), `watchdog` (vigilante).
- Repositorio: https://github.com/Rdroman88/Centinela
  PDF y magic bytes con código propio para no depender de más paquetes.
- Cuarentena en `~/.centinela/cuarentena`, con un índice JSON para restaurar; los
  archivos en cuarentena pierden la extensión para que no se abran con doble clic.
- Licencia MIT.
