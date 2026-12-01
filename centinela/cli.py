"""Línea de comandos de Centinela."""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from pathlib import Path

from centinela.cuarentena import CARPETA_POR_DEFECTO, Cuarentena, ErrorCuarentena
from centinela.modelo import Informe

UMBRAL_POR_DEFECTO = 50


def formatear(informe: Informe, sangria: int = 0) -> list[str]:
    pre = "  " * sangria
    lineas = [f"{pre}{informe.nombre} — {informe.nota}/100 ({informe.nivel})"]
    for h in sorted(informe.hallazgos, key=lambda h: -h.puntos):
        lineas.append(f"{pre}  +{h.puntos:<3} {h.motivo}")
    for hijo in informe.hijos:
        lineas += formatear(hijo, sangria + 1)
    return lineas


def _analizar(args: argparse.Namespace, cuarentena: Cuarentena) -> int:
    from centinela import analizador

    hubo_error = False
    hubo_peligro = False
    resultados = []
    for ruta in args.rutas:
        try:
            informes = analizador.analizar_ruta(Path(ruta))
        except FileNotFoundError as e:
            print(f"Error: {e}", file=sys.stderr)
            hubo_error = True
            continue
        except OSError as e:  # bloqueado por otro programa, sin permisos...
            print(f"Error: no se ha podido leer {ruta}: {e.strerror or e}", file=sys.stderr)
            hubo_error = True
            continue
        for informe in informes:
            datos = informe.a_dict()
            if informe.nota >= args.umbral:
                hubo_peligro = True
                if args.cuarentena and not cuarentena.contiene(Path(informe.nombre)):
                    try:
                        datos["cuarentena_id"] = cuarentena.meter(Path(informe.nombre), informe)
                    except (OSError, ErrorCuarentena) as e:
                        print(f"Error: no se ha podido poner en cuarentena {informe.nombre}: {e}",
                              file=sys.stderr)
                        hubo_error = True
            resultados.append(datos)
            if not args.json:
                print("\n".join(formatear(informe)))
                if "cuarentena_id" in datos:
                    print(f"  >> Movido a cuarentena (id {datos['cuarentena_id']})")
                print()
    if args.json:
        print(json.dumps(resultados, ensure_ascii=False, indent=2))
    return 1 if hubo_error else 2 if hubo_peligro else 0


def _vigilar(args: argparse.Namespace, cuarentena: Cuarentena) -> int:
    from centinela.vigilante import vigilar

    carpeta = Path(args.carpeta)
    if not carpeta.is_dir():
        print(f"Error: no existe la carpeta {carpeta}", file=sys.stderr)
        return 1

    def avisar(ruta: Path, informe: Informe) -> None:
        print("\n".join(formatear(informe)))
        if informe.nota >= args.umbral:
            print("  >> PELIGRO: movido a cuarentena")
        print(flush=True)

    def avisar_error(mensaje: str) -> None:
        print(f"Error: {mensaje}", file=sys.stderr, flush=True)

    print(f"Vigilando {carpeta} (umbral {args.umbral}). Ctrl+C para salir.", flush=True)
    vigilar(carpeta, cuarentena, args.umbral, avisar, avisar_error)
    return 0


def _cuarentena(args: argparse.Namespace, cuarentena: Cuarentena) -> int:
    if args.orden == "listar":
        try:
            entradas = cuarentena.listar()
        except ErrorCuarentena as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        if not entradas:
            print("La cuarentena está vacía.")
        for e in entradas:
            print(f"{e['id']}  {e['nota']:>3}/100  {e['nivel']:<13}  {e['fecha_iso']}  {e['ruta_original']}")
        return 0
    try:
        print(f"Restaurado: {cuarentena.restaurar(args.id)}")
    except ErrorCuarentena as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    return 0


def crear_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="centinela",
        description="Analiza archivos sin abrirlos y puntúa de 0 a 100 cómo de peligrosos son.",
    )
    parser.add_argument("--carpeta-cuarentena", default=str(CARPETA_POR_DEFECTO),
                        help="dónde se guardan los archivos apartados")
    sub = parser.add_subparsers(dest="comando", required=True)

    p = sub.add_parser("analizar", help="analiza archivos o carpetas")
    p.add_argument("rutas", nargs="+")
    p.add_argument("--json", action="store_true", help="salida en JSON")
    p.add_argument("--cuarentena", action="store_true",
                   help="mueve a cuarentena los que lleguen al umbral")
    p.add_argument("--umbral", type=int, default=UMBRAL_POR_DEFECTO)

    p = sub.add_parser("vigilar", help="vigila una carpeta y aparta lo peligroso")
    p.add_argument("carpeta", nargs="?", default=str(Path.home() / "Downloads"))
    p.add_argument("--umbral", type=int, default=UMBRAL_POR_DEFECTO)

    p = sub.add_parser("cuarentena", help="gestiona la cuarentena")
    orden = p.add_subparsers(dest="orden", required=True)
    orden.add_parser("listar", help="muestra lo que hay en cuarentena")
    r = orden.add_parser("restaurar", help="devuelve un archivo a su sitio")
    r.add_argument("id")
    return parser


def main(argv: list[str] | None = None) -> int:
    warnings.filterwarnings("ignore", category=DeprecationWarning)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    args = crear_parser().parse_args(argv)
    cuarentena = Cuarentena(Path(args.carpeta_cuarentena))
    acciones = {"analizar": _analizar, "vigilar": _vigilar, "cuarentena": _cuarentena}
    return acciones[args.comando](args, cuarentena)


if __name__ == "__main__":
    sys.exit(main())
