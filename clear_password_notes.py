#!/usr/bin/env python3
"""Borra contraseñas guardadas en el archivo de notas."""

from __future__ import annotations

import argparse
from pathlib import Path


DEFAULT_NOTES_FILE = "notas_contrasenas.txt"


def parse_args() -> argparse.Namespace:
    """Configura opciones de limpieza de notas."""
    parser = argparse.ArgumentParser(
        description="Borra el contenido del archivo de contraseñas o lo elimina por completo."
    )
    parser.add_argument(
        "--file",
        default=DEFAULT_NOTES_FILE,
        help="Archivo de notas a limpiar (default: notas_contrasenas.txt)",
    )
    parser.add_argument(
        "--delete-file",
        action="store_true",
        help="Elimina el archivo completo en lugar de vaciar su contenido.",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Confirma sin preguntar (útil para automatizaciones).",
    )
    return parser.parse_args()


def resolve_notes_path(file_arg: str) -> Path:
    """Resuelve rutas relativas dentro de la carpeta del script."""
    base_dir = Path(__file__).resolve().parent
    path = Path(file_arg)
    return path if path.is_absolute() else base_dir / path


def confirm_or_exit(target: Path, delete_file: bool, assume_yes: bool) -> None:
    """Pide confirmación explícita para reducir borrados accidentales."""
    if assume_yes:
        return

    action = "eliminar" if delete_file else "vaciar"
    answer = input(f"Vas a {action} {target}. ¿Continuar? (s/N): ").strip().lower()
    if answer not in {"s", "si", "y", "yes"}:
        raise SystemExit("Operación cancelada.")


def clear_notes_file(target: Path, delete_file: bool) -> None:
    """Ejecuta la limpieza elegida por el usuario."""
    if not target.exists():
        raise FileNotFoundError(f"No existe el archivo: {target}")

    if delete_file:
        target.unlink()
        print(f"[ok] Archivo eliminado: {target}")
    else:
        target.write_text("", encoding="utf-8")
        print(f"[ok] Archivo vaciado: {target}")


def main() -> None:
    args = parse_args()
    target = resolve_notes_path(args.file)
    confirm_or_exit(target, args.delete_file, args.yes)
    clear_notes_file(target, args.delete_file)


if __name__ == "__main__":
    main()
