#!/usr/bin/env python3
"""Generador de contraseñas seguras con criterios de complejidad."""

from __future__ import annotations

import argparse
import math
import os
import secrets
import string
from datetime import datetime
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PasswordPolicy:
    """Define los mínimos de complejidad para la contraseña."""

    length: int
    min_upper: int
    min_lower: int
    min_digits: int
    min_symbols: int
    exclude_ambiguous: bool
    avoid_keywords: tuple[str, ...]


# Lista compacta para passphrases estilo Diceware (puedes ampliarla sin cambiar lógica).
WORDLIST = [
    "ancla",
    "brisa",
    "cobre",
    "delta",
    "eco",
    "faro",
    "guitarra",
    "horizonte",
    "isla",
    "jaguar",
    "koala",
    "luna",
    "marea",
    "nube",
    "origen",
    "pulso",
    "quasar",
    "rio",
    "senda",
    "tango",
    "umbral",
    "vapor",
    "wifi",
    "xenon",
    "yate",
    "zafiro",
    "avion",
    "bosque",
    "cactus",
    "dardo",
    "espejo",
    "futuro",
    "globo",
    "helio",
    "iman",
    "jazmin",
    "karma",
    "limon",
    "motor",
    "nexo",
    "olivo",
    "pixel",
    "queso",
    "radar",
    "selva",
    "trazo",
    "union",
    "vela",
    "whisky",
    "yunque",
    "zenit",
]

PREDICTABLE_SEQUENCES = (
    "0123",
    "1234",
    "2345",
    "3456",
    "4567",
    "5678",
    "6789",
    "abcd",
    "bcde",
    "cdef",
    "defg",
    "qwer",
    "asdf",
    "zxcv",
)


def parse_args() -> argparse.Namespace:
    """Lee parámetros de consola para personalizar la generación."""
    parser = argparse.ArgumentParser(
        description="Genera contraseñas seguras que cumplen reglas de complejidad."
    )
    parser.add_argument("--length", type=int, default=16, help="Longitud total (default: 16)")
    parser.add_argument("--min-upper", type=int, default=2, help="Mínimo de mayúsculas")
    parser.add_argument("--min-lower", type=int, default=2, help="Mínimo de minúsculas")
    parser.add_argument("--min-digits", type=int, default=2, help="Mínimo de dígitos")
    parser.add_argument("--min-symbols", type=int, default=2, help="Mínimo de símbolos")
    parser.add_argument(
        "--exclude-ambiguous",
        action="store_true",
        help="Excluye caracteres ambiguos: O, 0, l, 1, I",
    )
    parser.add_argument(
        "--avoid-keywords",
        type=str,
        default="",
        help="Palabras/datos a excluir, separadas por coma (ej: rafa,1998,michi)",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=1,
        help="Número de contraseñas a generar y guardar (default: 1)",
    )
    parser.add_argument(
        "--output-file",
        type=str,
        default="notas_contrasenas.txt",
        help="Archivo de notas donde se guardan las contraseñas",
    )
    parser.add_argument(
        "--mode",
        choices=["password", "passphrase"],
        default="password",
        help="Modo clásico o passphrase tipo Diceware",
    )
    parser.add_argument(
        "--words",
        type=int,
        default=5,
        help="Cantidad de palabras para passphrase (recomendado 4 o 5)",
    )
    parser.add_argument(
        "--separator",
        type=str,
        default="-",
        help="Separador para passphrase (default: -)",
    )
    parser.add_argument(
        "--wordlist-file",
        type=str,
        default="/usr/share/dict/words",
        help="Ruta a diccionario para passphrase (fallback interno si no existe)",
    )
    return parser.parse_args()


def validate_policy(policy: PasswordPolicy) -> None:
    """Valida reglas para evitar políticas imposibles de cumplir."""
    if policy.length < 12:
        raise ValueError("La longitud mínima de alto nivel es 12 caracteres.")

    for field_name, value in {
        "min_upper": policy.min_upper,
        "min_lower": policy.min_lower,
        "min_digits": policy.min_digits,
        "min_symbols": policy.min_symbols,
    }.items():
        if value < 0:
            raise ValueError(f"{field_name} no puede ser negativo.")

    minimum_required = (
        policy.min_upper + policy.min_lower + policy.min_digits + policy.min_symbols
    )
    if minimum_required > policy.length:
        raise ValueError(
            "La suma de mínimos supera la longitud total solicitada."
        )


def build_alphabet(exclude_ambiguous: bool) -> tuple[str, str, str, str]:
    """Construye los alfabetos permitidos para cada tipo de carácter."""
    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    symbols = "!@#$%^&*()-_=+[]{};:,.?/"

    if exclude_ambiguous:
        ambiguous = set("O0l1I")
        upper = "".join(ch for ch in upper if ch not in ambiguous)
        lower = "".join(ch for ch in lower if ch not in ambiguous)
        digits = "".join(ch for ch in digits if ch not in ambiguous)

    return upper, lower, digits, symbols


def secure_shuffle(items: list[str]) -> None:
    """Baraja en sitio usando aleatoriedad criptográficamente segura."""
    # Fisher-Yates con secrets.randbelow para evitar random no seguro.
    for i in range(len(items) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        items[i], items[j] = items[j], items[i]


def estimate_entropy_bits(length: int, alphabet_size: int) -> float:
    """Calcula una aproximación de entropía: length * log2(|alfabeto|)."""
    return length * math.log2(alphabet_size)


def has_predictable_sequence(text: str) -> bool:
    """Detecta secuencias típicas explotadas en ataques de diccionario."""
    lowered = text.lower()
    return any(seq in lowered for seq in PREDICTABLE_SEQUENCES)


def has_repeated_runs(text: str, run_size: int = 3) -> bool:
    """Evita repeticiones largas del mismo carácter, p. ej. 'aaa' o '111'."""
    if len(text) < run_size:
        return False
    for i in range(len(text) - run_size + 1):
        chunk = text[i : i + run_size]
        if len(set(chunk)) == 1:
            return True
    return False


def contains_user_keywords(text: str, keywords: tuple[str, ...]) -> bool:
    """Impide incluir datos personales indicados por el usuario."""
    lowered = text.lower()
    return any(keyword and keyword in lowered for keyword in keywords)


def is_strong_candidate(password: str, policy: PasswordPolicy) -> bool:
    """Valida fortaleza extra más allá de mínimos de complejidad."""
    if not check_complexity(password, policy):
        return False
    if has_predictable_sequence(password):
        return False
    if has_repeated_runs(password):
        return False
    if contains_user_keywords(password, policy.avoid_keywords):
        return False
    return True


def generate_password(policy: PasswordPolicy) -> str:
    """Genera una contraseña respetando la política dada."""
    upper, lower, digits, symbols = build_alphabet(policy.exclude_ambiguous)

    all_allowed = upper + lower + digits + symbols

    # Reintento acotado para filtrar patrones predecibles sin bloquear ejecución.
    for _ in range(1000):
        chars: list[str] = []
        chars.extend(secrets.choice(upper) for _ in range(policy.min_upper))
        chars.extend(secrets.choice(lower) for _ in range(policy.min_lower))
        chars.extend(secrets.choice(digits) for _ in range(policy.min_digits))
        chars.extend(secrets.choice(symbols) for _ in range(policy.min_symbols))

        remaining = policy.length - len(chars)
        chars.extend(secrets.choice(all_allowed) for _ in range(remaining))
        secure_shuffle(chars)
        candidate = "".join(chars)

        if is_strong_candidate(candidate, policy):
            return candidate

    raise RuntimeError("No se pudo generar una contraseña fuerte tras varios intentos.")


def generate_passphrase(words: int, separator: str, exclude_ambiguous: bool) -> str:
    """Genera una passphrase de 4-5+ palabras aleatorias estilo Diceware."""
    if words < 4:
        raise ValueError("Para passphrase de alto nivel usa al menos 4 palabras.")

    filtered_wordlist = WORDLIST
    if exclude_ambiguous:
        # En modo legibilidad, removemos palabras con caracteres ambiguos comunes.
        ambiguous = set("O0l1I")
        filtered_wordlist = [
            word for word in WORDLIST if not any(ch in ambiguous for ch in word)
        ]

    selected = [secrets.choice(filtered_wordlist) for _ in range(words)]
    return separator.join(selected)


def load_wordlist(wordlist_file: str, exclude_ambiguous: bool) -> list[str]:
    """Carga lista de palabras de archivo y usa fallback interno si falla."""
    candidates: list[str] = []
    path = Path(wordlist_file)

    if path.exists() and path.is_file():
        with path.open("r", encoding="utf-8", errors="ignore") as file:
            for line in file:
                word = line.strip().lower()
                if word.isalpha() and 4 <= len(word) <= 10:
                    candidates.append(word)

    if not candidates:
        candidates = WORDLIST.copy()

    # Evitamos duplicados para que el tamaño del alfabeto de palabras sea real.
    unique_words = list(set(candidates))

    if exclude_ambiguous:
        ambiguous = set("O0l1I")
        unique_words = [
            word for word in unique_words if not any(ch in ambiguous for ch in word)
        ]

    if len(unique_words) < 50:
        raise ValueError(
            "La lista de palabras es demasiado pequeña para una passphrase robusta."
        )

    return unique_words


def generate_passphrase_from_wordlist(
    words: int, separator: str, wordlist: list[str], keywords: tuple[str, ...]
) -> str:
    """Genera passphrase filtrando secuencias y datos personales."""
    for _ in range(1000):
        selected = [secrets.choice(wordlist) for _ in range(words)]
        phrase = separator.join(selected)
        if not has_predictable_sequence(phrase) and not contains_user_keywords(
            phrase, keywords
        ):
            return phrase
    raise RuntimeError("No se pudo generar passphrase válida tras varios intentos.")


def append_to_notes_file(output_file: str, generated: list[str], mode: str) -> None:
    """Guarda salida en archivo de notas para uso posterior."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(output_file, "a", encoding="utf-8") as file:
        for value in generated:
            file.write(f"[{timestamp}] ({mode}) {value}\n")


def check_complexity(password: str, policy: PasswordPolicy) -> bool:
    """Verifica que una contraseña cumple exactamente la política."""
    upper_count = sum(ch.isupper() for ch in password)
    lower_count = sum(ch.islower() for ch in password)
    digit_count = sum(ch.isdigit() for ch in password)
    symbol_count = len(password) - upper_count - lower_count - digit_count

    return all(
        [
            len(password) == policy.length,
            upper_count >= policy.min_upper,
            lower_count >= policy.min_lower,
            digit_count >= policy.min_digits,
            symbol_count >= policy.min_symbols,
        ]
    )


def get_virustotal_key_status() -> str:
    """Informa si la API key de VirusTotal está configurada por entorno."""
    # No leemos ni guardamos claves en código fuente.
    return "configurada" if os.getenv("VIRUSTOTAL_API_KEY") else "no configurada"


def main() -> None:
    args = parse_args()
    avoid_keywords = tuple(
        item.strip().lower() for item in args.avoid_keywords.split(",") if item.strip()
    )

    if args.count < 1:
        raise ValueError("--count debe ser mayor o igual a 1.")

    script_dir = Path(__file__).resolve().parent
    output_path = Path(args.output_file)
    if not output_path.is_absolute():
        output_path = script_dir / output_path
    output_path.parent.mkdir(parents=True, exist_ok=True)

    policy = PasswordPolicy(
        length=args.length,
        min_upper=args.min_upper,
        min_lower=args.min_lower,
        min_digits=args.min_digits,
        min_symbols=args.min_symbols,
        exclude_ambiguous=args.exclude_ambiguous,
        avoid_keywords=avoid_keywords,
    )

    generated: list[str] = []
    if args.mode == "password":
        validate_policy(policy)
        upper, lower, digits, symbols = build_alphabet(policy.exclude_ambiguous)
        entropy = estimate_entropy_bits(policy.length, len(upper + lower + digits + symbols))
        for _ in range(args.count):
            generated.append(generate_password(policy))
        print(f"[info] Entropía aproximada por contraseña: {entropy:.2f} bits")
    else:
        loaded_wordlist = load_wordlist(args.wordlist_file, args.exclude_ambiguous)
        phrase_entropy = estimate_entropy_bits(args.words, len(loaded_wordlist))
        for _ in range(args.count):
            generated.append(
                generate_passphrase_from_wordlist(
                    words=args.words,
                    separator=args.separator,
                    wordlist=loaded_wordlist,
                    keywords=policy.avoid_keywords,
                )
            )
        print(f"[info] Entropía aproximada por passphrase: {phrase_entropy:.2f} bits")

    for item in generated:
        print(item)

    append_to_notes_file(str(output_path), generated, args.mode)
    print(f"[info] Guardadas en: {output_path}")
    print(f"[info] Estado de VIRUSTOTAL_API_KEY: {get_virustotal_key_status()}")


if __name__ == "__main__":
    main()
