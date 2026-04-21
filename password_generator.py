#!/usr/bin/env python3
"""
🔐 Generador de Contraseñas Seguras (CLI)
Crea contraseñas aleatorias configurables y las copia al portapapeles.

Este módulo genera contraseñas criptográficamente seguras utilizando
el módulo 'secrets' de Python, garantizando que cada tipo de carácter
seleccionado esté presente al menos una vez en la contraseña generada.
"""

from __future__ import annotations

import sys
import argparse
import secrets
import string
from typing import Optional
from pathlib import Path

try:
    import pyperclip  # type: ignore
    PYPERCLIP_AVAILABLE = True
except ImportError:
    PYPERCLIP_AVAILABLE = False


# =============================================================================
# CONSTANTES
# =============================================================================

MIN_LENGTH = 8
MAX_LENGTH = 64
DEFAULT_LENGTH = 16
DEFAULT_COUNT = 1
MAX_COUNT = 100

SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?"

EXIT_CODE_SUCCESS = 0
EXIT_CODE_ERROR = 1


# =============================================================================
# FUNCIONES DE GENERACIÓN
# =============================================================================

def build_character_pool(
    use_uppercase: bool,
    use_lowercase: bool,
    use_digits: bool,
    use_symbols: bool
) -> str:
    """
    Construye el pool de caracteres disponibles según las opciones.
    
    Args:
        use_uppercase: Incluir letras mayúsculas
        use_lowercase: Incluir letras minúsculas
        use_digits: Incluir dígitos numéricos
        use_symbols: Incluir símbolos especiales
        
    Returns:
        String con todos los caracteres disponibles
        
    Raises:
        ValueError: Si no se selecciona ningún tipo de carácter
    """
    characters = ""
    
    if use_lowercase:
        characters += string.ascii_lowercase
    if use_uppercase:
        characters += string.ascii_uppercase
    if use_digits:
        characters += string.digits
    if use_symbols:
        characters += SYMBOLS
    
    if not characters:
        raise ValueError("Debes seleccionar al menos un tipo de carácter")
    
    return characters


def ensure_character_types(
    password: list[str],
    use_uppercase: bool,
    use_lowercase: bool,
    use_digits: bool,
    use_symbols: bool,
    character_pool: str
) -> list[str]:
    """
    Asegura que la contraseña contenga al menos un carácter de cada tipo seleccionado.
    
    Args:
        password: Lista de caracteres de la contraseña actual
        use_uppercase: Si se deben incluir mayúsculas
        use_lowercase: Si se deben incluir minúsculas
        use_digits: Si se deben incluir dígitos
        use_symbols: Si se deben incluir símbolos
        character_pool: Pool completo de caracteres disponibles
        
    Returns:
        Lista de caracteres con todos los tipos requeridos presentes
    """
    positions = list(range(len(password)))
    secrets.SystemRandom().shuffle(positions)
    
    position_idx = 0
    
    if use_lowercase and not any(c in string.ascii_lowercase for c in password):
        password[positions[position_idx]] = secrets.choice(string.ascii_lowercase)
        position_idx += 1
        
    if use_uppercase and not any(c in string.ascii_uppercase for c in password):
        password[positions[position_idx]] = secrets.choice(string.ascii_uppercase)
        position_idx += 1
        
    if use_digits and not any(c in string.digits for c in password):
        password[positions[position_idx]] = secrets.choice(string.digits)
        position_idx += 1
        
    if use_symbols and not any(c in SYMBOLS for c in password):
        password[positions[position_idx]] = secrets.choice(SYMBOLS)
        position_idx += 1
    
    # Mezclar nuevamente para evitar patrones predecibles
    secrets.SystemRandom().shuffle(password)
    
    return password


def generate_password(
    length: int,
    use_uppercase: bool = True,
    use_lowercase: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True
) -> str:
    """
    Genera una contraseña segura con los parámetros dados.
    
    Esta función garantiza que:
    1. La longitud sea válida (entre MIN_LENGTH y MAX_LENGTH)
    2. Al menos un tipo de carácter esté seleccionado
    3. Cada tipo de carácter seleccionado esté presente al menos una vez
    
    Args:
        length: Longitud deseada de la contraseña
        use_uppercase: Incluir letras mayúsculas (default: True)
        use_lowercase: Incluir letras minúsculas (default: True)
        use_digits: Incluir dígitos numéricos (default: True)
        use_symbols: Incluir símbolos especiales (default: True)
        
    Returns:
        Contraseña generada
        
    Raises:
        ValueError: Si los parámetros son inválidos
    """
    # Validar longitud
    if length < MIN_LENGTH or length > MAX_LENGTH:
        raise ValueError(
            f"La longitud debe estar entre {MIN_LENGTH} y {MAX_LENGTH} caracteres"
        )
    
    # Construir pool de caracteres
    character_pool = build_character_pool(
        use_uppercase, use_lowercase, use_digits, use_symbols
    )
    
    # Verificar que la longitud sea suficiente para todos los tipos seleccionados
    required_types = sum([use_lowercase, use_uppercase, use_digits, use_symbols])
    if length < required_types:
        raise ValueError(
            f"Longitud insuficiente ({length}) para incluir {required_types} "
            f"tipo(s) de carácter. Mínimo requerido: {required_types}"
        )
    
    # Generar contraseña inicial aleatoria
    password_chars = [
        secrets.choice(character_pool) for _ in range(length)
    ]
    
    # Asegurar que todos los tipos seleccionados estén presentes
    password_chars = ensure_character_types(
        password_chars,
        use_uppercase,
        use_lowercase,
        use_digits,
        use_symbols,
        character_pool
    )
    
    return ''.join(password_chars)


def generate_multiple_passwords(
    count: int,
    length: int,
    use_uppercase: bool = True,
    use_lowercase: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True
) -> list[str]:
    """
    Genera múltiples contraseñas seguras y únicas.
    
    Args:
        count: Número de contraseñas a generar
        length: Longitud de cada contraseña
        use_uppercase: Incluir letras mayúsculas
        use_lowercase: Incluir letras minúsculas
        use_digits: Incluir dígitos
        use_symbols: Incluir símbolos
        
    Returns:
        Lista de contraseñas generadas sin duplicados
        
    Raises:
        ValueError: Si no se pueden generar suficientes contraseñas únicas
    """
    passwords = set()
    max_attempts = count * 10  # Límite de intentos para evitar bucles infinitos
    attempts = 0
    
    while len(passwords) < count and attempts < max_attempts:
        password = generate_password(length, use_uppercase, use_lowercase, use_digits, use_symbols)
        passwords.add(password)
        attempts += 1
    
    if len(passwords) < count:
        raise ValueError(
            f"No se pudieron generar {count} contraseñas únicas después de {max_attempts} intentos. "
            "Intenta aumentar la longitud o variar los tipos de caracteres."
        )
    
    return list(passwords)


# =============================================================================
# FUNCIONES DE UTILIDAD
# =============================================================================

def copy_to_clipboard(text: str) -> tuple[bool, Optional[str]]:
    """
    Copia texto al portapapeles.
    
    Args:
        text: Texto a copiar
        
    Returns:
        Tupla (éxito, mensaje_de_error)
    """
    if not PYPERCLIP_AVAILABLE:
        return False, "pyperclip no está instalado"
    
    try:
        pyperclip.copy(text)
        return True, None
    except Exception as e:
        return False, str(e)


def validate_length(value: str) -> int:
    """
    Valida y convierte el argumento de longitud.
    
    Args:
        value: Valor string proporcionado por el usuario
        
    Returns:
        Valor entero validado
        
    Raises:
        argparse.ArgumentTypeError: Si el valor no es válido
    """
    try:
        ivalue = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"La longitud debe ser un número entero entre {MIN_LENGTH} y {MAX_LENGTH}"
        )
    
    if ivalue < MIN_LENGTH or ivalue > MAX_LENGTH:
        raise argparse.ArgumentTypeError(
            f"La longitud debe estar entre {MIN_LENGTH} y {MAX_LENGTH} caracteres"
        )
    
    return ivalue


def validate_count(value: str) -> int:
    """
    Valida y convierte el argumento de cantidad.
    
    Args:
        value: Valor string proporcionado por el usuario
        
    Returns:
        Valor entero validado
        
    Raises:
        argparse.ArgumentTypeError: Si el valor no es válido
    """
    try:
        ivalue = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"La cantidad debe ser un número entero entre 1 y {MAX_COUNT}"
        )
    
    if ivalue < 1 or ivalue > MAX_COUNT:
        raise argparse.ArgumentTypeError(
            f"La cantidad debe estar entre 1 y {MAX_COUNT}"
        )
    
    return ivalue


# =============================================================================
# INTERFAZ DE LÍNEA DE COMANDOS
# =============================================================================

def create_argument_parser() -> argparse.ArgumentParser:
    """
    Crea y configura el parser de argumentos de línea de comandos.
    
    Returns:
        Parser configurado con todos los argumentos
    """
    parser = argparse.ArgumentParser(
        prog="password_generator",
        description="🔐 Genera contraseñas seguras y las copia al portapapeles.",
        epilog=(
            "Ejemplos:\n"
            "  %(prog)s -l 20                    # Contraseña de 20 caracteres\n"
            "  %(prog)s --count 5 -l 12          # Generar 5 contraseñas de 12 caracteres\n"
            "  %(prog)s --no-symbols --no-upper  # Solo minúsculas y números\n"
            "  %(prog)s --no-copy                # No copiar al portapapeles\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    # Grupo de configuración de la contraseña
    config_group = parser.add_argument_group("Configuración de contraseña")
    config_group.add_argument(
        "-l", "--length",
        type=validate_length,
        default=DEFAULT_LENGTH,
        metavar=f"{MIN_LENGTH}-{MAX_LENGTH}",
        help=f"Longitud de la contraseña (default: {DEFAULT_LENGTH})"
    )
    
    config_group.add_argument(
        "-c", "--count",
        type=validate_count,
        default=DEFAULT_COUNT,
        metavar=f"1-{MAX_COUNT}",
        help=f"Número de contraseñas a generar (default: {DEFAULT_COUNT})"
    )
    
    # Grupo de exclusión de caracteres
    chars_group = parser.add_argument_group("Excluir tipos de caracteres")
    chars_group.add_argument(
        "--no-lower",
        action="store_true",
        help="Excluir letras minúsculas"
    )
    chars_group.add_argument(
        "--no-upper",
        action="store_true",
        help="Excluir letras mayúsculas"
    )
    chars_group.add_argument(
        "--no-digits",
        action="store_true",
        help="Excluir números"
    )
    chars_group.add_argument(
        "--no-symbols",
        action="store_true",
        help="Excluir símbolos especiales"
    )
    
    # Grupo de opciones adicionales
    options_group = parser.add_argument_group("Opciones adicionales")
    options_group.add_argument(
        "--no-copy",
        action="store_true",
        help="No copiar al portapapeles automáticamente"
    )
    options_group.add_argument(
        "--show-strength",
        action="store_true",
        help="Mostrar evaluación de fortaleza de la contraseña"
    )
    options_group.add_argument(
        "-v", "--version",
        action="version",
        version="%(prog)s 2.0.0"
    )
    
    return parser


def evaluate_password_strength(password: str) -> dict[str, any]:
    """
    Evalúa la fortaleza de una contraseña.
    
    Args:
        password: Contraseña a evaluar
        
    Returns:
        Diccionario con métricas de fortaleza
    """
    has_lower = any(c in string.ascii_lowercase for c in password)
    has_upper = any(c in string.ascii_uppercase for c in password)
    has_digit = any(c in string.digits for c in password)
    has_symbol = any(c in SYMBOLS for c in password)
    
    char_types = sum([has_lower, has_upper, has_digit, has_symbol])
    length = len(password)
    
    # Puntuación simple (0-100)
    score = min(100, (length * 4) + (char_types * 15))
    
    if score >= 80:
        strength = "Muy Fuerte"
        emoji = "💪"
    elif score >= 60:
        strength = "Fuerte"
        emoji = "✅"
    elif score >= 40:
        strength = "Moderada"
        emoji = "⚠️"
    else:
        strength = "Débil"
        emoji = "❌"
    
    return {
        "score": score,
        "strength": strength,
        "emoji": emoji,
        "has_lower": has_lower,
        "has_upper": has_upper,
        "has_digit": has_digit,
        "has_symbol": has_symbol,
        "char_types": char_types,
        "length": length
    }


def display_passwords(
    passwords: list[str],
    show_strength: bool = False
) -> None:
    """
    Muestra las contraseñas generadas en la consola.
    
    Args:
        passwords: Lista de contraseñas a mostrar
        show_strength: Si se debe mostrar la evaluación de fortaleza
    """
    count = len(passwords)
    
    if count == 1:
        print("\n✅ Contraseña generada:")
        print(f"   └─ {passwords[0]}")
        
        if show_strength:
            strength_info = evaluate_password_strength(passwords[0])
            print(f"\n📊 Fortaleza: {strength_info['emoji']} {strength_info['strength']}")
            print(f"   Puntuación: {strength_info['score']}/100")
            print(f"   Longitud: {strength_info['length']} caracteres")
            print(f"   Tipos de caracteres: {strength_info['char_types']}/4")
    else:
        print(f"\n✅ {count} contraseñas generadas:")
        for i, pwd in enumerate(passwords, 1):
            print(f"   {i}. {pwd}")
            
            if show_strength:
                strength_info = evaluate_password_strength(pwd)
                print(f"      {strength_info['emoji']} {strength_info['strength']} "
                      f"(puntuación: {strength_info['score']}/100)")
    
    print()


# =============================================================================
# FUNCIÓN PRINCIPAL
# =============================================================================

def main() -> int:
    """
    Función principal: parsea argumentos y genera las contraseñas.
    
    Returns:
        Código de salida (0 para éxito, 1 para error)
    """
    parser = create_argument_parser()
    args = parser.parse_args()
    
    # Determinar qué caracteres incluir
    use_lower = not args.no_lower
    use_upper = not args.no_upper
    use_digits = not args.no_digits
    use_symbols = not args.no_symbols
    
    try:
        # Generar contraseña(s)
        print(f"🔐 Generando {args.count} contraseña(s) de {args.length} caracteres...")
        
        passwords = generate_multiple_passwords(
            args.count,
            args.length,
            use_upper,
            use_lower,
            use_digits,
            use_symbols
        )
        
        # Mostrar resultados
        display_passwords(passwords, args.show_strength)
        
        # Copiar al portapapeles si se solicita (solo la primera si hay múltiples)
        if not args.no_copy:
            if not PYPERCLIP_AVAILABLE:
                print("⚠️  pyperclip no está instalado. Instala con: pip install pyperclip")
                print("💡 Copia manualmente la contraseña de arriba.")
            else:
                success, error = copy_to_clipboard(passwords[0])
                if success:
                    if args.count == 1:
                        print("📋 ¡Contraseña copiada al portapapeles!")
                    else:
                        print(f"📋 Primera contraseña copiada al portapapeles!")
                else:
                    print(f"⚠️  No se pudo copiar al portapapeles: {error}")
                    print("💡 Copia manualmente la contraseña de arriba.")
        
        return EXIT_CODE_SUCCESS
        
    except ValueError as e:
        print(f"❌ Error: {e}")
        return EXIT_CODE_ERROR
    except KeyboardInterrupt:
        print("\n⚠️  Operación cancelada por el usuario.")
        return EXIT_CODE_ERROR
    except Exception as e:
        print(f"❌ Error inesperado: {e}")
        return EXIT_CODE_ERROR


if __name__ == "__main__":
    sys.exit(main())