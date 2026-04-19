#!/usr/bin/env python3
"""
🔐 Generador de Contraseñas Seguras (CLI)
Crea contraseñas aleatorias configurables y las copia al portapapeles.
"""

import sys
import argparse
import secrets
import string
import pyperclip # type: ignore

def generate_password(
    length: int,
    use_uppercase: bool,
    use_lowercase: bool,
    use_digits: bool,
    use_symbols: bool
) -> str:
    """Genera una contraseña segura con los parámetros dados."""
    
    # Caracteres disponibles según las opciones
    characters = ""
    if use_lowercase:
        characters += string.ascii_lowercase
    if use_uppercase:
        characters += string.ascii_uppercase
    if use_digits:
        characters += string.digits
    if use_symbols:
        characters += "!@#$%^&*()-_=+[]{}|;:,.<>?"
    
    # Validación: al menos un tipo de carácter debe estar seleccionado
    if not characters:
        print("❌ Error: Debes seleccionar al menos un tipo de carácter.")
        sys.exit(1)
    
    # Generar contraseña usando secrets (más seguro que random)
    password = ''.join(secrets.choice(characters) for _ in range(length))
    
    # Validar que la contraseña cumpla con todos los tipos seleccionados
    # (para evitar que por azar quede sin algún tipo)
    if use_lowercase and not any(c in string.ascii_lowercase for c in password):
        return generate_password(length, use_uppercase, use_lowercase, use_digits, use_symbols)
    if use_uppercase and not any(c in string.ascii_uppercase for c in password):
        return generate_password(length, use_uppercase, use_lowercase, use_digits, use_symbols)
    if use_digits and not any(c in string.digits for c in password):
        return generate_password(length, use_uppercase, use_lowercase, use_digits, use_symbols)
    if use_symbols and not any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?" for c in password):
        return generate_password(length, use_uppercase, use_lowercase, use_digits, use_symbols)
    
    return password


def main() -> None:
    """Función principal: parsea argumentos y genera la contraseña."""
    parser = argparse.ArgumentParser(
        description="🔐 Genera contraseñas seguras y las copia al portapapeles."
    )
    
    # Argumentos de configuración
    parser.add_argument(
        "-l", "--length",
        type=int,
        default=16,
        help="Longitud de la contraseña (mínimo 8, máximo 64). Default: 16"
    )
    parser.add_argument(
        "--no-lower",
        action="store_true",
        help="Excluir letras minúsculas"
    )
    parser.add_argument(
        "--no-upper",
        action="store_true",
        help="Excluir letras mayúsculas"
    )
    parser.add_argument(
        "--no-digits",
        action="store_true",
        help="Excluir números"
    )
    parser.add_argument(
        "--no-symbols",
        action="store_true",
        help="Excluir símbolos especiales"
    )
    parser.add_argument(
        "--no-copy",
        action="store_true",
        help="No copiar al portapapeles automáticamente"
    )
    
    args = parser.parse_args()
    
    # Validar longitud
    if args.length < 8:
        print("⚠️  La longitud mínima es 8. Ajustando a 8.")
        args.length = 8
    elif args.length > 64:
        print("⚠️  La longitud máxima es 64. Ajustando a 64.")
        args.length = 64
    
    # Determinar qué caracteres incluir
    use_lower = not args.no_lower
    use_upper = not args.no_upper
    use_digits = not args.no_digits
    use_symbols = not args.no_symbols
    
    # Generar contraseña
    print(f"🔐 Generando contraseña de {args.length} caracteres...")
    password = generate_password(
        args.length,
        use_upper,
        use_lower,
        use_digits,
        use_symbols
    )
    
    # Mostrar resultado
    print(f"\n✅ Contraseña generada:\n   {password}\n")
    
    # Copiar al portapapeles si se solicita
    if not args.no_copy:
        try:
            pyperclip.copy(password)
            print("📋 ¡Contraseña copiada al portapapeles!")
        except Exception as e:
            print(f"⚠️  No se pudo copiar al portapapeles: {e}")
            print("💡 Copia manualmente la contraseña de arriba.")
    
    print()  # Línea en blanco al final


if __name__ == "__main__":
    main()