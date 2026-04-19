# 🔐 CLI Password Generator

Genera contraseñas seguras y configurables directamente desde tu terminal. Las contraseñas se copian automáticamente al portapapeles.

## ✨ Características
- 🔒 Usa `secrets` para generación criptográficamente segura
- ⚙️ Configurable: longitud, mayúsculas, minúsculas, números, símbolos
- 📋 Copia automática al portapapeles
- 🛡️ Validación de que la contraseña incluya todos los tipos seleccionados

## 🚀 Uso
```bash
# Generar contraseña de 16 caracteres (default)
python password_generator.py

# Longitud personalizada
python password_generator.py -l 24

# Excluir ciertos tipos de caracteres
python password_generator.py --no-symbols --no-upper

# No copiar al portapapeles
python password_generator.py --no-copy

# Combinar opciones
python password_generator.py -l 32 --no-lower --no-symbols