# Generador de Contraseñas Seguras

Script en Python para crear contraseñas de alto nivel con reglas modernas contra fuerza bruta, patrones predecibles y reutilización insegura.

## ¿Qué problema resuelve este script?

En muchos proyectos o cuentas personales se siguen usando contraseñas débiles (cortas, predecibles o reutilizadas). Eso aumenta el riesgo de:

- Ataques de fuerza bruta.
- Credential stuffing (reutilización de credenciales filtradas).
- Reutilización de contraseñas vulnerables.
- Incumplimiento de políticas de seguridad que exigen complejidad mínima.

Este script resuelve ese problema con un enfoque de entropía y filtros:

- Longitud por defecto de 16 (mínimo de alto nivel: 12).
- Aleatoriedad criptográfica con `secrets`.
- Mezcla de mayúsculas, minúsculas, números y símbolos.
- Filtros de exclusión (caracteres ambiguos, secuencias previsibles y repeticiones obvias).
- Opción de passphrase tipo Diceware (4-5 palabras aleatorias).
- Guardado automático en un archivo de notas para uso práctico.

## ¿Cómo se usa?

### 1) Requisitos

- Python 3.10+ (recomendado).

### 2) Hacer ejecutable el script

```bash
chmod +x password_generator.py
```

### 3) Ejecutar con configuración por defecto

```bash
./password_generator.py
```

También puedes usar:

```bash
python3 password_generator.py
```

Genera una contraseña de 16 caracteres y la guarda en `notas_contrasenas.txt`.

### 4) Personalizar reglas (modo contraseña)

```bash
python3 password_generator.py --length 20 --min-upper 3 --min-lower 4 --min-digits 3 --min-symbols 3
```

Parámetros útiles:

- `--count 5`: genera 5 contraseñas.
- `--output-file mis_notas.txt`: cambia el archivo de salida.
- `--avoid-keywords rafa,1998,michi`: evita datos personales indicados.

### 5) Excluir caracteres ambiguos

```bash
python3 password_generator.py --exclude-ambiguous
```

Esto evita caracteres como `O`, `0`, `l`, `1`, `I`.

### 6) Modo passphrase (Diceware)

```bash
python3 password_generator.py --mode passphrase --words 5 --separator -
```

Ejemplo de salida: `perro-galaxia-teclado-azul-faro`

Por defecto intenta usar `/usr/share/dict/words` para tener un espacio de búsqueda amplio.
Si quieres otra lista:

```bash
python3 password_generator.py --mode passphrase --words 5 --wordlist-file ./mi_diccionario.txt
```

Esto mejora la entropía real frente a usar listas pequeñas.

### 7) Archivo de notas

Cada ejecución agrega líneas con fecha/hora al archivo de notas (por defecto `notas_contrasenas.txt`):

```text
[2026-05-11 10:15:00] (password) Xv3!kP... 
[2026-05-11 10:16:12] (passphrase) faro-nube-radar-limon-zenit
```

### 8) Borrar contraseñas guardadas

Vaciar el archivo de notas (mantiene el archivo):

```bash
python3 clear_password_notes.py --yes
```

Eliminar el archivo completo:

```bash
python3 clear_password_notes.py --delete-file --yes
```

## Seguridad de API Keys (importante)

No guardes claves en el código.

El script muestra si la variable `VIRUSTOTAL_API_KEY` está configurada para recordarte buenas prácticas, pero nunca imprime ni almacena su valor.

### Configuración segura

1. Crea tu archivo `.env` a partir de `.env.example`.
2. Rellena tu clave localmente.
3. Asegúrate de no subir `.env` a GitHub (ya está en `.gitignore`).

Ejemplo:

```bash
cp .env.example .env
```

Luego edita `.env`:

```env
VIRUSTOTAL_API_KEY=tu_clave_aqui
```

Y exporta la variable antes de ejecutar:

```bash
export $(grep -v '^#' .env | xargs)
python3 password_generator.py
```

## Notas técnicas

- Se usa `secrets.choice` para selección aleatoria segura.
- Se aplica barajado tipo Fisher-Yates con `secrets.randbelow`.
- Se valida la política para evitar combinaciones imposibles (por ejemplo, suma de mínimos mayor que la longitud).
- Se evita generar secuencias comunes como `1234`, `abcd` o `qwer`.
- Se bloquean repeticiones del mismo carácter (`aaa`, `111`, etc.).
- Se estima entropía aproximada en bits para orientar el nivel de fortaleza.

## Recomendación clave

La contraseña más fuerte no sirve si se reutiliza. Usa una contraseña única por cada servicio.
