# Password API (PHP puro)

API REST para generar y validar contraseñas seguras, con POO y patrones (Builder + Composite/Strategy), usando entropía criptográfica (`random_int`) y barajado Fisher–Yates.

## Estructura
```
password-api-php/
  public/
    index.php
    .htaccess
  src/
    SecurePasswordGenerator.php
    PasswordRequirements.php
    PasswordValidator.php
  reference/
    GenPassword.php (archivo original de referencia)
```

## Ejecutar (servidor embebido)
```bash
php -S localhost:8080 -t public
```

## Endpoints
- `GET /api/password` – Genera **1** contraseña (usa query params)
- `POST /api/passwords` – Genera **N** contraseñas (usa JSON body)
- `POST /api/password/validate` – Valida contraseña contra requisitos

### Parámetros (comunes)
- `length` (4–128, default 16)
- `includeUppercase` (bool), `includeLowercase` (bool), `includeNumbers` (bool), `includeSymbols` (bool)
- `excludeAmbiguous` (bool) – excluye `I l 1 O 0 o`
- `excludeCharacters` (string) – exclusión explícita
- `requireEachCategory` (bool) – exige ≥1 de cada categoría habilitada
- `requirePattern[]` / `forbidPattern[]` – regex opcionales

## Casos de prueba (curl)

### 1) Generación básica
```bash
curl "http://localhost:8080/api/password?length=12&includeUppercase=true&includeLowercase=true&includeNumbers=true"
```

### 2) Múltiples contraseñas
```bash
curl -X POST "http://localhost:8080/api/passwords" \
  -H "Content-Type: application/json" \
  -d '{
    "count": 5,
    "length": 16,
    "includeSymbols": true,
    "excludeAmbiguous": true
  }'
```

### 3) Validación
```bash
curl -X POST "http://localhost:8080/api/password/validate" \
  -H "Content-Type: application/json" \
  -d '{
    "password": "MiContraseña123!",
    "requirements": {
      "minLength": 8,
      "requireUppercase": true,
      "requireNumbers": true,
      "requireSymbols": true
    }
  }'
```

### 4) Error handling
```bash
curl "http://localhost:8080/api/password?length=1000"
```

## Notas
- En producción, usa `POST` para generación (no idempotente) y configura HTTPS.
- El proyecto no usa Composer; si deseas autoload PSR-4, puedo añadírtelo.
