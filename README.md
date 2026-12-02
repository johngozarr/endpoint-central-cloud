# Endpoint Central Cloud (Python + uv)

Colección de scripts en Python para consumir la API REST de **ManageEngine Endpoint Central Cloud** con autenticación OAuth 2.0 automática. El proyecto es un paquete instalado en modo editable por `uv`, con nombres PEP 8 y sin manipular la ruta de importación.

## 1. Instalación

Requisitos: Python `>=3.14` (ver `.python-version`) y `uv`. Solo para macOS/Linux, porque el lock usa `fcntl`.

```bash
uv sync
```

`uv sync` crea `.venv` e instala el proyecto en modo **editable** (backend `hatchling`, layout plano sin `src/`). Así `auth`, `inventory` y `threats` son paquetes importables desde cualquier script del repo.

## 2. Configuración: token 100 % automático

Coloca en el `.env` de la **raíz** del repo (ignorado por Git, permiso `0600`):

| Variable | Obligatoria | Uso |
|---|---|---|
| `ZOHO_CLIENT_ID`, `ZOHO_CLIENT_SECRET` | Sí | Credenciales del Self Client (`api-console.zoho.<dc>`) |
| `ZOHO_DC` | No (`com`) | `com`, `eu`, `in`, `com.au`, `cn`, `jp`, `ca`, `uk`, `sa` |
| `ZOHO_REFRESH_TOKEN` | No | Si existe, tiene **prioridad** (`grant_type=refresh_token`) |
| `ZOHO_SCOPE` | No | Scopes para `client_credentials`. Por defecto `DesktopCentralCloud.Common.READ,DesktopCentralCloud.Inventory.READ,DesktopCentralCloud.VulnerabilityMgmt.READ` |
| `ZOHO_SOID` | No | `{servicename}.{zsoid}` si Zoho lo exige en `client_credentials` |
| `ECC_CUSTOMER_ID` | No | Si existe, se envía como cabecera `X-Customer` en cada GET a la API (entornos MSP) |
| `ZOHO_TOKEN_CACHE` | No (`<raíz>/token_cache.json`) | Ruta alternativa de la caché. El lock se crea al lado como `<archivo>.lock`. Si la ruta queda dentro del repo con otro nombre, agrégala a `.gitignore` |

No hace falta ningún paso manual: el primer script que se ejecute obtiene el token. `auth/get_token.py` sigue este orden:

1. Reutiliza `token_cache.json` (raíz, `0600`) si el token sigue vigente.
2. Si hay `ZOHO_REFRESH_TOKEN`, renueva con `grant_type=refresh_token`.
3. Si no, pide un token con `grant_type=client_credentials` (`ZOHO_SCOPE`, `ZOHO_SOID` opcional) y lo cachea.

Reglas de renovación y errores (`auth/get_token.py`):

- El token se considera vencido 60 s antes de `expires_at`. Ante un 401 de token vencido se pide un token nuevo una sola vez y se reintenta. Si otro proceso lo renovó hace menos de 60 s, se reutiliza ese token.
- Ante un 401 de permisos (`INVALID_OAUTHSCOPE`, `IAM0002`, `UAC_UNAUTHORIZED`) no se renueva el token: se lanza `PermissionError_`.
- Ante un 429 no se renueva el token: se espera `Retry-After` (60 s si falta), se reintenta una vez y después se lanza `RateLimitError`.
- Si Zoho responde HTTP 200 con `{"error": ...}` (por ejemplo `Access Denied` por throttling) o rechaza `client_credentials`, se lanza `TokenRefreshError` con el error exacto de Zoho. Si el error vino de `client_credentials`, el mensaje añade la alternativa con Grant Code. Nunca incluye secretos.

**Alternativa documentada (opcional):** genera un Grant Code (*Self Client > Generate Code*, vigencia 3 minutos) y ejecútalo una vez:

```bash
uv run auth/get_token.py --code "<TU_GRANT_CODE>" --save-refresh --test
```

## 3. Ejecución de scripts

Desde la raíz del repo:

```bash
uv run auth/get_token.py --test          # token enmascarado + origen + prueba de salud
uv run inventory/scan_computers.py
uv run inventory/computer_services.py --offset 0 --limit 25
uv run threats/vulnerabilities.py --page 1 --pagelimit 25
```

Todos los scripts aceptan `--dc` (cambia `ZOHO_DC`) y `--out <archivo.json>` (guarda la respuesta). Ante un error terminan con código 1 y un mensaje en stderr.

Desde **cualquier otro directorio** (las tres formas están verificadas):

```bash
uv run /ruta/al/repo/inventory/scan_computers.py
uv run --project /ruta/al/repo /ruta/al/repo/inventory/scan_computers.py
uv run --directory /ruta/al/repo inventory/scan_computers.py
```

### CLI de `auth/get_token.py`

| Opción | Efecto |
|---|---|
| *(sin opciones)* | Obtiene el token automáticamente y muestra origen, DC, expiración y token enmascarado |
| `--test` | Además prueba `GET /api/1.4/som/summary` |
| `--refresh` | Fuerza un token nuevo (`refresh_token` si existe; si no, `client_credentials`) |
| `--client-credentials [--scope ...] [--soid ...]` | Fuerza `client_credentials` aunque exista `ZOHO_REFRESH_TOKEN` |
| `--code <GRANT_CODE> [--save-refresh] [--show-refresh]` | Canjea un Grant Code. `--save-refresh` guarda `ZOHO_REFRESH_TOKEN` en `.env` con `0600` |
| `--raw` | Imprime el token **sin enmascarar** (solo para pipes; no lo uses en logs) |
| `--dc <dc>` | Data center (por defecto `ZOHO_DC`) |

### Contratos de API (verificados por los tests de cada paquete)

| Script | Endpoint | `Accept` | Parámetros |
|---|---|---|---|
| `inventory/scan_computers.py` | `/dcapi/inventory/viewData/scanComputers` | `application/InventoryMobileAPI.v1+json` | `toolID=2131`; `--page`/`--pagelimit` opcionales |
| `inventory/installed_hardware.py` | `/dcapi/inventory/viewData/hardware` | `application/InventoryMobileAPI.v1+json` | `toolID=2111`; `--page`/`--pagelimit` opcionales |
| `inventory/installed_software.py` | `/dcapi/inventory/viewData/software` | `application/InventoryMobileAPI.v1+json` | `toolID=2121`; `--page`/`--pagelimit` opcionales |
| `inventory/computer_services.py` | `/dcapi/inventory/computers/services` | `application/services.v1+json` | `offset`, `limit`, `searchString` (`--search`) |
| `threats/system_report.py` | `/dcapi/threats/systemreport` | `application/json` (por defecto) | `page`, `pageLimit` |
| `threats/vulnerabilities.py` | `/dcapi/threats/vulnerabilities` | `application/json` | `page`, `pageLimit` |
| `threats/vulnerable_computers.py` | `/dcapi/threats/systemreport/vulnerabilities` | `application/json` | `page`, `pageLimit` |
| `threats/system_misconfigurations.py` | `/dcapi/threats/systemreport/systemmisconfigurations` | `application/json` | `page`, `pageLimit` |
| `threats/vulnerability_details.py` | `/dcapi/threats/detailedinfo/vulnerabilities` | `application/json` | `page`, `pageLimit` (build >= 11.3.2430.01, no MSP) |

La paginación de los tres endpoints `viewData` se envía como `page`/`pagelimit`, pero el fabricante no la documenta. Los 9 data centers (`auth/get_token.py`, `DATA_CENTERS`) usan `accounts.zoho.<dc>` y `endpointcentral.manageengine.<dc>`, con dos excepciones: `cn` usa `accounts.zoho.com.cn` y `ca` usa `accounts.zohocloud.ca`.

## 4. Tests aislados por paquete

Cada paquete tiene su carpeta `test/` con un único archivo de pruebas. No hay tests globales, ni `tests/` ni `conftest.py` en la raíz. Ejecuta siempre los tests por paquete:

```bash
# Unitarios y contratos (sin red, con mocks)
uv run pytest -q auth
uv run pytest -q inventory
uv run pytest -q threats

# Validación en vivo contra tu tenant (requiere ZOHO_CLIENT_ID/SECRET; threats espera 2 s entre llamadas)
uv run pytest -q -m live auth -s
uv run pytest -q -m live inventory -s
uv run pytest -q -m live threats -s

# Informe directo: auth muestra estado del token y salud;
# inventory/threats imprimen la tabla (exit 1 si hay ERROR, SIN PERMISO o RATE LIMIT)
uv run auth/test/test_token.py
uv run inventory/test/test_inventory.py
uv run threats/test/test_threats.py
```

## 5. Estructura

```text
.env                      # credenciales (+ ZOHO_REFRESH_TOKEN opcional), ignorado por Git, 0600
token_cache.json          # access_token cacheado, ignorado por Git, 0600, lock fcntl
pyproject.toml            # dependencias, build hatchling, paquete editable, marcador pytest `live`
uv.lock                   # versiones fijadas (se versiona; .gitignore usa `*.lock` + `!uv.lock`)
auth/                     # fuente única de OAuth 2.0
  get_token.py            #   cache -> refresh_token -> client_credentials; 401/429; 9 DCs; CLI enmascarada
  live_check.py           #   clasificación CON DATOS / VACIO / SIN PERMISO / RATE LIMIT / ERROR
  test/test_token.py      #   tests (pytest) del paquete
inventory/                # 4 scripts de Inventario (from auth.get_token import api_get)
  scan_computers.py  installed_hardware.py  installed_software.py  computer_services.py
  test/test_inventory.py
threats/                  # 5 scripts de Vulnerabilidades (from auth.get_token import api_get)
  system_report.py  vulnerabilities.py  vulnerable_computers.py  system_misconfigurations.py  vulnerability_details.py
  test/test_threats.py
```

**Nuevo paquete `nombre/`:** crea `nombre/__init__.py` y los scripts. Cada script declara `ENDPOINT`, `ACCEPT`, `REQUIRED_PARAMS`, `SAMPLE_PARAMS` y `main()`, e importa `from auth.get_token import api_get`. Agrega `nombre/test/__init__.py` y `nombre/test/test_nombre.py`. Por último, añade `"nombre"` a `[tool.hatch.build.targets.wheel] packages` y ejecuta `uv sync`.

## 6. Seguridad

- `.gitignore` excluye `.env`, `token_cache.json`, `*.lock` (salvo `uv.lock`), `.pytest_cache/`, `.venv`, `__pycache__/`, y los metadatos locales de SO e IDE (`.DS_Store`, `.idea/`).
- `token_cache.json` y el `.env` que escribe `--save-refresh` se guardan con permiso `0600`. La caché se escribe de forma atómica (archivo temporal + `os.replace`) bajo `fcntl.flock`.
- La caché guarda un hash SHA-256 de `ZOHO_CLIENT_ID`, no el valor. Si cambia el Client ID o el DC, la caché se invalida.
- La consola muestra los tokens enmascarados. Solo `--raw` y `--show-refresh` los imprimen completos.
- Los mensajes de error recortan el cuerpo HTTP a 300 caracteres y nunca incluyen `client_secret`.

## 7. Decisiones de diseño (ADR)

**Regla fija del proyecto:** todo cambio de código, configuración o estructura se documenta en este `README.md` en el mismo cambio: estructura, comandos, variables, contratos y, si es una decisión de diseño, un ADR nuevo.

- **ADR-001: Self Client + caché con lock.** Self Client es el flujo oficial de Endpoint Central Cloud. El token se cachea con `fcntl.flock` y escritura atómica para respetar el throttling de Zoho (máx. 10 solicitudes de `access_token` cada 10 min). El `refresh_token` con Grant Code queda como opción prioritaria pero ya no es obligatorio (ver ADR-004).
- **ADR-002 (2026-12-02, reemplazado):** módulos `0N_` totalmente independientes, cada uno con su propio cliente OAuth duplicado.
- **ADR-003 (2026-12-02): paquetes PEP 8 y fuente única de OAuth.** Reemplaza a ADR-002.
  - *Contexto:* con ADR-002 la lógica OAuth estaba triplicada (`get_token.py`, `inventory_client.py`, `threats_client.py`), y los prefijos `0N_` impedían importar los scripts de forma normal.
  - *Decisión:* carpetas `auth/`, `inventory/` y `threats/` con `__init__.py`. Se descartó `token/` porque choca con el módulo `token` de la librería estándar. Los scripts no llevan prefijo numérico. El proyecto se instala en modo editable con `uv` y `hatchling`, sin `src/`. `auth/get_token.py` es la única implementación de OAuth, y la clasificación de respuestas vive en `auth/live_check.py`.
  - *Consecuencias:* una corrección de seguridad se hace en un solo lugar, y los tests importan los scripts como módulos normales. A cambio, `inventory` y `threats` dependen de `auth`; los tests de cada carpeta verifican que no importen nada más del repo. Si se agrega un paquete nuevo, hay que declararlo en `pyproject.toml`.
- **ADR-004 (2026-12-02): token automático con `client_credentials` como respaldo.**
  - *Contexto:* el usuario no quiere pasos manuales (Grant Code) para obtener el primer token.
  - *Decisión:* `get_access_token()` usa `ZOHO_REFRESH_TOKEN` si existe. Si no, pide `grant_type=client_credentials` con `ZOHO_SCOPE` (o el valor por defecto) y `ZOHO_SOID` opcional, y lo guarda en la misma caché con lock y `0600`. Se eliminó el script de resumen general de inventario, y los tests pasaron a `<paquete>/test/`.
  - *Verificado (2026-12-02):* en el tenant (DC `com`), `client_credentials` con el scope por defecto y sin `ZOHO_SOID` entregó un token válido. Los 9 endpoints respondieron `CON DATOS` en los tests `-m live`. ManageEngine documenta este flujo para Endpoint Central Cloud: [Self Client – Client Credentials Flow](https://www.manageengine.com/products/desktop-central/help/api/cloud/oauth-authentication-self-client-client-credentials-flow.html). Esa página indica que `soid` solo es obligatorio en algunas apps de Zoho. Si otro tenant exige `ZOHO_SOID` o rechaza el grant, el mensaje muestra el error exacto de Zoho y sigue disponible la alternativa con Grant Code.
- **Tests:** cada paquete tiene `test/` (con `__init__.py`), pytest usa su `import-mode` por defecto y los paquetes se resuelven por la instalación editable. Sin `testpaths` global y sin `conftest.py`.
