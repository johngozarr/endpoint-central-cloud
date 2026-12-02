#!/usr/bin/env python3
"""
Cliente OAuth 2.0 para ManageEngine Endpoint Central Cloud (fuente unica del token).

Cualquier script obtiene el token solo, sin pasos manuales:
  - Si hay cache vigente (token_cache.json en la raiz), la reutiliza.
  - Si hay ZOHO_REFRESH_TOKEN en el .env de la raiz, renueva con grant_type=refresh_token (prioridad).
  - Si no, solicita grant_type=client_credentials con ZOHO_SCOPE (o DEFAULT_SCOPE) y ZOHO_SOID opcional.

Uso:
  uv run auth/get_token.py                     # muestra el token enmascarado y su origen
  uv run auth/get_token.py --test              # ademas prueba GET /api/1.4/som/summary
  uv run auth/get_token.py --code "1000.x.y" --save-refresh   # opcional: bootstrap con Grant Code
  uv run inventory/scan_computers.py           # el token se obtiene automaticamente
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import stat
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import requests
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
# .env y token_cache.json viven en la raiz del repo; los paquetes inventory y threats
# los usan a traves de auth.get_token (fuente unica de OAuth).
ROOT_DIR = BASE_DIR.parent
ENV_FILE = ROOT_DIR / ".env"
DEFAULT_CACHE_FILE = ROOT_DIR / "token_cache.json"

DATA_CENTERS: dict[str, dict[str, str]] = {
    "com": {
        "accounts": "https://accounts.zoho.com",
        "api": "https://endpointcentral.manageengine.com",
    },
    "eu": {
        "accounts": "https://accounts.zoho.eu",
        "api": "https://endpointcentral.manageengine.eu",
    },
    "in": {
        "accounts": "https://accounts.zoho.in",
        "api": "https://endpointcentral.manageengine.in",
    },
    "com.au": {
        "accounts": "https://accounts.zoho.com.au",
        "api": "https://endpointcentral.manageengine.com.au",
    },
    "cn": {
        "accounts": "https://accounts.zoho.com.cn",
        "api": "https://endpointcentral.manageengine.cn",
    },
    "jp": {
        "accounts": "https://accounts.zoho.jp",
        "api": "https://endpointcentral.manageengine.jp",
    },
    "ca": {
        "accounts": "https://accounts.zohocloud.ca",
        "api": "https://endpointcentral.manageengine.ca",
    },
    "uk": {
        "accounts": "https://accounts.zoho.uk",
        "api": "https://endpointcentral.manageengine.uk",
    },
    "sa": {
        "accounts": "https://accounts.zoho.sa",
        "api": "https://endpointcentral.manageengine.sa",
    },
}

EXPIRY_BUFFER_SECONDS = 60
DEFAULT_SCOPE = (
    "DesktopCentralCloud.Common.READ,"
    "DesktopCentralCloud.Inventory.READ,"
    "DesktopCentralCloud.VulnerabilityMgmt.READ"
)
MIN_REFRESH_INTERVAL_SECONDS = 60
DEFAULT_RETRY_AFTER_SECONDS = 60
MAX_ERROR_BODY_CHARS = 300

NON_REFRESHABLE_401_MARKERS = (
    "INVALID_OAUTHSCOPE",
    "IAM0002",
    "UAC_UNAUTHORIZED",
)


class AuthConfigError(RuntimeError):
    """Faltan ZOHO_CLIENT_ID o ZOHO_CLIENT_SECRET en el .env de la raiz."""


class TokenRefreshError(RuntimeError):
    """Fallo al solicitar o renovar el token OAuth (incluye throttling de Zoho)."""


class PermissionError_(RuntimeError):
    """Error HTTP 401 por rol insuficiente o scope faltante (no debe refrescar token)."""


class RateLimitError(RuntimeError):
    """Error por rate limit de la API (HTTP 429 o periodo de bloqueo)."""


class ApiError(RuntimeError):
    """Error HTTP o respuesta invalida desde Endpoint Central Cloud."""


def mask_secret(value: str, visible: int = 6) -> str:
    """Enmascara tokens y secretos para salida segura en consola."""
    if not value:
        return ""
    if len(value) <= visible + 4:
        return f"{value[:3]}…"
    return f"{value[:visible]}…{value[-4:]}"


def _truncate(text: str, limit: int = MAX_ERROR_BODY_CHARS) -> str:
    clean = " ".join(text.split())
    return clean if len(clean) <= limit else f"{clean[:limit]}…"


def _client_fingerprint(client_id: str) -> str:
    return hashlib.sha256(client_id.encode("utf-8")).hexdigest()[:16]


def get_cache_path() -> Path:
    custom = os.environ.get("ZOHO_TOKEN_CACHE", "").strip()
    return Path(custom).expanduser() if custom else DEFAULT_CACHE_FILE


def get_dc_urls(dc: str) -> dict[str, str]:
    normalized = dc.lower().lstrip(".")
    if normalized not in DATA_CENTERS:
        valid = ", ".join(DATA_CENTERS.keys())
        raise ValueError(f"Data center no valido '{dc}'. Usa uno de: {valid}")
    return DATA_CENTERS[normalized]


@contextmanager
def _cache_lock(cache_path: Path) -> Iterator[None]:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = cache_path.with_name(f"{cache_path.name}.lock")
    with lock_path.open("a+", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def load_cache(cache_path: Path | None = None) -> dict[str, Any]:
    path = cache_path or get_cache_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def save_cache(data: dict[str, Any], cache_path: Path | None = None) -> None:
    """Escritura atomica (tmp + os.replace) con permiso 0600."""
    path = cache_path or get_cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(data, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".token_cache_", suffix=".tmp", dir=str(path.parent))
    try:
        os.chmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
            tmp_file.write(serialized)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def persist_refresh_token_to_env(refresh_token: str, env_path: Path = ENV_FILE) -> bool:
    """Escribe o actualiza ZOHO_REFRESH_TOKEN en .env (raiz)."""
    if not refresh_token:
        return False
    lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
    found = False
    new_lines: list[str] = []
    for line in lines:
        if line.strip().startswith("ZOHO_REFRESH_TOKEN="):
            new_lines.append(f"ZOHO_REFRESH_TOKEN={refresh_token}")
            found = True
        else:
            new_lines.append(line)
    if not found:
        new_lines.append(f"ZOHO_REFRESH_TOKEN={refresh_token}")
    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    try:
        os.chmod(env_path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return True


def _post_token(accounts_url: str, params: dict[str, str]) -> dict[str, Any]:
    url = f"{accounts_url}/oauth/v2/token"
    try:
        resp = requests.post(url, data=params, timeout=30)
    except requests.RequestException as exc:
        raise TokenRefreshError(f"Error de red al solicitar token en {url}: {exc}") from exc

    try:
        payload = resp.json()
    except ValueError as exc:
        raise TokenRefreshError(
            f"Respuesta no JSON (HTTP {resp.status_code}): {_truncate(resp.text)}"
        ) from exc

    if not isinstance(payload, dict):
        raise TokenRefreshError(f"Respuesta inesperada de Zoho OAuth: {_truncate(str(payload))}")

    if "error" in payload:
        err = str(payload.get("error", ""))
        desc = str(payload.get("error_description", ""))
        combined = f"{err} {desc}".lower()
        if "access denied" in combined or "too many requests" in combined:
            raise TokenRefreshError(
                f"Throttling de Zoho OAuth (HTTP {resp.status_code}): {err} - {desc}".strip()
            )
        raise TokenRefreshError(f"Zoho OAuth devolvio error '{err}': {desc}".strip())

    if not resp.ok:
        raise TokenRefreshError(
            f"Error HTTP {resp.status_code} al solicitar token: {_truncate(resp.text)}"
        )

    if "access_token" not in payload:
        raise TokenRefreshError(f"Respuesta sin access_token: {_truncate(str(payload))}")

    return payload


def _is_cache_valid(cache: dict[str, Any], dc: str, client_id: str, now: int) -> bool:
    cached_token = cache.get("access_token")
    try:
        expires_at = int(cache.get("expires_at", 0))
    except (TypeError, ValueError):
        return False
    return bool(
        cached_token
        and cache.get("dc") == dc
        and cache.get("client_id_hash") == _client_fingerprint(client_id)
        and now < (expires_at - EXPIRY_BUFFER_SECONDS)
    )


def exchange_authorization_code(
    code: str,
    client_id: str,
    client_secret: str,
    dc: str = "com",
    cache_path: Path | None = None,
    save_refresh: bool = False,
    env_path: Path = ENV_FILE,
) -> dict[str, Any]:
    """Intercambia un Grant/Authorization Code por access_token y refresh_token."""
    urls = get_dc_urls(dc)
    path = cache_path or get_cache_path()
    payload = _post_token(
        urls["accounts"],
        {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
        },
    )
    now = int(time.time())
    expires_in = int(payload.get("expires_in", 3600))
    with _cache_lock(path):
        cache = load_cache(path)
        refresh_token = payload.get("refresh_token", cache.get("refresh_token", ""))
        cache.update(
            {
                "dc": dc,
                "client_id_hash": _client_fingerprint(client_id),
                "grant_type": "authorization_code",
                "access_token": payload["access_token"],
                "refresh_token": refresh_token,
                "token_type": payload.get("token_type", "Bearer"),
                "api_domain": payload.get("api_domain", ""),
                "expires_in": expires_in,
                "fetched_at": now,
                "expires_at": now + expires_in,
            }
        )
        save_cache(cache, path)
    if save_refresh and refresh_token:
        persist_refresh_token_to_env(refresh_token, env_path=env_path)
    return cache


def refresh_access_token(
    refresh_token: str,
    client_id: str,
    client_secret: str,
    dc: str = "com",
    cache_path: Path | None = None,
) -> dict[str, Any]:
    """Genera un nuevo access_token usando un refresh_token existente (asume lock adquirido)."""
    urls = get_dc_urls(dc)
    path = cache_path or get_cache_path()
    payload = _post_token(
        urls["accounts"],
        {
            "grant_type": "refresh_token",
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
        },
    )
    now = int(time.time())
    expires_in = int(payload.get("expires_in", 3600))
    cache = load_cache(path)
    cache.update(
        {
            "dc": dc,
            "client_id_hash": _client_fingerprint(client_id),
            "grant_type": "refresh_token",
            "access_token": payload["access_token"],
            "refresh_token": refresh_token,
            "token_type": payload.get("token_type", "Bearer"),
            "api_domain": payload.get("api_domain", cache.get("api_domain", "")),
            "expires_in": expires_in,
            "fetched_at": now,
            "expires_at": now + expires_in,
        }
    )
    save_cache(cache, path)
    return cache


def _client_credentials_locked(
    scope: str,
    client_id: str,
    client_secret: str,
    dc: str,
    path: Path,
    soid: str | None = None,
) -> dict[str, Any]:
    """POST grant_type=client_credentials y guarda la cache (asume lock adquirido)."""
    params = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": scope,
    }
    if soid:
        params["soid"] = soid
    payload = _post_token(get_dc_urls(dc)["accounts"], params)
    now = int(time.time())
    expires_in = int(payload.get("expires_in", 3600))
    cache = load_cache(path)
    cache.pop("refresh_token", None)
    cache.update(
        {
            "dc": dc,
            "client_id_hash": _client_fingerprint(client_id),
            "grant_type": "client_credentials",
            "access_token": payload["access_token"],
            "token_type": payload.get("token_type", "Bearer"),
            "api_domain": payload.get("api_domain", ""),
            "expires_in": expires_in,
            "fetched_at": now,
            "expires_at": now + expires_in,
        }
    )
    save_cache(cache, path)
    return cache


def get_client_credentials_token(
    scope: str,
    client_id: str,
    client_secret: str,
    dc: str = "com",
    soid: str | None = None,
    cache_path: Path | None = None,
) -> dict[str, Any]:
    """Obtiene un access_token con Client Credentials Flow y lo guarda en la cache (con lock)."""
    path = cache_path or get_cache_path()
    with _cache_lock(path):
        return _client_credentials_locked(scope, client_id, client_secret, dc, path, soid)


def get_access_token(
    dc: str | None = None,
    force_refresh: bool = False,
    cache_path: Path | None = None,
) -> str:
    """
    Devuelve un access_token valido de forma segura frente a concurrencia (flock + doble verificacion).

    Orden de obtencion cuando la cache no esta vigente (o ``force_refresh`` tras un 401 de token):
      1. ``ZOHO_REFRESH_TOKEN`` del .env (o el de la cache) -> grant_type=refresh_token.
      2. Sin refresh token -> grant_type=client_credentials con ``ZOHO_SCOPE``
         (por defecto ``DEFAULT_SCOPE``) y ``ZOHO_SOID`` opcional.
    """
    load_dotenv(ENV_FILE)
    client_id = os.environ.get("ZOHO_CLIENT_ID", "").strip()
    client_secret = os.environ.get("ZOHO_CLIENT_SECRET", "").strip()
    active_dc = (dc or os.environ.get("ZOHO_DC", "com")).strip()

    if not client_id or not client_secret:
        raise AuthConfigError("Faltan ZOHO_CLIENT_ID o ZOHO_CLIENT_SECRET en .env (raiz).")

    path = cache_path or get_cache_path()
    cache = load_cache(path)
    if not force_refresh and _is_cache_valid(cache, active_dc, client_id, int(time.time())):
        return cache["access_token"]

    with _cache_lock(path):
        now = int(time.time())
        cache = load_cache(path)
        if _is_cache_valid(cache, active_dc, client_id, now):
            if not force_refresh:
                return cache["access_token"]
            # Otro proceso acaba de renovar: evita refrescos en rafaga (Zoho: 10 cada 10 min).
            try:
                if now - int(cache.get("fetched_at", 0)) < MIN_REFRESH_INTERVAL_SECONDS:
                    return cache["access_token"]
            except (TypeError, ValueError):
                pass

        refresh_token = os.environ.get("ZOHO_REFRESH_TOKEN", "").strip() or cache.get(
            "refresh_token", ""
        )
        if refresh_token:
            return refresh_access_token(
                refresh_token=refresh_token,
                client_id=client_id,
                client_secret=client_secret,
                dc=active_dc,
                cache_path=path,
            )["access_token"]

        scope = os.environ.get("ZOHO_SCOPE", "").strip() or DEFAULT_SCOPE
        soid = os.environ.get("ZOHO_SOID", "").strip() or None
        try:
            return _client_credentials_locked(
                scope, client_id, client_secret, active_dc, path, soid
            )["access_token"]
        except TokenRefreshError as exc:
            raise TokenRefreshError(
                f"client_credentials rechazado por Zoho: {exc}. "
                "Alternativa documentada: genera un Grant Code (Self Client) y ejecuta "
                'uv run auth/get_token.py --code "TU_GRANT_CODE" --save-refresh'
            ) from exc


def get_auth_headers(
    dc: str | None = None,
    force_refresh: bool = False,
    accept: str | None = None,
    cache_path: Path | None = None,
) -> dict[str, str]:
    """Devuelve encabezados autenticados listos para Endpoint Central Cloud."""
    token = get_access_token(dc=dc, force_refresh=force_refresh, cache_path=cache_path)
    headers = {
        "Authorization": f"Zoho-oauthtoken {token}",
        "Accept": accept or "application/json",
    }
    customer_id = os.environ.get("ECC_CUSTOMER_ID", "").strip()
    if customer_id:
        headers["X-Customer"] = customer_id
    return headers


def _is_permission_401(body_text: str) -> bool:
    upper = body_text.upper()
    return any(marker in upper for marker in NON_REFRESHABLE_401_MARKERS)


def _parse_retry_after(resp: requests.Response) -> float:
    raw = resp.headers.get("Retry-After", "").strip()
    if raw:
        try:
            return max(0.0, float(raw))
        except ValueError:
            pass
    return float(DEFAULT_RETRY_AFTER_SECONDS)


def api_get(
    endpoint: str,
    params: dict[str, Any] | None = None,
    accept: str | None = None,
    dc: str | None = None,
    cache_path: Path | None = None,
) -> Any:
    """
    Ejecuta GET autenticado contra Endpoint Central Cloud.
    - Cabecera Accept configurable por endpoint.
    - 401 de permisos/scope (UAC_UNAUTHORIZED / IAM0002 / INVALID_OAUTHSCOPE): PermissionError_ sin refresh.
    - 401 de token expirado: maximo 1 refresh y 1 reintento.
    - 429: respeta Retry-After (o 60s), reintenta 1 vez y luego lanza RateLimitError.
    """
    load_dotenv(ENV_FILE)
    active_dc = (dc or os.environ.get("ZOHO_DC", "com")).strip()
    base_url = get_dc_urls(active_dc)["api"]
    url = f"{base_url}{endpoint}"
    clean_params = {k: v for k, v in (params or {}).items() if v is not None}

    def _do_get(force_refresh: bool = False) -> requests.Response:
        req_headers = get_auth_headers(
            dc=active_dc,
            force_refresh=force_refresh,
            accept=accept,
            cache_path=cache_path,
        )
        try:
            return requests.get(url, headers=req_headers, params=clean_params, timeout=30)
        except requests.RequestException as exc:
            raise ApiError(f"Error de red en GET {endpoint}: {exc}") from exc

    resp = _do_get(force_refresh=False)

    if resp.status_code == 429:
        wait_seconds = _parse_retry_after(resp)
        time.sleep(wait_seconds)
        resp = _do_get(force_refresh=False)
        if resp.status_code == 429:
            raise RateLimitError(
                f"Rate limit (HTTP 429) en GET {endpoint}: {_truncate(resp.text)}"
            )

    if resp.status_code == 401:
        if _is_permission_401(resp.text):
            raise PermissionError_(
                f"Sin permisos o scope faltante (HTTP 401) en GET {endpoint}: {_truncate(resp.text)}"
            )
        resp = _do_get(force_refresh=True)
        if resp.status_code == 429:
            raise RateLimitError(
                f"Rate limit (HTTP 429) en GET {endpoint}: {_truncate(resp.text)}"
            )
        if resp.status_code == 401:
            if _is_permission_401(resp.text):
                raise PermissionError_(
                    f"Sin permisos o scope faltante (HTTP 401) en GET {endpoint}: {_truncate(resp.text)}"
                )
            raise ApiError(
                f"Error HTTP 401 tras refrescar token en GET {endpoint}: {_truncate(resp.text)}"
            )

    if not resp.ok:
        raise ApiError(
            f"Error HTTP {resp.status_code} en GET {endpoint}: {_truncate(resp.text)}"
        )

    try:
        return resp.json()
    except ValueError as exc:
        raise ApiError(
            f"Respuesta no JSON en GET {endpoint}: {_truncate(resp.text)}"
        ) from exc


def test_api_connection(dc: str | None = None, cache_path: Path | None = None) -> Any:
    """Prueba de salud llamando a GET /api/1.4/som/summary (scope DesktopCentralCloud.Common.READ).

    Si ``dc`` es None se usa ZOHO_DC (o 'com'), igual que ``api_get``.
    """
    return api_get("/api/1.4/som/summary", dc=dc, cache_path=cache_path)


def main() -> int:
    load_dotenv(ENV_FILE)
    parser = argparse.ArgumentParser(
        description="Obtiene, cachea y renueva tokens OAuth 2.0 para Endpoint Central Cloud."
    )
    parser.add_argument(
        "--dc",
        default=os.environ.get("ZOHO_DC", "com"),
        help="Data center (com, eu, in, com.au, cn, jp, ca, uk, sa). Default: ZOHO_DC o 'com'.",
    )
    parser.add_argument(
        "--code",
        help="Grant Code de Zoho API Console (Self Client > Generate Code, vigencia 3 min).",
    )
    parser.add_argument(
        "--save-refresh",
        action="store_true",
        help="Con --code, guarda ZOHO_REFRESH_TOKEN automaticamente en .env (raiz).",
    )
    parser.add_argument(
        "--show-refresh",
        action="store_true",
        help="Con --code, muestra el refresh_token completo en consola.",
    )
    parser.add_argument(
        "--refresh",
        action="store_true",
        help="Fuerza un token nuevo (refresh_token si existe; si no, client_credentials).",
    )
    parser.add_argument(
        "--client-credentials",
        action="store_true",
        help="Fuerza client_credentials aunque exista ZOHO_REFRESH_TOKEN.",
    )
    parser.add_argument(
        "--scope",
        help="Scopes para client_credentials. Default: ZOHO_SCOPE o DEFAULT_SCOPE.",
    )
    parser.add_argument(
        "--soid",
        help="Opcional para client_credentials: {servicename}.{zsoid}. Default: ZOHO_SOID.",
    )
    parser.add_argument(
        "--test",
        action="store_true",
        help="Prueba el token llamando a GET /api/1.4/som/summary.",
    )
    parser.add_argument(
        "--raw",
        action="store_true",
        help="Imprime solo el access_token sin enmascarar (util para pipes).",
    )
    args = parser.parse_args()

    client_id = os.environ.get("ZOHO_CLIENT_ID", "").strip()
    client_secret = os.environ.get("ZOHO_CLIENT_SECRET", "").strip()
    if not client_id or not client_secret:
        print(
            "Error: configura ZOHO_CLIENT_ID y ZOHO_CLIENT_SECRET en .env (raiz)",
            file=sys.stderr,
        )
        return 1

    try:
        if args.code:
            data = exchange_authorization_code(
                code=args.code.strip(),
                client_id=client_id,
                client_secret=client_secret,
                dc=args.dc,
                save_refresh=args.save_refresh,
            )
            token = data["access_token"]
            source = (
                "authorization_code (refresh_token guardado en cache y .env)"
                if args.save_refresh
                else "authorization_code (guardado en token_cache.json)"
            )
        elif args.client_credentials:
            data = get_client_credentials_token(
                scope=(args.scope or os.environ.get("ZOHO_SCOPE", "") or DEFAULT_SCOPE).strip(),
                client_id=client_id,
                client_secret=client_secret,
                dc=args.dc,
                soid=args.soid or os.environ.get("ZOHO_SOID", "").strip() or None,
            )
            token = data["access_token"]
            source = "client_credentials (forzado)"
        else:
            token = get_access_token(dc=args.dc, force_refresh=args.refresh)
            data = load_cache()
            source = f"automatico ({data.get('grant_type', 'refresh_token')})"

        if args.raw:
            print(token)
        else:
            remaining = max(0, int(data.get("expires_at", 0)) - int(time.time()))
            print(f"Origen:        {source}")
            print(f"Data Center:   {args.dc} ({get_dc_urls(args.dc)['api']})")
            print(f"Expira en:     ~{remaining} segundos")
            print(f"Access Token:  {mask_secret(token)}")
            if data.get("refresh_token") and args.code:
                shown_refresh = (
                    data["refresh_token"]
                    if args.show_refresh
                    else mask_secret(data["refresh_token"])
                )
                print(f"Refresh Token: {shown_refresh}")
                if not args.save_refresh:
                    print(
                        "Tip: usa --save-refresh (o copia el valor con --show-refresh) "
                        "en ZOHO_REFRESH_TOKEN dentro de .env (raiz)."
                    )

        if args.test:
            print("\nProbando conexion con Endpoint Central Cloud (/api/1.4/som/summary)...")
            result = test_api_connection(dc=args.dc)
            print(json.dumps(result, indent=2, ensure_ascii=False))

        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
