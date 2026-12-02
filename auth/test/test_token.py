"""Tests aislados del paquete auth (OAuth: refresh_token y client_credentials, cache, concurrencia,
401/429, 9 DCs, CLI enmascarada y live_check).

No importa codigo de inventory ni de threats.

Uso:
  uv run pytest -q auth                      # sin red (mocks)
  uv run pytest -q -m live auth -s           # prueba de salud real (/api/1.4/som/summary)
  uv run auth/test/test_token.py             # estado del token enmascarado + salud (exit 1 si falla)
"""

from __future__ import annotations

import ast
import json
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent

from auth import get_token  # paquete editable instalado por `uv sync`
from auth.live_check import FAILURE_STATUSES, Row, classify_payload, print_report

try:
    import pytest
except ImportError:  # pragma: no cover - permite ejecutar como script sin pytest instalado
    pytest = None  # type: ignore[assignment]


class _FakeResponse:
    def __init__(
        self,
        status_code: int = 200,
        json_data: dict | list | None = None,
        text: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self._json_data = json_data
        self.text = text if text is not None else json.dumps(json_data or {})
        self.headers = headers or {}

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300

    def json(self):
        if self._json_data is None:
            raise ValueError("No JSON")
        return self._json_data


def _seed_cache(cache_path: Path, *, expires_at: int, fetched_at: int | None = None) -> None:
    now = int(time.time())
    get_token.save_cache(
        {
            "dc": "com",
            "client_id_hash": get_token._client_fingerprint("1000.TESTCLIENT"),
            "access_token": "1000.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "refresh_token": "1000.refresh_token_test",
            "expires_in": 3600,
            "fetched_at": fetched_at if fetched_at is not None else now - 300,
            "expires_at": expires_at,
        },
        cache_path,
    )


if pytest is not None:

    @pytest.fixture
    def token_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        cache_path = tmp_path / "token_cache.json"
        monkeypatch.setenv("ZOHO_CLIENT_ID", "1000.TESTCLIENT")
        monkeypatch.setenv("ZOHO_CLIENT_SECRET", "test_secret")
        monkeypatch.setenv("ZOHO_REFRESH_TOKEN", "1000.refresh_token_test")
        monkeypatch.setenv("ZOHO_DC", "com")
        monkeypatch.setenv("ZOHO_TOKEN_CACHE", str(cache_path))
        # Valores vacios explicitos: load_dotenv no los sobrescribe con el .env real.
        monkeypatch.setenv("ZOHO_SCOPE", "")
        monkeypatch.setenv("ZOHO_SOID", "")
        return cache_path

    @pytest.fixture
    def cc_env(token_env: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        """Entorno sin ZOHO_REFRESH_TOKEN: el token debe salir de client_credentials."""
        monkeypatch.setenv("ZOHO_REFRESH_TOKEN", "")
        return token_env

    def test_valid_cache_makes_zero_token_requests(token_env: Path) -> None:
        _seed_cache(token_env, expires_at=int(time.time()) + 1800)
        with mock.patch("auth.get_token.requests.post") as mock_post:
            token = get_token.get_access_token(dc="com", cache_path=token_env)
            assert token.startswith("1000.aaaa")
            mock_post.assert_not_called()

    def test_expired_cache_triggers_single_refresh(token_env: Path) -> None:
        _seed_cache(token_env, expires_at=int(time.time()) - 10)
        fake_resp = _FakeResponse(
            200,
            {"access_token": "1000.newtoken111111111111111111111111.22222222222222222222222222222222", "expires_in": 3600},
        )
        with mock.patch("auth.get_token.requests.post", return_value=fake_resp) as mock_post:
            token = get_token.get_access_token(dc="com", cache_path=token_env)
            assert token.startswith("1000.newtoken")
            assert mock_post.call_count == 1
            assert mock_post.call_args.kwargs["data"]["grant_type"] == "refresh_token"

    def test_corrupt_cache_is_recovered_via_refresh(token_env: Path) -> None:
        token_env.write_text("{json corrupto", encoding="utf-8")
        fake_resp = _FakeResponse(200, {"access_token": "1000.recovered", "expires_in": 3600})
        with mock.patch("auth.get_token.requests.post", return_value=fake_resp) as mock_post:
            token = get_token.get_access_token(dc="com", cache_path=token_env)
            assert token == "1000.recovered"
            assert mock_post.call_count == 1
            assert json.loads(token_env.read_text(encoding="utf-8"))["access_token"] == "1000.recovered"

    def test_missing_client_credentials_raises_auth_config_error(
        token_env: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ZOHO_CLIENT_SECRET", "")
        with mock.patch("auth.get_token.requests.post") as mock_post:
            with pytest.raises(get_token.AuthConfigError):
                get_token.get_access_token(dc="com", cache_path=token_env)
        mock_post.assert_not_called()

    # ----------------------------------------------------- flujo automatico client_credentials
    def test_no_refresh_token_uses_client_credentials_with_default_scope(cc_env: Path) -> None:
        ok = _FakeResponse(200, {"access_token": "1000.cc_token", "expires_in": 3600})
        with mock.patch("auth.get_token.requests.post", return_value=ok) as mock_post:
            token = get_token.get_access_token(dc="com", cache_path=cc_env)
        assert token == "1000.cc_token"
        assert mock_post.call_count == 1
        assert mock_post.call_args.args[0] == "https://accounts.zoho.com/oauth/v2/token"
        data = mock_post.call_args.kwargs["data"]
        assert data["grant_type"] == "client_credentials"
        assert data["scope"] == get_token.DEFAULT_SCOPE == (
            "DesktopCentralCloud.Common.READ,DesktopCentralCloud.Inventory.READ,"
            "DesktopCentralCloud.VulnerabilityMgmt.READ"
        )
        assert "soid" not in data
        cache = json.loads(cc_env.read_text(encoding="utf-8"))
        assert cache["grant_type"] == "client_credentials" and "refresh_token" not in cache
        assert stat.S_IMODE(cc_env.stat().st_mode) == 0o600

    def test_client_credentials_uses_scope_and_soid_from_env(
        cc_env: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ZOHO_SCOPE", "DesktopCentralCloud.Inventory.READ")
        monkeypatch.setenv("ZOHO_SOID", "DesktopCentralCloud.123456")
        ok = _FakeResponse(200, {"access_token": "1000.cc_token", "expires_in": 3600})
        with mock.patch("auth.get_token.requests.post", return_value=ok) as mock_post:
            get_token.get_access_token(dc="com", cache_path=cc_env)
        data = mock_post.call_args.kwargs["data"]
        assert data["scope"] == "DesktopCentralCloud.Inventory.READ"
        assert data["soid"] == "DesktopCentralCloud.123456"

    def test_client_credentials_cache_is_reused_then_renewed_on_expiry(cc_env: Path) -> None:
        first = _FakeResponse(200, {"access_token": "1000.cc_first", "expires_in": 3600})
        second = _FakeResponse(200, {"access_token": "1000.cc_second", "expires_in": 3600})
        with mock.patch("auth.get_token.requests.post", side_effect=[first, second]) as mock_post:
            assert get_token.get_access_token(dc="com", cache_path=cc_env) == "1000.cc_first"
            assert get_token.get_access_token(dc="com", cache_path=cc_env) == "1000.cc_first"
            assert mock_post.call_count == 1  # cache vigente: 0 POST adicionales
            cache = json.loads(cc_env.read_text(encoding="utf-8"))
            cache["expires_at"] = int(time.time()) - 1
            get_token.save_cache(cache, cc_env)
            assert get_token.get_access_token(dc="com", cache_path=cc_env) == "1000.cc_second"
        assert mock_post.call_count == 2
        assert mock_post.call_args.kwargs["data"]["grant_type"] == "client_credentials"

    def test_refresh_token_has_priority_over_client_credentials(token_env: Path) -> None:
        ok = _FakeResponse(200, {"access_token": "1000.from_refresh", "expires_in": 3600})
        with mock.patch("auth.get_token.requests.post", return_value=ok) as mock_post:
            get_token.get_access_token(dc="com", cache_path=token_env)
        assert mock_post.call_args.kwargs["data"]["grant_type"] == "refresh_token"

    @pytest.mark.parametrize(
        "zoho_error",
        [
            {"error": "invalid_client"},
            {"error": "unsupported_grant_type"},
            {"error": "invalid_scope", "error_description": "soid is required"},
        ],
    )
    def test_client_credentials_zoho_error_is_reported_without_secrets(
        cc_env: Path, zoho_error: dict
    ) -> None:
        with mock.patch(
            "auth.get_token.requests.post", return_value=_FakeResponse(200, zoho_error)
        ) as mock_post:
            with pytest.raises(get_token.TokenRefreshError) as exc_info:
                get_token.get_access_token(dc="com", cache_path=cc_env)
        msg = str(exc_info.value)
        assert zoho_error["error"] in msg
        assert zoho_error.get("error_description", "") in msg
        assert "test_secret" not in msg and "1000.TESTCLIENT" not in msg
        assert "--code" in msg  # alternativa documentada
        assert mock_post.call_count == 1
        assert not cc_env.exists()

    def test_generic_401_with_client_credentials_requests_new_token_once(cc_env: Path) -> None:
        now = int(time.time())
        get_token.save_cache(
            {
                "dc": "com",
                "client_id_hash": get_token._client_fingerprint("1000.TESTCLIENT"),
                "grant_type": "client_credentials",
                "access_token": "1000.cc_old",
                "expires_in": 3600,
                "fetched_at": now - 300,
                "expires_at": now + 1800,
            },
            cc_env,
        )
        new_tok = _FakeResponse(200, {"access_token": "1000.cc_new", "expires_in": 3600})
        with (
            mock.patch(
                "auth.get_token.requests.get",
                side_effect=[_FakeResponse(401, {"code": "INVALID_OAUTHTOKEN"}), _FakeResponse(200, {"ok": 1})],
            ) as mock_get,
            mock.patch("auth.get_token.requests.post", return_value=new_tok) as mock_post,
        ):
            assert get_token.api_get("/api/1.4/som/summary", cache_path=cc_env) == {"ok": 1}
        assert mock_post.call_count == 1
        assert mock_post.call_args.kwargs["data"]["grant_type"] == "client_credentials"
        assert mock_get.call_args.kwargs["headers"]["Authorization"] == "Zoho-oauthtoken 1000.cc_new"

    def test_http_200_access_denied_raises_token_refresh_error(token_env: Path) -> None:
        _seed_cache(token_env, expires_at=0)
        throttle_resp = _FakeResponse(
            200,
            {"error": "Access Denied", "error_description": "You have made too many requests continuously."},
        )
        with mock.patch("auth.get_token.requests.post", return_value=throttle_resp) as mock_post:
            with pytest.raises(get_token.TokenRefreshError):
                get_token.get_access_token(dc="com", cache_path=token_env)
            assert mock_post.call_count == 1

    def test_generic_401_refreshes_and_retries_once(token_env: Path) -> None:
        _seed_cache(token_env, expires_at=int(time.time()) + 1800, fetched_at=int(time.time()) - 300)
        first_401 = _FakeResponse(401, {"error_code": "INVALID_OAUTHTOKEN"})
        second_200 = _FakeResponse(200, {"status": "success"})
        refresh_ok = _FakeResponse(200, {"access_token": "1000.refreshed", "expires_in": 3600})
        with (
            mock.patch("auth.get_token.requests.get", side_effect=[first_401, second_200]) as mock_get,
            mock.patch("auth.get_token.requests.post", return_value=refresh_ok) as mock_post,
        ):
            data = get_token.api_get("/api/1.4/som/summary", cache_path=token_env)
            assert data["status"] == "success"
            assert mock_post.call_count == 1
            assert mock_get.call_count == 2

    @pytest.mark.parametrize("marker", ["UAC_UNAUTHORIZED", "IAM0002", "INVALID_OAUTHSCOPE"])
    def test_permission_401_does_not_refresh(token_env: Path, marker: str) -> None:
        _seed_cache(token_env, expires_at=int(time.time()) + 1800)
        err_resp = _FakeResponse(401, {"error_code": marker})
        with (
            mock.patch("auth.get_token.requests.get", return_value=err_resp),
            mock.patch("auth.get_token.requests.post") as mock_post,
        ):
            with pytest.raises(get_token.PermissionError_):
                get_token.api_get("/api/1.4/som/summary", cache_path=token_env)
            mock_post.assert_not_called()

    def test_429_respects_retry_after_and_raises_rate_limit(token_env: Path) -> None:
        _seed_cache(token_env, expires_at=int(time.time()) + 1800)
        resp_429 = _FakeResponse(429, {"error": "too many requests"}, headers={"Retry-After": "1"})
        with (
            mock.patch("auth.get_token.requests.get", side_effect=[resp_429, resp_429]) as mock_get,
            mock.patch("auth.get_token.requests.post") as mock_post,
            mock.patch("auth.get_token.time.sleep") as mock_sleep,
        ):
            with pytest.raises(get_token.RateLimitError):
                get_token.api_get("/api/1.4/som/summary", cache_path=token_env)
            assert mock_get.call_count == 2
            mock_post.assert_not_called()
            mock_sleep.assert_called_once_with(1.0)

    def test_data_centers_match_official_table() -> None:
        expected = {
            "com": ("https://accounts.zoho.com", "https://endpointcentral.manageengine.com"),
            "eu": ("https://accounts.zoho.eu", "https://endpointcentral.manageengine.eu"),
            "in": ("https://accounts.zoho.in", "https://endpointcentral.manageengine.in"),
            "com.au": ("https://accounts.zoho.com.au", "https://endpointcentral.manageengine.com.au"),
            "cn": ("https://accounts.zoho.com.cn", "https://endpointcentral.manageengine.cn"),
            "jp": ("https://accounts.zoho.jp", "https://endpointcentral.manageengine.jp"),
            "ca": ("https://accounts.zohocloud.ca", "https://endpointcentral.manageengine.ca"),
            "uk": ("https://accounts.zoho.uk", "https://endpointcentral.manageengine.uk"),
            "sa": ("https://accounts.zoho.sa", "https://endpointcentral.manageengine.sa"),
        }
        assert len(get_token.DATA_CENTERS) == 9
        for dc, (acc, api) in expected.items():
            assert get_token.DATA_CENTERS[dc]["accounts"] == acc
            assert get_token.DATA_CENTERS[dc]["api"] == api

    @pytest.mark.parametrize("grant", ["refresh_token", "client_credentials"])
    def test_concurrent_refresh_runs_only_once_and_keeps_0600_cache(
        token_env: Path, monkeypatch: pytest.MonkeyPatch, grant: str
    ) -> None:
        if grant == "client_credentials":
            monkeypatch.setenv("ZOHO_REFRESH_TOKEN", "")
            get_token.save_cache({"dc": "com", "expires_at": 0}, token_env)
        else:
            _seed_cache(token_env, expires_at=0)
        counter_file = token_env.parent / "refresh_count.txt"
        worker_code = (
            "import sys, time\n"
            "from pathlib import Path\n"
            "from unittest import mock\n"
            "from auth import get_token\n"
            "class R:\n"
            "    status_code = 200; ok = True; text = '{}'\n"
            "    def json(self):\n"
            "        return {'access_token': '1000.abcdef1234567890abcdef1234567890.1234567890abcdef1234567890abcdef', 'expires_in': 3600}\n"
            "def fake_post(url, data, timeout=30):\n"
            "    time.sleep(0.15)\n"
            f"    with Path({str(counter_file)!r}).open('a', encoding='utf-8') as f: f.write(data['grant_type'] + '\\n')\n"
            "    return R()\n"
            "with mock.patch('auth.get_token.requests.post', side_effect=fake_post):\n"
            f"    print(get_token.get_access_token(dc='com', cache_path=Path({str(token_env)!r})))\n"
        )
        procs = [
            subprocess.Popen(
                [sys.executable, "-c", worker_code],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=os.environ.copy(),
            )
            for _ in range(3)
        ]
        results = []
        for proc in procs:
            out, err = proc.communicate(timeout=15)
            assert proc.returncode == 0, err
            results.append(out.strip())
        assert len(set(results)) == 1
        assert counter_file.read_text(encoding="utf-8").strip().splitlines() == [grant]
        assert json.loads(token_env.read_text(encoding="utf-8"))["access_token"] == results[0]
        assert stat.S_IMODE(token_env.stat().st_mode) == 0o600

    def test_cli_masks_full_token(
        token_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _seed_cache(token_env, expires_at=int(time.time()) + 1800)
        monkeypatch.setattr(sys, "argv", ["auth.get_token.py"])
        assert get_token.main() == 0
        out = capsys.readouterr().out
        assert not re.search(r"1000\.[0-9a-f]{32}\.[0-9a-f]{32}", out)
        assert "1000.a…bbbb" in out

    def test_token_files_live_in_repo_root() -> None:
        """auth guarda .env y token_cache.json en la raiz compartida."""
        root = HERE.parent.parent
        assert get_token.ENV_FILE == root / ".env"
        assert get_token.DEFAULT_CACHE_FILE == root / "token_cache.json"

    def test_save_refresh_persists_to_env_with_0600(tmp_path: Path) -> None:
        env_path = tmp_path / ".env"
        env_path.write_text("ZOHO_DC=com\nZOHO_REFRESH_TOKEN=\n", encoding="utf-8")
        assert get_token.persist_refresh_token_to_env("1000.new_refresh", env_path=env_path)
        lines = env_path.read_text(encoding="utf-8").splitlines()
        assert lines == ["ZOHO_DC=com", "ZOHO_REFRESH_TOKEN=1000.new_refresh"]
        assert stat.S_IMODE(env_path.stat().st_mode) == 0o600

    @pytest.mark.parametrize(
        ("payload", "expected"),
        [
            ({"message_response": {"total": 2}}, "CON DATOS"),
            ({"message_response": {"total": 0}}, "VACIO"),
            ({"messageResponse": [{"id": 1}], "totalRecords": "1"}, "CON DATOS"),
            ({"messageResponse": [], "totalRecords": "0"}, "VACIO"),
            ({"message_response": {"computers": [{"id": 1}]}}, "CON DATOS"),
            ([], "VACIO"),
            (None, "VACIO"),
        ],
    )
    def test_classify_payload(payload, expected: str) -> None:
        assert classify_payload(payload)[0] == expected

    @pytest.mark.parametrize("status", ["CON DATOS", "VACIO", "SIN PERMISO", "RATE LIMIT", "ERROR"])
    def test_print_report_exit_code(status: str, capsys: pytest.CaptureFixture[str]) -> None:
        assert print_report([Row("x", status, "")]) == (1 if status in FAILURE_STATUSES else 0)
        assert status in capsys.readouterr().out

    def test_auth_package_has_no_import_path_hacks() -> None:
        """auth solo importa stdlib, requests, dotenv, pytest y auth; nunca modifica la ruta de importacion."""
        allowed = set(sys.stdlib_module_names) | {"requests", "dotenv", "pytest", "auth"}
        for path in HERE.parent.rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    roots = {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom):
                    roots = {(node.module or "").split(".")[0]}
                else:
                    roots = set()
                assert roots <= allowed, f"{path.name} importa {roots - allowed}"
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    assert (node.value.id, node.attr) != ("sys", "path"), f"{path.name} modifica la ruta de importacion"

    @pytest.mark.live
    def test_live_health_check() -> None:
        get_token.load_dotenv(get_token.ENV_FILE)
        if not os.environ.get("ZOHO_CLIENT_ID", "").strip():
            pytest.skip("Sin ZOHO_CLIENT_ID/ZOHO_CLIENT_SECRET en el .env de la raiz.")
        data = get_token.test_api_connection()
        assert data


def _run_standalone() -> int:
    get_token.load_dotenv(get_token.ENV_FILE)
    dc = os.environ.get("ZOHO_DC", "com").strip()
    try:
        token = get_token.get_access_token(dc=dc)
        cache = get_token.load_cache()
        remaining = max(0, int(cache.get("expires_at", 0)) - int(time.time()))
        print(f"Estado token:  OK ({get_token.mask_secret(token)})")
        print(f"Data Center:   {dc} ({get_token.get_dc_urls(dc)['api']})")
        print(f"Expira en:     ~{remaining} segundos")
        health = get_token.test_api_connection(dc=dc)
        print(f"Salud API:     OK ({type(health).__name__})")
        return 0
    except Exception as exc:
        print(f"Estado token:  ERROR - {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(_run_standalone())
