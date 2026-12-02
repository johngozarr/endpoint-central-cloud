"""
Tests aislados del paquete inventory.

Solo importa sus propios scripts y el paquete ``auth`` (fuente unica del token); nunca
importa ``threats``. Los paquetes se resuelven por la instalacion editable de ``uv sync``.

Uso:
  uv run pytest -q inventory                 # contratos y errores (sin red)
  uv run pytest -q -m live inventory -s      # en vivo contra el tenant
  uv run inventory/test/test_inventory.py    # informe directo (exit 1 si hay fallos)
"""

from __future__ import annotations

import ast
import json
import os
import sys
import time
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock

from auth import get_token
from auth.live_check import FAILURE_STATUSES, print_report, run_live_check
from inventory import (
    computer_services,
    installed_hardware,
    installed_software,
    scan_computers,
)

try:
    import pytest
except ImportError:  # pragma: no cover - permite ejecutar como script sin pytest
    pytest = None  # type: ignore[assignment]

HERE = Path(__file__).resolve().parent
PKG_DIR = HERE.parent  # <paquete>/test/ -> <paquete>/
PACKAGE = "inventory"
# Orden de prioridad para la validacion en vivo.
SCRIPTS: list[ModuleType] = [
    scan_computers,
    installed_hardware,
    installed_software,
    computer_services,
]
EXPECTED_CONTRACTS: dict[str, tuple[str, str, dict[str, str]]] = {
    "scan_computers": (
        "/dcapi/inventory/viewData/scanComputers",
        "application/InventoryMobileAPI.v1+json",
        {"toolID": "2131"},
    ),
    "installed_hardware": (
        "/dcapi/inventory/viewData/hardware",
        "application/InventoryMobileAPI.v1+json",
        {"toolID": "2111"},
    ),
    "installed_software": (
        "/dcapi/inventory/viewData/software",
        "application/InventoryMobileAPI.v1+json",
        {"toolID": "2121"},
    ),
    "computer_services": ("/dcapi/inventory/computers/services", "application/services.v1+json", {}),
}
LIVE_DELAY_SECONDS = 0.0


def _short(mod: ModuleType) -> str:
    return mod.__name__.rsplit(".", 1)[-1]


class _FakeResponse:
    def __init__(self, status_code: int = 200, json_data: Any = None, headers: dict[str, str] | None = None):
        self.status_code = status_code
        self._json_data = json_data if json_data is not None else {"status": "success", "items": [1]}
        self.text = json.dumps(self._json_data)
        self.headers = headers or {}

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300

    def json(self) -> Any:
        return self._json_data


if pytest is not None:
    MOCK_TOKEN = "1000.mock_inventory_token"

    @pytest.fixture
    def seeded_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        """Cache vigente en un directorio temporal (nunca toca la cache real de la raiz)."""
        cache_path = tmp_path / "token_cache.json"
        for key, val in {
            "ZOHO_CLIENT_ID": "1000.TESTCLIENT",
            "ZOHO_CLIENT_SECRET": "test_secret",
            "ZOHO_REFRESH_TOKEN": "1000.refresh_token_test",
            "ZOHO_DC": "com",
            "ZOHO_TOKEN_CACHE": str(cache_path),
        }.items():
            monkeypatch.setenv(key, val)
        monkeypatch.setenv("ECC_CUSTOMER_ID", "")
        monkeypatch.setenv("ZOHO_SCOPE", "")
        monkeypatch.setenv("ZOHO_SOID", "")
        now = int(time.time())
        get_token.save_cache(
            {
                "dc": "com",
                "client_id_hash": get_token._client_fingerprint("1000.TESTCLIENT"),
                "access_token": MOCK_TOKEN,
                "refresh_token": "1000.refresh_token_test",
                "expires_in": 3600,
                "fetched_at": now - 300,
                "expires_at": now + 3600,
            },
            cache_path,
        )
        return cache_path

    def test_every_script_is_covered_and_only_uses_auth() -> None:
        """Cada .py del paquete esta en SCRIPTS; solo importa stdlib, requests, dotenv y auth."""
        on_disk = {p.stem for p in PKG_DIR.glob("*.py") if p.stem != "__init__"}
        assert on_disk == {_short(m) for m in SCRIPTS} == set(EXPECTED_CONTRACTS)
        allowed = set(sys.stdlib_module_names) | {"requests", "dotenv", "auth"}
        for path in PKG_DIR.rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    roots = {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom):
                    roots = {(node.module or "").split(".")[0]}
                else:
                    roots = set()
                roots.discard("pytest")
                roots.discard(PACKAGE)
                assert roots <= allowed, f"{path.name} importa {roots - allowed}"
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    assert (node.value.id, node.attr) != ("sys", "path"), f"{path.name} modifica la ruta de importacion"

    def test_scripts_use_single_token_source() -> None:
        for mod in SCRIPTS:
            assert mod.api_get is get_token.api_get

    @pytest.mark.parametrize("mod", SCRIPTS, ids=_short)
    def test_contract_and_auto_token(mod: ModuleType, seeded_cache: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        exp_endpoint, exp_accept, exp_required = EXPECTED_CONTRACTS[_short(mod)]
        assert (mod.ENDPOINT, mod.ACCEPT, mod.REQUIRED_PARAMS) == (exp_endpoint, exp_accept, exp_required)

        monkeypatch.setattr(sys, "argv", [f"{_short(mod)}.py"])
        with (
            mock.patch("auth.get_token.requests.get", return_value=_FakeResponse()) as mock_get,
            mock.patch("auth.get_token.requests.post") as mock_post,
        ):
            assert mod.main() == 0
        mock_post.assert_not_called()
        assert mock_get.call_count == 1
        assert mock_get.call_args.args[0] == f"https://endpointcentral.manageengine.com{exp_endpoint}"
        kwargs = mock_get.call_args.kwargs
        assert kwargs["headers"]["Authorization"] == f"Zoho-oauthtoken {MOCK_TOKEN}"
        assert kwargs["headers"]["Accept"] == exp_accept
        assert kwargs["params"] == exp_required

    def test_expired_cache_is_refreshed_automatically(seeded_cache: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        data = json.loads(seeded_cache.read_text(encoding="utf-8"))
        data["expires_at"] = 0
        get_token.save_cache(data, seeded_cache)
        refresh = _FakeResponse(200, {"access_token": "1000.renewed_token_xyz", "expires_in": 3600})
        monkeypatch.setattr(sys, "argv", ["scan_computers.py"])
        with (
            mock.patch("auth.get_token.requests.post", return_value=refresh) as mock_post,
            mock.patch("auth.get_token.requests.get", return_value=_FakeResponse()) as mock_get,
        ):
            assert scan_computers.main() == 0
        assert mock_post.call_count == 1
        assert mock_post.call_args.kwargs["data"]["grant_type"] == "refresh_token"
        assert mock_get.call_args.kwargs["headers"]["Authorization"] == "Zoho-oauthtoken 1000.renewed_token_xyz"
        assert mock_get.call_args.kwargs["params"] == {"toolID": "2131"}
        assert seeded_cache.stat().st_mode & 0o777 == 0o600

    def test_script_gets_token_automatically_via_client_credentials(
        seeded_cache: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Sin ZOHO_REFRESH_TOKEN ni cache: el script obtiene el token con client_credentials."""
        seeded_cache.unlink()
        monkeypatch.setenv("ZOHO_REFRESH_TOKEN", "")
        monkeypatch.setattr(sys, "argv", ["scan_computers.py"])
        cc = _FakeResponse(200, {"access_token": "1000.cc_auto", "expires_in": 3600})
        with (
            mock.patch("auth.get_token.requests.post", return_value=cc) as mock_post,
            mock.patch("auth.get_token.requests.get", return_value=_FakeResponse()) as mock_get,
        ):
            assert scan_computers.main() == 0
        assert mock_post.call_count == 1
        assert mock_post.call_args.kwargs["data"]["grant_type"] == "client_credentials"
        assert mock_get.call_args.kwargs["headers"]["Authorization"] == "Zoho-oauthtoken 1000.cc_auto"
        assert seeded_cache.stat().st_mode & 0o777 == 0o600

    def test_computer_services_sends_offset_and_limit(seeded_cache: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        assert {"offset", "limit"} <= set(computer_services.SAMPLE_PARAMS)
        monkeypatch.setattr(sys, "argv", ["computer_services.py", "--offset", "10", "--limit", "25"])
        with mock.patch("auth.get_token.requests.get", return_value=_FakeResponse()) as mock_get:
            assert computer_services.main() == 0
        assert mock_get.call_args.kwargs["params"] == {"offset": 10, "limit": 25}

    def test_401_permission_fails_without_refresh(
        seeded_cache: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(sys, "argv", ["scan_computers.py"])
        with (
            mock.patch(
                "auth.get_token.requests.get", return_value=_FakeResponse(401, {"error_code": "UAC_UNAUTHORIZED"})
            ),
            mock.patch("auth.get_token.requests.post") as mock_post,
        ):
            assert scan_computers.main() != 0
        mock_post.assert_not_called()
        assert "permiso" in capsys.readouterr().err.lower()

    def test_429_retries_once_then_rate_limit_without_refresh(seeded_cache: Path) -> None:
        resp_429 = _FakeResponse(429, {"error": "too many requests"}, headers={"Retry-After": "3"})
        with (
            mock.patch("auth.get_token.requests.get", return_value=resp_429) as mock_get,
            mock.patch("auth.get_token.requests.post") as mock_post,
            mock.patch("auth.get_token.time.sleep") as mock_sleep,
        ):
            with pytest.raises(get_token.RateLimitError):
                get_token.api_get(scan_computers.ENDPOINT, accept=scan_computers.ACCEPT)
        assert mock_get.call_count == 2
        mock_post.assert_not_called()
        mock_sleep.assert_called_once_with(3.0)

    @pytest.mark.parametrize(
        ("resp", "expected"),
        [
            (_FakeResponse(200, {"messageResponse": [{"id": 1}], "totalRecords": "1"}), "CON DATOS"),
            (_FakeResponse(200, {"messageResponse": [], "totalRecords": "0"}), "VACIO"),
            (_FakeResponse(401, {"error_code": "UAC_UNAUTHORIZED"}), "SIN PERMISO"),
            (_FakeResponse(429, {"error": "too many requests"}, headers={"Retry-After": "0"}), "RATE LIMIT"),
            (_FakeResponse(500, {"error": "internal"}), "ERROR"),
        ],
        ids=["con_datos", "vacio", "sin_permiso", "rate_limit", "error"],
    )
    def test_classification_and_exit_code(seeded_cache: Path, resp: _FakeResponse, expected: str) -> None:
        with (
            mock.patch("auth.get_token.requests.get", return_value=resp),
            mock.patch("auth.get_token.requests.post") as mock_post,
            mock.patch("auth.get_token.time.sleep"),
        ):
            rows = run_live_check(SCRIPTS)
        assert len(rows) == len(SCRIPTS)
        assert {r.status for r in rows} == {expected}
        mock_post.assert_not_called()
        assert print_report(rows) == (1 if expected in FAILURE_STATUSES else 0)

    def test_cli_error_output_does_not_leak_secrets(
        seeded_cache: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(sys, "argv", ["scan_computers.py"])
        with mock.patch("auth.get_token.requests.get", return_value=_FakeResponse(500, {"error": "x"})):
            assert scan_computers.main() == 1
        captured = capsys.readouterr()
        assert MOCK_TOKEN not in captured.out + captured.err
        assert "test_secret" not in captured.out + captured.err

    @pytest.mark.live
    def test_live_inventory_has_data() -> None:
        get_token.load_dotenv(get_token.ENV_FILE)
        if not os.environ.get("ZOHO_CLIENT_ID", "").strip():
            pytest.skip("Sin ZOHO_CLIENT_ID/ZOHO_CLIENT_SECRET en el .env de la raiz.")
        rows = run_live_check(SCRIPTS, delay_seconds=LIVE_DELAY_SECONDS)
        print()
        print_report(rows)
        assert not [r for r in rows if r.status in FAILURE_STATUSES]


if __name__ == "__main__":
    raise SystemExit(print_report(run_live_check(SCRIPTS, delay_seconds=LIVE_DELAY_SECONDS)))
