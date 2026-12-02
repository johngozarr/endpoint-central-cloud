"""
Validacion en vivo de los scripts de un modulo (inventory, threats, ...).

No es un test (no lleva prefijo ``test_``): lo usan los ``test_*.py`` de cada carpeta para
llamar a los endpoints declarados por sus scripts y clasificar cada respuesta como
``CON DATOS`` / ``VACIO`` / ``SIN PERMISO`` / ``RATE LIMIT`` / ``ERROR``.
"""

from __future__ import annotations

import time
from collections.abc import Iterable
from dataclasses import dataclass
from types import ModuleType
from typing import Any

from auth.get_token import PermissionError_, RateLimitError, api_get, get_access_token

FAILURE_STATUSES = frozenset({"ERROR", "SIN PERMISO", "RATE LIMIT"})


@dataclass(frozen=True)
class Row:
    """Resultado de un script en la validacion en vivo."""

    label: str
    status: str
    detail: str


def _parse_int(val: Any) -> int | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str) and val.isdigit():
        return int(val)
    return None


def classify_payload(payload: Any) -> tuple[str, str]:
    """Clasifica una respuesta JSON como ``CON DATOS`` o ``VACIO`` con un detalle corto."""
    if payload is None:
        return "VACIO", "Respuesta nula"
    if isinstance(payload, list):
        return ("CON DATOS" if payload else "VACIO"), f"{len(payload)} elementos"
    if not isinstance(payload, dict):
        return ("CON DATOS" if payload else "VACIO"), type(payload).__name__
    if "messageResponse" in payload:  # viewData/*: {"messageResponse": [...], "totalRecords": "N"}
        items = payload.get("messageResponse")
        total = _parse_int(payload.get("totalRecords")) or 0
        if isinstance(items, list):
            status = "CON DATOS" if items or total > 0 else "VACIO"
            return status, f"{len(items)} registros (totalRecords={total})"
        if isinstance(items, dict):
            filled = {k: v for k, v in items.items() if v not in (None, "", [], {})}
            return ("CON DATOS" if filled else "VACIO"), f"{len(filled)} campos"
    body = payload.get("message_response", payload)  # /api/1.4/* y /dcapi/threats/*
    if isinstance(body, list):
        return ("CON DATOS" if body else "VACIO"), f"{len(body)} elementos"
    if isinstance(body, dict):
        for key in ("total", "totalRecords", "total_count"):
            total_val = _parse_int(body.get(key))
            if total_val is not None:
                return ("CON DATOS" if total_val > 0 else "VACIO"), f"{key}={total_val}"
        for key, value in body.items():
            if isinstance(value, list):
                return ("CON DATOS" if value else "VACIO"), f"{key}: {len(value)} registros"
            if isinstance(value, dict):
                for sub_key, sub_val in value.items():
                    if isinstance(sub_val, list):
                        status = "CON DATOS" if sub_val else "VACIO"
                        return status, f"{key}.{sub_key}: {len(sub_val)} registros"
        filled = {
            k: v
            for k, v in body.items()
            if k not in ("status", "message_version", "message_type") and v not in (None, "", [], {})
        }
        return ("CON DATOS" if filled else "VACIO"), f"{len(filled)} campos"
    return ("CON DATOS" if body else "VACIO"), "dato escalar"


def run_live_check(scripts: Iterable[ModuleType], *, delay_seconds: float = 0.0) -> list[Row]:
    """Llama al endpoint de cada script (``ENDPOINT``, ``ACCEPT``, ``*_PARAMS``) y clasifica la respuesta."""
    get_access_token()
    rows: list[Row] = []
    for idx, script in enumerate(scripts):
        if idx and delay_seconds > 0:
            time.sleep(delay_seconds)
        params = {**getattr(script, "REQUIRED_PARAMS", {}), **getattr(script, "SAMPLE_PARAMS", {})}
        try:
            data = api_get(script.ENDPOINT, params=params, accept=getattr(script, "ACCEPT", None))
            status, detail = classify_payload(data)
        except PermissionError_ as exc:
            status, detail = "SIN PERMISO", str(exc)[:100]
        except RateLimitError as exc:
            status, detail = "RATE LIMIT", str(exc)[:100]
        except Exception as exc:  # noqa: BLE001 - cualquier otro fallo se reporta como ERROR
            status, detail = "ERROR", str(exc).replace("\n", " ")[:100]
        rows.append(Row(script.__name__, status, detail))
    return rows


def print_report(rows: list[Row]) -> int:
    """Imprime la tabla y devuelve 1 si hay ``ERROR``, ``SIN PERMISO`` o ``RATE LIMIT``."""
    print(f"{'SCRIPT':<44} {'ESTADO':<13} DETALLE")
    print("-" * 85)
    for row in rows:
        print(f"{row.label:<44} {row.status:<13} {row.detail}")
    return 1 if any(r.status in FAILURE_STATUSES for r in rows) else 0
