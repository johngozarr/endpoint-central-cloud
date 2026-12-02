#!/usr/bin/env python3
"""
Inventory - Get Computer Services
Endpoint: GET /dcapi/inventory/computers/services
Accept:   application/services.v1+json
Scope:    DesktopCentralCloud.Inventory.READ

Uso:
  uv run inventory/computer_services.py
  uv run inventory/computer_services.py --offset 0 --limit 25
  uv run inventory/computer_services.py --search "Windows Update"   # envia searchString
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from auth.get_token import api_get

ENDPOINT = "/dcapi/inventory/computers/services"
ACCEPT = "application/services.v1+json"
REQUIRED_PARAMS: dict[str, str] = {}
SAMPLE_PARAMS: dict[str, str | int] = {"offset": 0, "limit": 5}


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Lista los servicios detectados en los equipos del inventario."
    )
    parser.add_argument("--search", help="Filtrar servicios por nombre (searchString).")
    parser.add_argument("--offset", type=int, help="Offset de paginacion (opcional).")
    parser.add_argument("--limit", type=int, help="Cantidad maxima de registros (opcional).")
    parser.add_argument("--dc", help="Data center (opcional, por defecto ZOHO_DC en .env).")
    parser.add_argument("--out", help="Ruta opcional para guardar el JSON de respuesta.")
    args = parser.parse_args()

    try:
        user_params = {
            "searchString": args.search,
            "offset": args.offset,
            "limit": args.limit,
        }
        data = api_get(
            ENDPOINT,
            params={**REQUIRED_PARAMS, **user_params},
            accept=ACCEPT,
            dc=args.dc,
        )
        formatted = json.dumps(data, indent=2, ensure_ascii=False)
        if args.out:
            Path(args.out).write_text(formatted + "\n", encoding="utf-8")
            print(f"Respuesta guardada en {args.out}")
        else:
            print(formatted)
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
