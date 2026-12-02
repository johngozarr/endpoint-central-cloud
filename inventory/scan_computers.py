#!/usr/bin/env python3
"""
Inventory - Get Scan Computers List
Endpoint: GET /dcapi/inventory/viewData/scanComputers?toolID=2131
Accept:   application/InventoryMobileAPI.v1+json
Scope:    DesktopCentralCloud.Inventory.READ

Paginacion: --page/--pagelimit se envian como page/pagelimit (no documentada por el fabricante).

Uso:
  uv run inventory/scan_computers.py
  uv run inventory/scan_computers.py --out equipos_escaneados.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from auth.get_token import api_get

ENDPOINT = "/dcapi/inventory/viewData/scanComputers"
ACCEPT = "application/InventoryMobileAPI.v1+json"
REQUIRED_PARAMS: dict[str, str] = {"toolID": "2131"}
SAMPLE_PARAMS: dict[str, str | int] = {}


def main() -> int:
    parser = argparse.ArgumentParser(description="Lista los equipos escaneados en inventario.")
    parser.add_argument("--page", type=int, help="Numero de pagina (opcional).")
    parser.add_argument("--pagelimit", type=int, help="Registros por pagina (opcional).")
    parser.add_argument("--dc", help="Data center (opcional, por defecto ZOHO_DC en .env).")
    parser.add_argument("--out", help="Ruta opcional para guardar el JSON de respuesta.")
    args = parser.parse_args()

    try:
        user_params = {"page": args.page, "pagelimit": args.pagelimit}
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
