#!/usr/bin/env python3
"""
Vulnerability Management - Retrieve System Misconfigurations
Endpoint: GET /dcapi/threats/systemreport/systemmisconfigurations
Scope:    DesktopCentralCloud.VulnerabilityMgmt.READ

Uso:
  uv run threats/system_misconfigurations.py
  uv run threats/system_misconfigurations.py --page 1 --pagelimit 25
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from auth.get_token import api_get

ENDPOINT = "/dcapi/threats/systemreport/systemmisconfigurations"
ACCEPT: str | None = None
REQUIRED_PARAMS: dict[str, str] = {}
SAMPLE_PARAMS: dict[str, str | int] = {"page": 1, "pageLimit": 5}


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Lista las configuraciones inseguras de sistema detectadas."
    )
    parser.add_argument("--page", type=int, help="Numero de pagina (opcional).")
    parser.add_argument("--pagelimit", type=int, help="Registros por pagina (envia pageLimit).")
    parser.add_argument("--dc", help="Data center (opcional, por defecto ZOHO_DC en .env).")
    parser.add_argument("--out", help="Ruta opcional para guardar el JSON de respuesta.")
    args = parser.parse_args()

    try:
        user_params = {"page": args.page, "pageLimit": args.pagelimit}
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
