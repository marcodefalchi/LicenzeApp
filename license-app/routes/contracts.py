# routes/contracts.py
from typing import List, Optional
from fastapi import APIRouter, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from psycopg import sql
from app.db import get_conn  # usa il tuo helper connessione

router = APIRouter()
templates = Jinja2Templates(directory="templates")

# --- GET: form contratto ---
@router.get("/contracts/new", response_class=HTMLResponse)
def contracts_new(request: Request, error: Optional[str] = None):
    # pag 1: dati contratto
    return templates.TemplateResponse(
        "contracts/new.html",
        {"request": request, "step": 1, "error": error}
    )

# --- POST: crea contratto e vai a righe ---
@router.post("/contracts/new")
def contracts_create(
    request: Request,
    contract_no: str = Form(...),
    vendor: str = Form(...),
    contract_value: float = Form(...),
    signed_on: Optional[str] = Form(None),
    notes: Optional[str] = Form(None),
):
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO license.contracts (contract_no, vendor, contract_value, signed_on, notes)
                VALUES (%s,%s,%s,COALESCE(%s, CURRENT_DATE),%s)
                RETURNING contract_id;
                """,
                (contract_no.strip(), vendor.strip(), contract_value, signed_on, notes),
            )
            contract_id = cur.fetchone()[0]
            conn.commit()
    except Exception as e:
        # torna alla pagina 1 con messaggio
        return templates.TemplateResponse(
            "contracts/new.html",
            {"request": request, "step": 1, "error": str(e)},
            status_code=400,
        )

    return RedirectResponse(url=f"/contracts/{contract_id}/items/new", status_code=303)

# --- GET: form righe (SKU/qty/date) ---
@router.get("/contracts/{contract_id}/items/new", response_class=HTMLResponse)
def contracts_items_new(request: Request, contract_id: int, error: Optional[str] = None):
    return templates.TemplateResponse(
        "contracts/new.html",
        {"request": request, "step": 2, "contract_id": contract_id, "error": error},
    )

# --- GET partial HTMX: una riga nuova ---
@router.get("/contracts/row", response_class=HTMLResponse)
def contract_row(request: Request):
    return templates.TemplateResponse(
        "contracts/_row.html",
        {"request": request}
    )

# --- POST: salva righe ---
@router.post("/contracts/{contract_id}/items")
def contracts_items_save(
    request: Request,
    contract_id: int,
    sku: List[str] = Form(...),               # campi ripetuti con lo stesso name
    vendor: List[str] = Form(...),
    type: List[str] = Form(...),
    edition: List[Optional[str]] = Form(None),
    product_version: List[Optional[str]] = Form(None),
    full_version: List[Optional[str]] = Form(None),
    metric: List[str] = Form(...),
    qty: List[int] = Form(...),
    valid_from: List[str] = Form(...),
    valid_to: List[Optional[str]] = Form(None),
):
    try:
        rows = zip(
            sku, vendor, type,
            edition or [], product_version or [], full_version or [],
            metric, qty, valid_from, valid_to or []
        )
        with get_conn() as conn, conn.cursor() as cur:
            for (s, v, t, ed, pv, fv, m, q, vf, vt) in rows:
                # 1) Upsert SKU
                cur.execute(
                    """
                    INSERT INTO license.skus (sku, vendor, type, edition, product_version, full_version, metric)
                    VALUES (%s,%s,%s,%s,%s,%s,%s)
                    ON CONFLICT (sku) DO UPDATE SET
                      vendor=EXCLUDED.vendor,
                      type=EXCLUDED.type,
                      edition=EXCLUDED.edition,
                      product_version=EXCLUDED.product_version,
                      full_version=EXCLUDED.full_version,
                      metric=EXCLUDED.metric
                    RETURNING sku_id;
                    """,
                    (s.strip(), v.strip(), t.strip(), (ed or None), (pv or None), (fv or None), m.strip())
                )
                sku_id = cur.fetchone()[0]
                # 2) Inserisci entitlement
                cur.execute(
                    """
                    INSERT INTO license.entitlements (contract_id, sku_id, qty, valid_from, valid_to)
                    VALUES (%s,%s,%s,%s,%s);
                    """,
                    (contract_id, sku_id, int(q), vf, (vt or None))
                )
            conn.commit()
    except Exception as e:
        return templates.TemplateResponse(
            "contracts/new.html",
            {
                "request": request,
                "step": 2,
                "contract_id": contract_id,
                "error": str(e),
            },
            status_code=400,
        )

    return RedirectResponse(url=f"/contracts/{contract_id}/success", status_code=303)

# --- GET: success ---
@router.get("/contracts/{contract_id}/success", response_class=HTMLResponse)
def contracts_success(request: Request, contract_id: int):
    return templates.TemplateResponse(
        "contracts/success.html",
        {"request": request, "contract_id": contract_id},
    )
