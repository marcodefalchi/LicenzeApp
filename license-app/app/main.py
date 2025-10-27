import logging, io, csv, os
from datetime import date, datetime
import re
from decimal import Decimal

from fastapi import FastAPI, Request, Depends, HTTPException, UploadFile, File, Form, Query, Path, status
from fastapi.responses import HTMLResponse, StreamingResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

import sqlalchemy as sa
from sqlalchemy.orm import Session

import bcrypt

from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware import Middleware

from .db import get_db
from .settings import settings

log = logging.getLogger("uvicorn.error")
logger = log

# --- Auth guard: eseguito DOPO la SessionMiddleware ---
async def auth_guard_dispatch(request: Request, call_next):
    path = request.url.path
    PUBLIC_PATHS = {"/", "/login", "/health"}
    is_public = (
        path in PUBLIC_PATHS
        or path.startswith("/static")
        or path.startswith("/favicon")
    )

    # Sessione disponibile perché SessionMiddleware viene prima
    user = request.session.get("user")

    if not is_public and not user:
        nxt = path if path != "/logout" else "/"
        return RedirectResponse(url=f"/login?next={nxt}", status_code=302)

    return await call_next(request)

# --- App con middleware in ordine esplicito: Session prima, guard dopo
app = FastAPI(
    title="License Compliance App",
    middleware=[
        Middleware(SessionMiddleware, secret_key="CAMBIA_QUESTA_CHIAVE_MOLTO_LUNGA_E_RANDOM"),
        Middleware(BaseHTTPMiddleware, dispatch=auth_guard_dispatch),
    ],
)

# Static & Templates
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")


# ================== AUTH UTILS ==================
def _db_get_user_by_username(db: Session, username: str):
    """
    Ritorna: id, username, password_hash, is_active, role (nome ruolo)
    Dallo schema auth: users + user_roles + roles
    """
    row = db.execute(sa.text("""
        SELECT
            u.id,
            u.username,
            u.password_hash,
            u.is_active,
            COALESCE(r.name, 'viewer') AS role
        FROM auth.users u
        LEFT JOIN auth.user_roles ur ON ur.user_id = u.id
        LEFT JOIN auth.roles r      ON r.id = ur.role_id
        WHERE u.username = :u
        ORDER BY r.id
        LIMIT 1
    """), {"u": username}).mappings().first()
    return row


def _verify_password(plain_password: str, password_hash: str) -> bool:
    """Verifica la password con bcrypt (hash nel DB in formato bcrypt)."""
    if not plain_password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False

def _bulk_copy(db: Session, table_name: str, rows: list[dict], columns: list[str]) -> int:
    """
    Esegue COPY su una raw connection separata e fa COMMIT esplicito.
    """
    if not rows:
        logger.info("[UPLOAD] %s: nessuna riga da inserire", table_name)
        return 0

    f = io.StringIO()
    w = csv.writer(f)
    for r in rows:
        w.writerow([r.get(c) for c in columns])
    f.seek(0)

    raw = db.get_bind().raw_connection()  # DBAPI connection (psycopg2)
    try:
        try:
            raw.autocommit = False
        except Exception:
            pass

        with raw.cursor() as cur:
            cur.copy_expert(
                f"COPY {table_name} ({','.join([f'\"{c}\"' for c in columns])}) FROM STDIN WITH CSV",
                f
            )
        raw.commit()
        logger.info("[UPLOAD] %s: COPY ok, inserite %s righe", table_name, len(rows))
        return len(rows)
    except Exception as e:
        try:
            raw.rollback()
        except Exception:
            pass
        logger.exception("[UPLOAD] %s: COPY fallita: %s", table_name, e)
        raise
    finally:
        try:
            raw.close()
        except Exception:
            pass


def paginate(page: int, page_size: int, total: int):
    pages = max((total + page_size - 1) // page_size, 1)
    page = max(1, min(page, pages))
    return {
        "page": page,
        "page_size": page_size,
        "total": total,
        "pages": pages,
        "has_prev": page > 1,
        "has_next": page < pages,
        "prev_page": page - 1,
        "next_page": page + 1,
    }
from datetime import datetime
import re
from decimal import Decimal

def parse_date_any(s: str) -> date|None:
    if not s: return None
    s = s.strip()
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y"):
        try:
            return datetime.strptime(s, fmt).date()
        except Exception:
            pass
    return None

def parse_euro(s: str) -> Decimal|None:
    """€ 20.853.688,80 -> 20853688.80"""
    if not s: return None
    s = s.strip()
    s = re.sub(r"[^\d,.-]", "", s)     # togli simboli/€/spazi
    s = s.replace(".", "").replace(",", ".")
    try:
        return Decimal(s)
    except Exception:
        return None



# ================== ROUTES PUBBLICHE ==================
@app.get("/health")
def health():
    return {"status": "ok"}

@app.get("/", response_class=HTMLResponse)
def landing(request: Request):
    return templates.TemplateResponse("landing.html", {"request": request})

# ================== LOGIN / LOGOUT ==================
@app.get("/login", response_class=HTMLResponse)
def login_get(request: Request, next: str = "/dashboard"):
    # Se già loggato, vai alla pagina richiesta
    if request.session.get("user"):
        return RedirectResponse(next, status_code=302)
    return templates.TemplateResponse("auth/login.html", {"request": request, "next": next, "error": None})

@app.post("/login", response_class=HTMLResponse)
def login_post(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    next: str = Form("/dashboard"),
    db: Session = Depends(get_db),
):
    user = _db_get_user_by_username(db, username)
    if not user or not user["is_active"] or not _verify_password(password, user["password_hash"]):
        return templates.TemplateResponse(
            "auth/login.html",
            {"request": request, "next": next, "error": "Credenziali non valide."},
            status_code=401,
        )

    # dopo aver messo l’utente in sessione:
    request.session["user"] = {
        "id": user["id"], "username": user["username"], "role": user["role"]
    }

    target = next or "/dashboard"
    return RedirectResponse(target, status_code=303)  # 303 = evita loop post-login


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=302)

# ================== USER MANAGEMENT (solo admin) ==================
# ======== USERS (solo admin) ========
from typing import List

def _require_admin(request: Request):
    u = request.session.get("user")
    if not u or u.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Solo admin")
    return u

def _list_roles(db: Session) -> List[dict]:
    rows = db.execute(sa.text("""
        SELECT id, name, COALESCE(description,'') AS description
        FROM auth.roles
        ORDER BY id
    """)).mappings().all()
    return rows

@app.get("/users/new", response_class=HTMLResponse)
def users_new(request: Request, db: Session = Depends(get_db)):
    _require_admin(request)
    roles = _list_roles(db)
    return templates.TemplateResponse("users/new.html", {
        "request": request,
        "roles": roles,
        "errors": None,
        "form": {}
    })

@app.post("/users/new", response_class=HTMLResponse)
def users_create(
    request: Request,
    username: str = Form(...),
    full_name: str = Form(""),
    email: str = Form(""),
    password: str = Form(...),
    role_id: int = Form(...),
    is_active: bool = Form(default=True),
    db: Session = Depends(get_db),
):
    _require_admin(request)

    errors = []
    if not username.strip():
        errors.append("Username obbligatorio")
    if not password.strip():
        errors.append("Password obbligatoria")

    # opzionale: piccola validazione email
    if email and "@" not in email:
        errors.append("Email non valida")

    if errors:
        roles = _list_roles(db)
        return templates.TemplateResponse("users/new.html", {
            "request": request,
            "roles": roles,
            "errors": errors,
            "form": {
                "username": username, "full_name": full_name,
                "email": email, "role_id": role_id, "is_active": is_active,
            },
        }, status_code=400)

    # hash password (bcrypt)
    pw_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

    try:
        # NB: passiamo un vero booleano Python per is_active (True/False), NON 1/0
        res = db.execute(sa.text("""
            INSERT INTO auth.users (username, password_hash, full_name, email, is_active)
            VALUES (:u, :h, NULLIF(:fn,''), NULLIF(:em,''), :a)
            RETURNING id
        """), {"u": username.strip(), "h": pw_hash, "fn": full_name.strip(), "em": email.strip(), "a": bool(is_active)})
        user_id = res.scalar()

        # collega ruolo
        db.execute(sa.text("""
            INSERT INTO auth.user_roles (user_id, role_id)
            VALUES (:uid, :rid)
            ON CONFLICT (user_id, role_id) DO NOTHING
        """), {"uid": user_id, "rid": role_id})

        db.commit()
    except Exception as e:
        db.rollback()
        roles = _list_roles(db)
        return templates.TemplateResponse("users/new.html", {
            "request": request,
            "roles": roles,
            "errors": [str(e)],
            "form": {
                "username": username, "full_name": full_name,
                "email": email, "role_id": role_id, "is_active": is_active,
            },
        }, status_code=500)

    # semplice pagina di conferma
    return HTMLResponse(
        '<meta http-equiv="refresh" content="0; url=/dashboard"><div style="padding:16px;font-family:sans-serif;">Utente creato.</div>',
        status_code=status.HTTP_201_CREATED
    )


# ================= USERS: LIST/EDIT/PASSWORD/DELETE =================

@app.get("/users", response_class=HTMLResponse)
def users_index(
    request: Request,
    q: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=5, le=200),
    db: Session = Depends(get_db),
):
    _require_admin(request)
    offset = (page - 1) * page_size
    params = {"limit": page_size, "offset": offset}

    where = []
    if q:
        where.append("""(
            LOWER(u.username) LIKE LOWER(:q)
            OR LOWER(COALESCE(u.full_name,'')) LIKE LOWER(:q)
            OR LOWER(COALESCE(u.email,'')) LIKE LOWER(:q)
            OR LOWER(COALESCE(r.name,'')) LIKE LOWER(:q)
        )""")
        params["q"] = f"%{q}%"

    where_sql = ("WHERE " + " AND ".join(where)) if where else ""
    total = db.execute(sa.text(f"""
        SELECT COUNT(*)
        FROM auth.users u
        LEFT JOIN auth.user_roles ur ON ur.user_id = u.id
        LEFT JOIN auth.roles r ON r.id = ur.role_id
        {where_sql}
    """), params).scalar() or 0

    rows = db.execute(sa.text(f"""
        SELECT u.id, u.username, COALESCE(u.full_name,'') AS full_name,
               COALESCE(u.email,'') AS email, u.is_active,
               COALESCE(r.name,'viewer') AS role
        FROM auth.users u
        LEFT JOIN auth.user_roles ur ON ur.user_id = u.id
        LEFT JOIN auth.roles r ON r.id = ur.role_id
        {where_sql}
        ORDER BY u.username
        LIMIT :limit OFFSET :offset
    """), params).mappings().all()

    pg = paginate(page, page_size, total)

    # partial HTMX per la tabella
    if request.headers.get("HX-Request") == "true":
        return templates.TemplateResponse(
            "users/_table.html",
            {"request": request, "rows": rows, "q": q, **pg},
        )

    return templates.TemplateResponse(
        "users/index.html",
        {"request": request, "rows": rows, "q": q, **pg},
    )


@app.get("/users/{user_id}/edit", response_class=HTMLResponse)
def users_edit(request: Request, user_id: int, db: Session = Depends(get_db)):
    _require_admin(request)

    # carico utente + ruolo attuale (ID) se presente
    u = db.execute(sa.text("""
        SELECT
            u.id,
            u.username,
            u.is_active,
            COALESCE(ur.role_id, 0) AS role_id
        FROM auth.users u
        LEFT JOIN auth.user_roles ur ON ur.user_id = u.id
        WHERE u.id = :id
    """), {"id": user_id}).mappings().first()

    if not u:
        raise HTTPException(404, "User not found")

    # elenco ruoli disponibili
    roles = db.execute(sa.text("""
        SELECT id, name, description
        FROM auth.roles
        ORDER BY id
    """)).mappings().all()

    # per il template: passo anche selected_role_id già pronto
    selected_role_id = int(u.get("role_id") or 0)

    return templates.TemplateResponse(
        "users/edit.html",
        {
            "request": request,
            "u": u,
            "roles": roles,
            "selected_role_id": selected_role_id,
        },
    )


@app.post("/users/{user_id}/edit", response_class=HTMLResponse)
def users_update(
    request: Request,
    user_id: int,
    full_name: str = Form(""),
    email: str = Form(""),
    role_id: int = Form(...),
    is_active: bool = Form(default=True),
    db: Session = Depends(get_db),
):
    _require_admin(request)
    errors = []
    if email and "@" not in email:
        errors.append("Email non valida")

    if errors:
        u = {"id": user_id, "full_name": full_name, "email": email,
             "is_active": is_active, "role_id": role_id}
        roles = _list_roles(db)
        return templates.TemplateResponse("users/edit.html", {
            "request": request, "u": u, "roles": roles, "errors": errors
        }, status_code=400)

    try:
        db.execute(sa.text("""
            UPDATE auth.users
            SET full_name = NULLIF(:fn,''),
                email     = NULLIF(:em,''),
                is_active = :a
            WHERE id = :id
        """), {"id": user_id, "fn": full_name.strip(), "em": email.strip(), "a": bool(is_active)})

        # aggiorna ruolo (semplice: cancella e re-inserisci)
        db.execute(sa.text("DELETE FROM auth.user_roles WHERE user_id=:id"), {"id": user_id})
        db.execute(sa.text("""
            INSERT INTO auth.user_roles (user_id, role_id)
            VALUES (:uid, :rid)
            ON CONFLICT (user_id, role_id) DO NOTHING
        """), {"uid": user_id, "rid": role_id})

        db.commit()
    except Exception as e:
        db.rollback()
        roles = _list_roles(db)
        u = {"id": user_id, "full_name": full_name, "email": email,
             "is_active": is_active, "role_id": role_id}
        return templates.TemplateResponse("users/edit.html", {
            "request": request, "u": u, "roles": roles, "errors": [str(e)]
        }, status_code=500)

    return HTMLResponse('<meta http-equiv="refresh" content="0; url=/users">')


@app.post("/users/{user_id}/password", response_class=HTMLResponse)
def users_reset_password(
    request: Request,
    user_id: int,
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    _require_admin(request)
    if not password.strip():
        raise HTTPException(400, "Password obbligatoria")

    pw_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    db.execute(sa.text("""
        UPDATE auth.users SET password_hash=:h WHERE id=:id
    """), {"h": pw_hash, "id": user_id})
    db.commit()
    return HTMLResponse('<meta http-equiv="refresh" content="0; url=/users">')


@app.post("/users/{user_id}/delete", response_class=HTMLResponse)
def users_delete(request: Request, user_id: int, db: Session = Depends(get_db)):
    _require_admin(request)
    # Non permettere l’auto-delete dell’admin loggato
    me = request.session.get("user")
    if me and me.get("id") == user_id:
        raise HTTPException(400, "Non puoi eliminare te stesso mentre sei loggato.")

    db.execute(sa.text("DELETE FROM auth.user_roles WHERE user_id=:id"), {"id": user_id})
    db.execute(sa.text("DELETE FROM auth.users WHERE id=:id"), {"id": user_id})
    db.commit()
    return HTMLResponse('<meta http-equiv="refresh" content="0; url=/users">')



@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    hw_count   = db.execute(sa.text("SELECT COUNT(*) FROM core.hw")).scalar() or 0
    prod_count = db.execute(sa.text("SELECT COUNT(*) FROM core.products")).scalar() or 0
    rel_count  = db.execute(sa.text("SELECT COUNT(*) FROM core.installed_software")).scalar() or 0

    # contratti in scadenza entro 12 mesi (end_date tra oggi e +1 anno)
    expiring_count = db.execute(sa.text("""
        SELECT COUNT(*) 
        FROM license.contracts
        WHERE end_date IS NOT NULL
          AND end_date >= CURRENT_DATE
          AND end_date <  (CURRENT_DATE + INTERVAL '1 year')
    """)).scalar() or 0

    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "hw_count": hw_count,
            "prod_count": prod_count,
            "rel_count": rel_count,
            "expiring_count": expiring_count,
        },
    )


# --- Carico HW ---
@app.post("/carica-hw", response_class=HTMLResponse)
def carica_hw(request: Request, db: Session = Depends(get_db)):
    try:
        row = db.execute(sa.text("SELECT inserted, updated FROM core.carica_hw_v1()")) \
                .mappings().first()
        db.commit()
        inserted = (row or {}).get("inserted", 0)
        updated  = (row or {}).get("updated", 0)
        return templates.TemplateResponse("_action_status.html", {
            "request": request,
            "title": "Carico Hardware",
            "badge": "HW",
            "inserted": inserted,
            "updated": updated,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "error": None
        })
    except Exception as e:
        db.rollback()
        return templates.TemplateResponse("_action_status.html", {
            "request": request,
            "title": "Carico Hardware",
            "badge": "HW",
            "inserted": 0,
            "updated": 0,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "error": str(e)
        }, status_code=500)

# --- Carico SW ---
@app.post("/carica-sw", response_class=HTMLResponse)
def carica_sw(request: Request, db: Session = Depends(get_db)):
    try:
        row = db.execute(sa.text("""
            SELECT
              products_inserted AS inserted,
              products_updated  AS updated,
              installs_inserted AS installs
            FROM core.carica_sw_v1()
        """)).mappings().first()
        db.commit()
        inserted = (row or {}).get("inserted", 0)
        updated  = (row or {}).get("updated", 0)
        installs = (row or {}).get("installs", 0)
        return templates.TemplateResponse("_action_status.html", {
            "request": request,
            "title": "Carico Software",
            "badge": "SW",
            "inserted": inserted,
            "updated": updated,
            "installs": installs,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "error": None
        })
    except Exception as e:
        db.rollback()
        return templates.TemplateResponse("_action_status.html", {
            "request": request,
            "title": "Carico Software",
            "badge": "SW",
            "inserted": 0,
            "updated": 0,
            "installs": 0,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "error": str(e)
        }, status_code=500)

# --- Carico OS ---
@app.post("/carica-os", response_class=HTMLResponse)
def carica_os(request: Request, db: Session = Depends(get_db)):
    try:
        row = db.execute(sa.text("SELECT inserted, updated FROM core.carica_os_v1()")) \
                .mappings().first()
        db.commit()
        inserted = (row or {}).get("inserted", 0)
        updated  = (row or {}).get("updated", 0)
        return templates.TemplateResponse("_action_status.html", {
            "request": request,
            "title": "Carico Sistemi Operativi",
            "badge": "OS",
            "inserted": inserted,
            "updated": updated,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "error": None
        })
    except Exception as e:
        db.rollback()
        return templates.TemplateResponse("_action_status.html", {
            "request": request,
            "title": "Carico Sistemi Operativi",
            "badge": "OS",
            "inserted": 0,
            "updated": 0,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "error": str(e)
        }, status_code=500)

# --- Relazioni server ⇄ OS ⇄ prodotti ---
@app.post("/carica-relazioni", response_class=HTMLResponse)
def carica_relazioni(request: Request, db: Session = Depends(get_db)):
    try:
        row = db.execute(sa.text(
            "SELECT rels_inserted, rels_upserts, os_updated FROM core.build_relations_v1()"
        )).mappings().first()
        db.commit()
        rel_ins = (row or {}).get("rels_inserted", 0)
        rel_upd = (row or {}).get("rels_upserts", 0)
        os_upd  = (row or {}).get("os_updated", 0)
        return templates.TemplateResponse("_action_status.html", {
            "request": request,
            "title": "Relazioni server ↔ OS ↔ prodotti",
            "badge": "REL",
            "inserted": rel_ins,
            "updated": rel_upd,
            "installs": os_upd,  # 3° valore mostrato come "Installs"
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "error": None
        })
    except Exception as e:
        db.rollback()
        return templates.TemplateResponse("_action_status.html", {
            "request": request,
            "title": "Relazioni server ↔ OS ↔ prodotti",
            "badge": "REL",
            "inserted": 0,
            "updated": 0,
            "installs": 0,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "error": str(e)
        }, status_code=500)


@app.post("/carica-relazioni", response_class=HTMLResponse)
def carica_relazioni(request: Request, db: Session = Depends(get_db)):
    try:
        row = db.execute(sa.text(
            "SELECT rels_inserted, rels_upserts, os_updated FROM core.build_relations_v1()"
        )).mappings().first()
        db.commit()
        rel_ins = (row or {}).get("rels_inserted", 0)
        rel_upd = (row or {}).get("rels_upserts", 0)
        os_upd  = (row or {}).get("os_updated", 0)
        return templates.TemplateResponse("_action_status.html", {
            "request": request,
            "title": "Relazioni server ↔ OS ↔ prodotti",
            "badge": "REL",
            "inserted": rel_ins,
            "updated": rel_upd,
            "installs": os_upd,  # mostrato come riga opzionale
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "error": None
        })
    except Exception as e:
        db.rollback()
        return templates.TemplateResponse("_action_status.html", {
            "request": request,
            "title": "Relazioni server ↔ OS ↔ prodotti",
            "badge": "REL",
            "inserted": 0,
            "updated": 0,
            "installs": 0,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "error": str(e)
        }, status_code=500)


@app.get("/servers", response_class=HTMLResponse)
def servers(
    request: Request,
    q: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=5, le=200),
    db: Session = Depends(get_db),
):
    offset = (page - 1) * page_size
    params = {"limit": page_size, "offset": offset}
    if q:
        params["q"] = f"%{q}%"
        total = db.execute(
            sa.text(
                """
                SELECT COUNT(*)
                FROM core.hw
                WHERE LOWER(name) LIKE LOWER(:q)
                   OR LOWER(os) LIKE LOWER(:q)
                """
            ),
            params,
        ).scalar()
        rows = db.execute(
            sa.text(
                """
                SELECT hw_id, name, os, vendor, model, virtual, ram_gb, ip_address
                FROM core.hw
                WHERE LOWER(name) LIKE LOWER(:q)
                   OR LOWER(os) LIKE LOWER(:q)
                ORDER BY name
                LIMIT :limit OFFSET :offset
                """
            ),
            params,
        ).mappings().all()
    else:
        total = db.execute(sa.text("SELECT COUNT(*) FROM core.hw")).scalar()
        rows = db.execute(
            sa.text(
                "SELECT hw_id, name, os, vendor, model, virtual, ram_gb, ip_address FROM core.hw ORDER BY name LIMIT :limit OFFSET :offset"
            ),
            params,
        ).mappings().all()

    pg = paginate(page, page_size, total)

    if request.headers.get("HX-Request") == "true":
        return templates.TemplateResponse(
            "_servers_table.html",
            {"request": request, "rows": rows, "q": q, **pg},
        )

    return templates.TemplateResponse(
        "servers.html",
        {"request": request, "rows": rows, "q": q, **pg},
    )

@app.get("/servers/{name}", response_class=HTMLResponse)
def server_detail(request: Request, name: str, db: Session = Depends(get_db)):
    server = db.execute(
        sa.text("SELECT * FROM core.hw WHERE name = :name"),
        {"name": name},
    ).mappings().first()
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")

    sw = db.execute(
        sa.text(
            """
            SELECT p.type, p.edition, p.publisher, p.product_version, p.full_version
            FROM core.installed_software isw
            JOIN core.hw hw ON isw.hw_id = hw.hw_id
            JOIN core.products p ON isw.product_id = p.product_id
            WHERE hw.name = :name
            ORDER BY p.type, p.product_version, p.full_version
            """
        ),
        {"name": name},
    ).mappings().all()

    return templates.TemplateResponse(
        "server_detail.html",
        {"request": request, "server": server, "sw": sw},
    )

@app.get("/products", response_class=HTMLResponse)
def products(
    request: Request,
    q: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=5, le=200),
    db: Session = Depends(get_db),
):
    offset = (page - 1) * page_size
    base = "FROM core.v_product_installations"

    if q:
        where = "WHERE LOWER(software) LIKE LOWER(:q) OR LOWER(publisher) LIKE LOWER(:q)"
        params = {"q": f"%{q}%", "limit": page_size, "offset": offset}
    else:
        where = ""
        params = {"limit": page_size, "offset": offset}

    total = db.execute(sa.text(f"SELECT COUNT(*) {base} {where}"), params).scalar()

    rows = db.execute(
        sa.text(
            f"""
            SELECT software, edition, publisher, product_version, full_version, install_count
            {base}
            {where}
            ORDER BY install_count DESC, software, product_version, full_version
            LIMIT :limit OFFSET :offset
            """
        ),
        params,
    ).mappings().all()

    pg = paginate(page, page_size, total)

    if request.headers.get("HX-Request") == "true":
        return templates.TemplateResponse(
            "_products_table.html",
            {"request": request, "rows": rows, "q": q, **pg},
        )

    return templates.TemplateResponse(
        "products.html",
        {"request": request, "rows": rows, "q": q, **pg},
    )

@app.get("/products/export.csv")
def products_export_csv(q: str = "", db: Session = Depends(get_db)):
    base = "FROM core.v_product_installations"
    params = {}
    if q:
        where = "WHERE LOWER(software) LIKE LOWER(:q) OR LOWER(publisher) LIKE LOWER(:q)"
        params["q"] = f"%{q}%"
    else:
        where = ""

    result = db.execute(
        sa.text(
            f"""
            SELECT software, edition, publisher, product_version, full_version, install_count
            {base}
            {where}
            ORDER BY install_count DESC, software, product_version, full_version
            """
        ),
        params,
    ).mappings().all()

    sio = io.StringIO()
    writer = csv.writer(sio)
    writer.writerow(["software", "edition", "publisher", "product_version", "full_version", "install_count"])
    for r in result:
        writer.writerow([
            r["software"], r["edition"], r["publisher"], r["product_version"], r["full_version"], r["install_count"],
        ])
    sio.seek(0)

    headers = {"Content-Disposition": "attachment; filename=product_installations.csv"}
    return StreamingResponse(iter([sio.getvalue()]), media_type="text/csv", headers=headers)

# ---------- Compliance pages ----------
def _paginate(page: int, page_size: int, total: int):
    pages = max((total + page_size - 1) // page_size, 1)
    page = max(1, min(page, pages))
    return {"page": page, "page_size": page_size, "total": total, "pages": pages,
            "has_prev": page > 1, "has_next": page < pages,
            "prev_page": page - 1, "next_page": page + 1}

@app.get("/compliance", response_class=HTMLResponse)
def compliance(request: Request,
               q: str = Query(default=""),
               metric: str = Query(default=""),
               page: int = Query(default=1, ge=1),
               page_size: int = Query(default=20, ge=5, le=200),
               db: Session = Depends(get_db)):
    base = "FROM license.v_compliance"
    where, params = [], {"limit": page_size, "offset": (page - 1) * page_size}
    if q:
        params["q"] = f"%{q}%"
        where.append("(LOWER(sku) LIKE LOWER(:q) OR LOWER(type) LIKE LOWER(:q) OR LOWER(publisher) LIKE LOWER(:q))")
    if metric:
        params["metric"] = metric
        where.append("metric = :metric")
    where_sql = ("WHERE " + " AND ".join(where)) if where else ""
    total = db.execute(sa.text(f"SELECT COUNT(*) {base} {where_sql}"), params).scalar()
    rows = db.execute(sa.text(f"""
        SELECT sku, metric, type, edition, publisher, product_version, full_version,
               purchased, installs, delta
        {base}
        {where_sql}
        ORDER BY delta, sku
        LIMIT :limit OFFSET :offset
    """), params).mappings().all()
    pg = _paginate(page, page_size, total)
    if request.headers.get("HX-Request") == "true":
        return templates.TemplateResponse("_compliance_table.html",
            {"request": request, "rows": rows, "q": q, "metric": metric, **pg})
    return templates.TemplateResponse("compliance.html",
        {"request": request, "rows": rows, "q": q, "metric": metric, **pg})

@app.get("/compliance/export.csv")
def compliance_export_csv(q: str = "", metric: str = "", db: Session = Depends(get_db)):
    base = "FROM license.v_compliance"
    where, params = [], {}
    if q:
        params["q"] = f"%{q}%"
        where.append("(LOWER(sku) LIKE LOWER(:q) OR LOWER(type) LIKE LOWER(:q) OR LOWER(publisher) LIKE LOWER(:q))")
    if metric:
        params["metric"] = metric
        where.append("metric = :metric")
    where_sql = ("WHERE " + " AND ".join(where)) if where else ""
    result = db.execute(sa.text(f"""
        SELECT sku, metric, type, edition, publisher, product_version, full_version,
               purchased, installs, delta
        {base}
        {where_sql}
        ORDER BY delta, sku
    """), params).mappings().all()
    sio = io.StringIO()
    writer = csv.writer(sio)
    writer.writerow(["sku","metric","type","edition","publisher","product_version","full_version","purchased","installs","delta"])
    for r in result:
        writer.writerow([r["sku"], r["metric"], r["type"], r["edition"], r["publisher"],
                         r["product_version"], r["full_version"], r["purchased"], r["installs"], r["delta"]])
    sio.seek(0)
    headers = {"Content-Disposition": "attachment; filename=compliance.csv"}
    return StreamingResponse(iter([sio.getvalue()]), media_type="text/csv", headers=headers)

# -------- Upload CSV → staging → core.apply_staging_v1 --------


@app.post("/upload", response_class=HTMLResponse)
def upload_post(
    request: Request,
    hw_file: UploadFile | None = File(None),
    sw_file: UploadFile | None = File(None),
    db: Session = Depends(get_db)
):
    hw_count, sw_count, skipped = 0, 0, 0
    try:
        # Carica HW CSV in staging
        if hw_file:
            _, hw_count, skipped_hw = _ingest_csv(db, hw_file, "staging.hw_raw")
            skipped += skipped_hw

        # Carica SW CSV in staging
        if sw_file:
            _, sw_count, skipped_sw = _ingest_csv(db, sw_file, "staging.sw_raw")
            skipped += skipped_sw

        # Prepara log per il template
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return templates.TemplateResponse("upload.html", {
            "request": request,
            "log": {
                "hw_count": hw_count,
                "sw_count": sw_count,
                "skipped": skipped,
                "timestamp": timestamp
            }
        })
    except Exception as e:
        return templates.TemplateResponse("upload.html", {
            "request": request,
            "error": str(e)
        }, status_code=500)


@app.get("/upload", response_class=HTMLResponse)
def upload_get(request: Request):
    return templates.TemplateResponse("upload.html", {"request": request})

def get_table_columns(db: Session, table_name: str) -> list:
    res = db.execute(
        sa.text("""
            SELECT column_name
            FROM information_schema.columns
            WHERE table_name = :table
            ORDER BY ordinal_position
        """), {"table": table_name.split('.')[-1]}
    )
    return [row[0] for row in res.fetchall()]

def _ingest_csv(db: Session, file: UploadFile, target: str) -> tuple[str, int, int]:
    """
    Carica un CSV in staging.<hw_raw|sw_raw> con mapping colonne.
    Gestisce BOM, autodetect delimitatore, e mappa i nomi delle colonne del CSV a quelli della tabella.
    Applica regola di data quality: device_name obbligatorio.
    Ritorna: ("hw"|"sw", righe_caricate, righe_scartate)
    """

    # Mappatura colonne CSV -> colonne staging.hw_raw
    hw_column_map = {
        "Name": "device_name",
        "OS": "os",
        "Hardware Vendor": "vendor",
        "Model": "model",
        "Virtual": "virtual",
        "Partition": "partition",
        "Serial Number": "serial",
        "Physical RAM": "physical_ram",
        "Processor Type": "cpu_type",
        "Processor Speed": "cpu_speed_mhz",
        "Number of Processors": "num_processors",
        "Number of Logical Processors": "num_logical_processors",
        "Num Cores": "num_cores",
        "ClusterName": "cluster_name",
        "ClusterType": "cluster_type",
        "MAC Address": "mac_address",
        "IP Address": "ip_address",
        "vmh": "vmh",
        "Last Update Success": "last_update_success"
    }

    # Mappatura colonne CSV -> colonne staging.sw_raw
    sw_column_map = {
        "device_name": "device_name",
        "Type": "software",
        "Edition": "edition",
        "Publisher": "publisher",
        "Product Version": "product_version",
        "Full Version": "full_version"
        # "Key" e "Name" vengono ignorati
    }

    raw_bytes = file.file.read()
    if not raw_bytes:
        logger.info("[UPLOAD] %s: file vuoto", target)
        return ("hw" if target.endswith("hw_raw") else "sw", 0, 0)

    text = None
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            text = raw_bytes.decode(enc)
            logger.info("[UPLOAD] %s: decoding=%s OK", target, enc)
            break
        except Exception:
            continue
    if text is None:
        raise ValueError("Impossibile decodificare il file (UTF-8/CP1252)")

    lines = text.splitlines()
    if lines and lines[0].lower().startswith("sep=") and len(lines[0]) >= 5:
        forced_delim = lines[0][4:5]
        logger.info("[UPLOAD] %s: rilevata riga sep=… ⇒ delimiter='%s'", target, forced_delim)
        text = "\n".join(lines[1:])
        delimiter = forced_delim
    else:
        sample = text[:8192]
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=[",", ";", "\t", "|"])
            delimiter = dialect.delimiter
        except Exception:
            header_line = sample.splitlines()[0] if sample else ""
            if header_line.count(";") > header_line.count(",") and header_line.count(";") >= 1:
                delimiter = ";"
            elif "\t" in header_line:
                delimiter = "\t"
            elif "|" in header_line:
                delimiter = "|"
            else:
                delimiter = ","
        logger.info("[UPLOAD] %s: delimiter='%s'", target, delimiter)

    sio = io.StringIO(text)
    reader = csv.DictReader(sio, delimiter=delimiter)
    fieldnames = reader.fieldnames or []
    logger.info("[UPLOAD] %s: header=%s", target, fieldnames)

    # Scegli la mappatura giusta
    if target.endswith("sw_raw"):
        column_map = sw_column_map
    else:
        column_map = hw_column_map

    # Recupera le colonne effettive della tabella dal DB
    table_columns = get_table_columns(db, target)

    # --- SOFTWARE ---
    if target.endswith("sw_raw"):
        mapped_fieldnames = [sw_column_map.get(col, None) for col in fieldnames]
        mapped_fieldnames = [col for col in mapped_fieldnames if col and col in table_columns]
        if "loaded_at" in table_columns and "loaded_at" not in mapped_fieldnames:
            mapped_fieldnames.append("loaded_at")
        if "fonte_dati" in table_columns and "fonte_dati" not in mapped_fieldnames:
            mapped_fieldnames.append("fonte_dati")
        seen = set()
        mapped_fieldnames = [x for x in mapped_fieldnames if not (x in seen or seen.add(x))]

        rows, skipped = [], 0
        for row in reader:
            mapped_row = {}
            for csv_col, db_col in sw_column_map.items():
                if db_col in table_columns and csv_col in row:
                    mapped_row[db_col] = (row[csv_col] or "").strip()
            if "loaded_at" in table_columns:
                mapped_row["loaded_at"] = datetime.now()
            if "fonte_dati" in table_columns:
                mapped_row["fonte_dati"] = "BMC"
            hostname = (mapped_row.get("device_name") or "").strip()
            if not hostname:
                skipped += 1
                continue
            rows.append(mapped_row)

        if rows:
            _bulk_copy(db, target, rows, mapped_fieldnames)
        return ("sw", len(rows), skipped)

    # --- HARDWARE ---
    mapped_fieldnames = [hw_column_map.get(col, None) for col in fieldnames]
    mapped_fieldnames = [col for col in mapped_fieldnames if col and col in table_columns]
    if "fonte_dati" in table_columns and "fonte_dati" not in mapped_fieldnames:
        mapped_fieldnames.append("fonte_dati")
    seen = set()
    mapped_fieldnames = [x for x in mapped_fieldnames if not (x in seen or seen.add(x))]

    rows, skipped = [], 0
    for row in reader:
        mapped_row = {}
        for csv_col, db_col in hw_column_map.items():
            if db_col in table_columns and csv_col in row:
                mapped_row[db_col] = (row[csv_col] or "").strip()
        if "fonte_dati" in table_columns:
            mapped_row["fonte_dati"] = "BMC"
        # LOG DI DEBUG per physical_ram
        if "physical_ram" in mapped_row:
            logger.info(f"DEBUG: device_name={mapped_row.get('device_name','')} physical_ram={mapped_row['physical_ram']}")
        hostname = (mapped_row.get("device_name") or "").strip()
        if not hostname:
            skipped += 1
            continue
        rows.append(mapped_row)

    if rows:
        _bulk_copy(db, target, rows, mapped_fieldnames)

    return ("hw", len(rows), skipped)

@app.post("/recalc-compliance", response_class=HTMLResponse)
def recalc_compliance(request: Request,
                      mode: str = Form(default="merge"),
                      db: Session = Depends(get_db)):
    """
    Riallinea i dati (core.apply_staging_v1) e ritorna il riepilogo compliance/core.
    mode: 'merge' (default) o 'replace'
    """
    try:
        # riallineo logiche core
        db.execute(sa.text("SELECT core.apply_staging_v1(:mode)"), {"mode": mode})
        db.commit()

        # conteggi
        hw_count   = db.execute(sa.text("SELECT COUNT(*) FROM core.hw")).scalar() or 0
        prod_count = db.execute(sa.text("SELECT COUNT(*) FROM core.products")).scalar() or 0
        inst_count = db.execute(sa.text("SELECT COUNT(*) FROM core.installed_software")).scalar() or 0
        sku_inst   = db.execute(sa.text("SELECT COUNT(*) FROM license.v_installs_by_sku")).scalar() or 0
        comp_rows  = db.execute(sa.text("SELECT COUNT(*) FROM license.v_compliance")).scalar() or 0

        log.info("RECALC OK: mode=%s | core(hw=%s,prod=%s,inst=%s) | license(installs_by_sku=%s, compliance=%s)",
                 mode, hw_count, prod_count, inst_count, sku_inst, comp_rows)

        return templates.TemplateResponse("_compliance_status.html", {
            "request": request,
            "hw_count": hw_count,
            "prod_count": prod_count,
            "inst_count": inst_count,
            "sku_installs": sku_inst,
            "comp_rows": comp_rows,
            "error": None
        })
    except Exception as e:
        db.rollback()
        log.exception("RECALC ERROR: %s", e)
        return templates.TemplateResponse("_compliance_status.html", {
            "request": request,
            "hw_count": 0, "prod_count": 0, "inst_count": 0,
            "sku_installs": 0, "comp_rows": 0,
            "error": str(e)
        }, status_code=500)
# --------- Contratti & licenze acquistate (NUOVO) ---------
from fastapi import Form
from fastapi.responses import HTMLResponse
from datetime import date



@app.get("/contracts/{contract_id:int}/items/new", response_class=HTMLResponse)
def contract_items_new(request: Request, contract_id: int):
    """Step 2: form righe SKU/qty/date/metric (HTMX)."""
    return templates.TemplateResponse("contracts/items.html", {
        "request": request, "contract_id": contract_id
    })


@app.post("/contracts/{contract_id:int}/items/skus", response_class=HTMLResponse)
def contract_items_post_skus(
    request: Request,
    contract_id: int,
    sku_code: list[str] = Form(default=[]),
    publisher: list[str] = Form(default=[]),
    type: list[str] = Form(default=[]),
    edition: list[str] = Form(default=[]),
    metric: list[str] = Form(default=[]),
    qty: list[str] = Form(default=[]),
    start_date: list[str] = Form(default=[]),
    end_date: list[str] = Form(default=[]),
    db: Session = Depends(get_db),
):
    """
    (FLUSSO SKU) Inserimento entitlements da SKU.
    """
    try:
        n = min(len(sku_code), len(publisher), len(type), len(edition),
                len(metric), len(qty), len(start_date), len(end_date))
        inserted = 0

        for i in range(n):
            _sku = (sku_code[i] or "").strip()
            _pub = (publisher[i] or "").strip()
            _typ = (type[i] or "").strip()
            _edi = (edition[i] or "").strip()
            _met = (metric[i] or "").strip()
            _qty = (qty[i] or "0").strip()
            _sd  = (start_date[i] or "").strip()
            _ed  = (end_date[i] or "").strip()

            if not _sku or not _pub:
                continue

            # upsert skus senza vincolo unico su sku_code
            res_sku = db.execute(sa.text("""
                UPDATE license.skus
                   SET publisher=:publisher, type=NULLIF(:type,''), edition=NULLIF(:edition,'')
                 WHERE sku_code=:sku_code
            """), {"publisher": _pub, "type": _typ, "edition": _edi, "sku_code": _sku})
            if (res_sku.rowcount or 0) == 0:
                db.execute(sa.text("""
                    INSERT INTO license.skus (sku_code, publisher, type, edition)
                    VALUES (:sku_code, :publisher, NULLIF(:type,''), NULLIF(:edition,''))
                """), {"sku_code": _sku, "publisher": _pub, "type": _typ, "edition": _edi})

            db.execute(sa.text("""
                INSERT INTO license.entitlements (contract_id, sku_code, metric, qty, start_date, end_date)
                VALUES (:contract_id, :sku_code, NULLIF(:metric,''), NULLIF(:qty,'0')::integer,
                        NULLIF(:start_date,'')::date, NULLIF(:end_date,'')::date)
            """), {
                "contract_id": contract_id, "sku_code": _sku, "metric": _met,
                "qty": _qty, "start_date": _sd, "end_date": _ed
            })
            inserted += 1

        db.commit()
        logging.info("CONTRACT %s: inserite %s righe entitlements (SKU)", contract_id, inserted)
        return RedirectResponse(url=f"/contracts/{contract_id}", status_code=303)
    except Exception as e:
        db.rollback()
        raise HTTPException(500, f"Errore inserimento SKU: {e}")


# ======= EDIT PRODOTTI (contract_items) =======

@app.get("/contracts/{contract_id:int}/items/edit", response_class=HTMLResponse)
def contract_items_edit(request: Request, contract_id: int, db: Session = Depends(get_db)):
    # header contratto (per breadcrumb e titolo)
    hdr = db.execute(sa.text("""
        SELECT id, name, vendor, start_date, end_date
        FROM license.contracts WHERE id=:id
    """), {"id": contract_id}).mappings().first()
    if not hdr:
        raise HTTPException(404, "Contract not found")

    items = db.execute(sa.text("""
        SELECT id,
               COALESCE(producer,'')         AS producer,
               COALESCE(license_name,'')     AS license_name,
               COALESCE(product_name,'')     AS product_name,
               COALESCE(metric,'')           AS metric,
               quantity,
               unit_price,
               total_price,
               activation_date,
               expiry_date,
               expiry_is_unlimited,
               COALESCE(license_type,'')     AS license_type,
               COALESCE(maintenance,'')      AS maintenance,
               COALESCE(service_name,'')     AS service_name,
               COALESCE(article,'')          AS article,
               COALESCE(notes,'')            AS notes
        FROM license.contract_items
        WHERE contract_id=:id
        ORDER BY id
    """), {"id": contract_id}).mappings().all()

    return templates.TemplateResponse(
        "contracts/items_edit.html",
        {"request": request, "c": hdr, "items": items}
    )


@app.post("/contracts/{contract_id:int}/items/edit", response_class=HTMLResponse)
def contract_items_update(
    request: Request,
    contract_id: int,
    row_id: list[str] = Form(default=[]),

    producer: list[str] = Form(default=[]),
    license_name: list[str] = Form(default=[]),
    product_name: list[str] = Form(default=[]),
    metric: list[str] = Form(default=[]),
    quantity: list[str] = Form(default=[]),
    unit_price: list[str] = Form(default=[]),
    total_price: list[str] = Form(default=[]),
    activation_date: list[str] = Form(default=[]),
    expiry_date: list[str] = Form(default=[]),
    expiry_is_unlimited: list[str] = Form(default=[]),  # checkbox on => "on"
    license_type: list[str] = Form(default=[]),
    maintenance: list[str] = Form(default=[]),
    service_name: list[str] = Form(default=[]),
    article: list[str] = Form(default=[]),
    notes: list[str] = Form(default=[]),

    db: Session = Depends(get_db),
):
    try:
        n = len(row_id)
        for i in range(n):
            rid = int(row_id[i])

            def _g(arr):  # get safe string or None
                return (arr[i].strip() if i < len(arr) and arr[i] is not None else "") or None

            def _date(arr):
                s = arr[i] if i < len(arr) else ""
                return parse_date_any(s)

            def _eu(arr):
                s = arr[i] if i < len(arr) else ""
                return parse_euro(s)

            exp_unl = (i < len(expiry_is_unlimited) and expiry_is_unlimited[i] in ("on","true","1"))

            db.execute(sa.text("""
                UPDATE license.contract_items
                SET producer       = :producer,
                    license_name   = :license_name,
                    product_name   = :product_name,
                    metric         = :metric,
                    quantity       = NULLIF(:quantity,'')::numeric,
                    unit_price     = :unit_price,
                    total_price    = :total_price,
                    activation_date= :ad,
                    expiry_date    = :ed,
                    expiry_is_unlimited = :unl,
                    license_type   = :license_type,
                    maintenance    = :maintenance,
                    service_name   = :service_name,
                    article        = :article,
                    notes          = :notes
                WHERE id=:rid AND contract_id=:cid
            """), {
                "rid": rid, "cid": contract_id,
                "producer": _g(producer),
                "license_name": _g(license_name),
                "product_name": _g(product_name),
                "metric": _g(metric),
                "quantity": (quantity[i] if i < len(quantity) else None),
                "unit_price": _eu(unit_price),
                "total_price": _eu(total_price),
                "ad": _date(activation_date),
                "ed": (None if exp_unl else _date(expiry_date)),
                "unl": exp_unl,
                "license_type": _g(license_type),
                "maintenance": _g(maintenance),
                "service_name": _g(service_name),
                "article": _g(article),
                "notes": _g(notes),
            })

        db.commit()
        return RedirectResponse(url=f"/contracts/{contract_id}", status_code=303)
    except Exception as e:
        db.rollback()
        raise HTTPException(500, f"Errore update items: {e}")





@app.get("/contracts/{contract_id:int}/success", response_class=HTMLResponse)
def contract_success(request: Request, contract_id: int):
    return templates.TemplateResponse("contracts/success.html", {
        "request": request, "contract_id": contract_id
    })
# ========= CONTRATTI: LISTA / DETTAGLIO / EDIT / DELETE =========
from fastapi import Path

@app.get("/contracts", response_class=HTMLResponse)
def contracts_index(
    request: Request,
    q: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=5, le=200),
    db: Session = Depends(get_db),
):
    offset = (page - 1) * page_size
    where = []
    params = {"limit": page_size, "offset": offset}
    if q:
        where.append("(LOWER(name) LIKE LOWER(:q) OR LOWER(vendor) LIKE LOWER(:q))")
        params["q"] = f"%{q}%"
    where_sql = ("WHERE " + " AND ".join(where)) if where else ""
    total = db.execute(sa.text(f"SELECT COUNT(*) FROM license.contracts {where_sql}"), params).scalar() or 0
    rows = db.execute(sa.text(f"""
        SELECT id, name, vendor, start_date, end_date, note
        FROM license.contracts
        {where_sql}
        ORDER BY id DESC
        LIMIT :limit OFFSET :offset
    """), params).mappings().all()
    pg = paginate(page, page_size, total)
    if request.headers.get("HX-Request") == "true":
        return templates.TemplateResponse("contracts/_table.html", {"request": request, "rows": rows, "q": q, **pg})
    return templates.TemplateResponse("contracts/index.html", {"request": request, "rows": rows, "q": q, **pg})

@app.get("/contracts/{contract_id:int}", response_class=HTMLResponse)
def contracts_show(request: Request, contract_id: int, db: Session = Depends(get_db)):
    hdr = db.execute(sa.text("""
        SELECT
          id,
          -- compat "vecchi" campi
          name, vendor, note,
          -- campi amministrativi completi
          supplier,
          contract_number_int,
          description_ext,
          contract_type,
          start_date,
          end_date,
          total_amount,
          ruf_ref,
          rup,
          dec,
          inail_contact,
          po_number,
          po_date
        FROM license.contracts
        WHERE id = :id
    """), {"id": contract_id}).mappings().first()
    if not hdr:
        raise HTTPException(404, "Contract not found")

    items = db.execute(sa.text("""
        SELECT
          id,
          producer,
          license_code, license_name,
          product_code, product_name,
          metric, quantity, unit_price, total_price,
          activation_date, expiry_date, expiry_is_unlimited,
          license_type, maintenance,
          service_name, article_code, article,
          notes, component_notes
        FROM license.contract_items
        WHERE contract_id = :id
        ORDER BY id
    """), {"id": contract_id}).mappings().all()

    return templates.TemplateResponse(
        "contracts/show.html",
        {"request": request, "c": hdr, "items": items}
    )

@app.post("/contracts/{contract_id:int}/items/{row_id:int}/delete", response_class=HTMLResponse)
def contract_item_delete(contract_id: int, row_id: int, db: Session = Depends(get_db)):
    db.execute(
        sa.text("DELETE FROM license.contract_items WHERE id=:rid AND contract_id=:cid"),
        {"rid": row_id, "cid": contract_id}
    )
    db.commit()
    return HTMLResponse(f'<meta http-equiv="refresh" content="0; url=/contracts/{contract_id}">')


@app.get("/contracts/{contract_id:int}/edit", response_class=HTMLResponse)
def contracts_edit(request: Request, contract_id: int, db: Session = Depends(get_db)):
    c = db.execute(sa.text("""
    SELECT id,
           supplier, contract_number_int, description_ext, contract_type,
           start_date, end_date, total_amount, ruf_ref, rup, dec,
           inail_contact, po_number, po_date,
           name, vendor, note
    FROM license.contracts
    WHERE id=:id
    """), {"id": contract_id}).mappings().first()
    if not c:
        raise HTTPException(404, "Contract not found")
    return templates.TemplateResponse("contracts/edit.html", {"request": request, "c": c})

@app.post("/contracts/{contract_id:int}/delete", response_class=HTMLResponse)
def contracts_delete(contract_id: int, db: Session = Depends(get_db)):
    # Con FK ON DELETE CASCADE è sufficiente:
    db.execute(sa.text("DELETE FROM license.contracts WHERE id=:id"), {"id": contract_id})
    db.commit()
    # redirect alla lista
    return RedirectResponse("/contracts", status_code=303)


# ---- Edit righe entitlements del contratto (bulk, stile items.html esistente) ----
@app.get("/contracts/{contract_id:int}/items/edit", response_class=HTMLResponse)
def contract_items_edit(request: Request, contract_id: int, db: Session = Depends(get_db)):
    items = db.execute(sa.text("""
        SELECT e.id, e.sku_code, e.metric, e.qty, e.start_date, e.end_date,
               COALESCE(s.publisher,'') AS publisher,
               COALESCE(s.type,'')      AS type,
               COALESCE(s.edition,'')   AS edition
        FROM license.entitlements e
        LEFT JOIN license.skus s ON s.sku_code=e.sku_code
        WHERE e.contract_id=:id
        ORDER BY e.id
    """), {"id": contract_id}).mappings().all()
    return templates.TemplateResponse("contracts/items_edit.html", {"request": request, "contract_id": contract_id, "items": items})



@app.post("/contracts/{contract_id:int}/items", response_class=HTMLResponse)
def contract_items_post(
    request: Request,
    contract_id: int,

    producer: list[str] = Form(default=[]),
    license_code: list[str] = Form(default=[]),
    license_name: list[str] = Form(default=[]),
    product_code: list[str] = Form(default=[]),
    product_name: list[str] = Form(default=[]),
    metric: list[str] = Form(default=[]),
    quantity: list[str] = Form(default=[]),
    unit_price: list[str] = Form(default=[]),
    total_price: list[str] = Form(default=[]),

    activation_date: list[str] = Form(default=[]),
    expiry_date: list[str] = Form(default=[]),     # può essere “illimitata”
    license_type: list[str] = Form(default=[]),
    maintenance: list[str] = Form(default=[]),

    service_name: list[str] = Form(default=[]),
    article_code: list[str] = Form(default=[]),
    article: list[str] = Form(default=[]),
    notes: list[str] = Form(default=[]),
    component_notes: list[str] = Form(default=[]),

    db: Session = Depends(get_db),
):
    n = len(product_name)
    inserted = 0
    for i in range(n):
        exp_raw = (expiry_date[i] if i < len(expiry_date) else "").strip().lower()
        exp_unl = exp_raw in ("illimitata", "illimitato", "perpetua", "unlimited")
        ed = None if exp_unl else parse_date_any(exp_raw)

        qty = None
        try:
            qraw = (quantity[i] if i < len(quantity) else "").replace(",", ".")
            qty = Decimal(qraw) if qraw else None
        except Exception:
            qty = None

        db.execute(sa.text("""
            INSERT INTO license.contract_items(
              contract_id, producer, license_code, license_name, product_code, product_name,
              metric, quantity, unit_price, total_price, activation_date, expiry_date, expiry_is_unlimited,
              license_type, maintenance, service_name, article_code, article, notes, component_notes
            ) VALUES (
              :cid, :producer, :license_code, :license_name, :product_code, :product_name,
              :metric, :quantity, :unit_price, :total_price, :ad, :ed, :unl,
              :license_type, :maintenance, :service_name, :article_code, :article, :notes, :component_notes
            )
        """), {
            "cid": contract_id,
            "producer": (producer[i] if i < len(producer) else "") or None,
            "license_code": (license_code[i] if i < len(license_code) else "") or None,
            "license_name": (license_name[i] if i < len(license_name) else "") or None,
            "product_code": (product_code[i] if i < len(product_code) else "") or None,
            "product_name": (product_name[i] if i < len(product_name) else "") or None,

            "metric": (metric[i] if i < len(metric) else "") or None,
            "quantity": qty,
            "unit_price": parse_euro(unit_price[i]) if i < len(unit_price) else None,
            "total_price": parse_euro(total_price[i]) if i < len(total_price) else None,

            "ad": parse_date_any(activation_date[i]) if i < len(activation_date) else None,
            "ed": ed, "unl": exp_unl,
            "license_type": (license_type[i] if i < len(license_type) else "") or None,
            "maintenance": (maintenance[i] if i < len(maintenance) else "") or None,

            "service_name": (service_name[i] if i < len(service_name) else "") or None,
            "article_code": (article_code[i] if i < len(article_code) else "") or None,
            "article": (article[i] if i < len(article) else "") or None,
            "notes": (notes[i] if i < len(notes) else "") or None,
            "component_notes": (component_notes[i] if i < len(component_notes) else "") or None,
        })
        inserted += 1

    db.commit()
    return templates.TemplateResponse("contracts/success.html", {"request": request, "contract_id": contract_id, "inserted": inserted})


@app.post("/contracts/{contract_id:int}/edit", response_class=HTMLResponse)
def contracts_edit_post(
    request: Request,
    contract_id: int,
    # --- campi "nuovi" ---
    supplier: str = Form(""),
    contract_number_int: str = Form(""),
    description_ext: str = Form(""),
    contract_type: str = Form(""),
    start_date: str = Form(""),
    end_date: str = Form(""),
    total_amount: str = Form(""),
    ruf_ref: str = Form(""),
    rup: str = Form(""),
    dec: str = Form(""),
    inail_contact: str = Form(""),
    po_number: str = Form(""),
    po_date: str = Form(""),
    # --- anche le Note (presenti nella pagina di edit) ---
    note: str = Form(""),
    db: Session = Depends(get_db),
):
    # parsing robusto
    sd  = parse_date_any(start_date)
    ed  = parse_date_any(end_date)
    pod = parse_date_any(po_date)
    amt = parse_euro(total_amount)

    # allinea anche i campi "legacy" usati nella lista: name <- contract_number_int, vendor <- supplier
    try:
        db.execute(sa.text("""
            UPDATE license.contracts SET
              supplier            = NULLIF(:supplier,''),
              contract_number_int = NULLIF(:contract_number_int,''),
              description_ext     = NULLIF(:description_ext,''),
              contract_type       = NULLIF(:contract_type,''),
              start_date          = :sd,
              end_date            = :ed,
              total_amount        = :amt,
              ruf_ref             = NULLIF(:ruf_ref,''),
              rup                 = NULLIF(:rup,''),
              dec                 = NULLIF(:dec,''),
              inail_contact       = NULLIF(:inail_contact,''),
              po_number           = NULLIF(:po_number,''),
              po_date             = :pod,
              note                = NULLIF(:note,''),
              -- legacy per compatibilità con le viste/lista
              name                = COALESCE(NULLIF(:contract_number_int,''), name),
              vendor              = COALESCE(NULLIF(:supplier,''), vendor)
            WHERE id = :id
        """), {
            "id": contract_id,
            "supplier": supplier,
            "contract_number_int": contract_number_int,
            "description_ext": description_ext,
            "contract_type": contract_type,
            "sd": sd, "ed": ed, "amt": amt,
            "ruf_ref": ruf_ref, "rup": rup, "dec": dec,
            "inail_contact": inail_contact,
            "po_number": po_number, "pod": pod,
            "note": note,
        })
        db.commit()
    except Exception as e:
        db.rollback()
        raise HTTPException(500, f"Errore salvataggio contratto: {e}")

    # torna alla show
    return RedirectResponse(url=f"/contracts/{contract_id}", status_code=303)


@app.post("/contracts/{contract_id:int}/items/edit", response_class=HTMLResponse)
def contract_items_update(
    request: Request,
    contract_id: int,
    row_id: list[str] = Form(default=[]),
    sku_code: list[str] = Form(default=[]),
    publisher: list[str] = Form(default=[]),
    type: list[str] = Form(default=[]),
    edition: list[str] = Form(default=[]),
    metric: list[str] = Form(default=[]),
    qty: list[str] = Form(default=[]),
    start_date: list[str] = Form(default=[]),
    end_date: list[str] = Form(default=[]),
    db: Session = Depends(get_db),
):
    try:
        for i in range(len(row_id)):
            rid = int(row_id[i])
            _sku = (sku_code[i] or "").strip()
            _pub = (publisher[i] or "").strip()
            _typ = (type[i] or "").strip()
            _edi = (edition[i] or "").strip()
            _met = (metric[i] or "").strip()
            _qty = (qty[i] or "0").strip()
            _sd = _parse_date(start_date[i])
            _ed = _parse_date(end_date[i])

            db.execute(sa.text("""
                UPDATE license.entitlements
                SET sku_code = NULLIF(:sku_code,''), metric = NULLIF(:metric,''), qty = NULLIF(:qty,'0')::integer,
                    start_date = :sd, end_date = :ed
                WHERE id=:rid AND contract_id=:cid
            """), {"rid": rid, "cid": contract_id, "sku_code": _sku, "metric": _met, "qty": _qty, "sd": _sd, "ed": _ed})

        db.commit()
        return templates.TemplateResponse("contracts/success.html", {"request": request, "contract_id": contract_id, "inserted": 0})
    except Exception as e:
        db.rollback()
        raise HTTPException(500, str(e))

@app.get("/contracts/new", response_class=HTMLResponse)
def contracts_new(request: Request):
    # Mostra il form di creazione contratto (step 1)
    # Passiamo un dizionario vuoto a "form" per evitare l'errore UndefinedError nel template _form.html
    return templates.TemplateResponse(
        "contracts/new.html",
        {
            "request": request,
            "form": {},      # richiesto da _form.html (usa 'form' o 'c')
            "errors": [],    # opzionale: evita if errors nel template
        },
    )
