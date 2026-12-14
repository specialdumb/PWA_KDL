import base64
import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("FEEDBACK_DB_PATH", str(BASE_DIR / "feedback.db")))
ADMIN_PIN = os.getenv("ADMIN_PIN", "2026")
IP_SALT = os.getenv("IP_HASH_SALT", "change-me-in-amvera-env")
COOLDOWN_HOURS = int(os.getenv("DEVICE_COOLDOWN_HOURS", "24"))
MAX_IP_PER_HOUR = int(os.getenv("MAX_IP_PER_HOUR", "15"))

app = FastAPI(title="KDL Feedback & PWA Admin")


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_hash TEXT NOT NULL,
                ip_hash TEXT NOT NULL,
                rating INTEGER,
                q_reg INTEGER,
                q_wait TEXT,
                q_doc INTEGER,
                nps INTEGER,
                comment TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_device_time ON feedback(device_hash, created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ip_time ON feedback(ip_hash, created_at)")


init_db()


def hash_value(raw: str) -> str:
    return hmac.new(IP_SALT.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()


class FeedbackIn(BaseModel):
    deviceId: str = Field(min_length=4, max_length=128)
    rating: Optional[int] = Field(default=None, ge=1, le=5)
    q_reg: Optional[int] = Field(default=None, ge=0, le=5)
    q_wait: Optional[str] = Field(default="", max_length=64)
    q_doc: Optional[int] = Field(default=None, ge=0, le=5)
    nps: Optional[int] = Field(default=None, ge=0, le=10)
    comment: Optional[str] = Field(default="", max_length=2000)
    createdAt: Optional[str] = None


@app.get("/")
@app.get("/qr")
def serve_qr_landing():
    return FileResponse(BASE_DIR / "nfc_hub.html")


@app.get("/admin")
def serve_admin_pwa():
    return FileResponse(BASE_DIR / "admin_pwa.html")


ICON_192_PNG = base64.b64decode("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")
ICON_512_PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAYAAAD0eNT6AAASwklEQVR42u3dP4uc57nA4VeDsGJ3rjcQjKwYEoE7QWCrVImNIegb5DMI0iStG4O/ynaxv4AapwtIASsWRmC1VuPIEQgmjTeMZ2e1M7Pvn/vPdbUHzjmefZn799zPu9ob6/V6PQAArax8BAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAABAAAAAPdz0EeR2dvd9HwKwmPuPvvEhJHVjvV6vfQyGPIA4EAAY9gCiQABg4AMIAgGAoQ8gBgQABj6AIBAAGPwAQkAAGPoAiAEBYPADIAQEgMEPgBAQAIY+AGJAABj8AAiBqfhjQIY/gO9rGwA8SAC2AQLA4AdACAgAgx8AIVCDdwAMfwDf8zYAHghFC+C7UwB4gD2sAL5XBYCH1EMJ4PtWAHgQPYAAvocFgIfOwwbge1kAeMgMfQDf0wLAA2XwA/jeFgAtHiJDH8D3uABo9NAY/AC+0wVAowfF4Afw/S4AGj0cBj+A7/psVh4IDwRARnN//1b7OwKlNgBz/nAMfgDf/wKg0Q/f4AcwCyrMgpUfuOEPUMVc39MVrgPSbwDm+CEY/ADmQ7X5sPLDNfwBbAP6bQLSBoDhD4AIOF7KK4CpP2yDH6AesyP5BsAPEICI3+/ZNgGpAsDwB0AENN0AGP4A+L5vFABTVpWHAUAEdNsCpHgJcKoP0+AHoOuMWfnBAGAb0G8TsPLDBkAE9JsLoQNginoy/AGYaz5E3gKEDYBqf3cZgJ6izrNVpw/L6R+AJeZExAhY+aECQL95ES4A3PsDUDECom0BQgWA4Q+ACGi6ATD8ATBHGgWAt/4B6CDKvCu7AXD6B8A8CR4AY9eQ4Q9A5LkSYQuw8kMCgH7zZfEAcPcPQEdLz79Vpf94p38AMm0BloyAlR8KAPSbN4sFgNU/ACw3D0tsAJz+ATB3GgYAAJAgAMZcdzj9A5B9C7DENcDKhw8A/ebQ7AHg5T8AWH4+pt0AOP0DYB4lCQCnfwCIMSdTbgCc/gEwlxoGAACQJADGWms4/QNQeQsw1zWADQAA2ADEPv0DQAdzzM1UGwDrfwDMqYYBAAA0CwCnfwDMq0QB4P4fAOLNT1cAANBQigCw/gcgkwxza9IAsP4HgJhz1BUAADQUPgCs/wHIKPr8sgEAABuA8bj/B4C489QGAABsAGJx/w9AZpHnmA0AANgAAAAC4EheAASA2HPVBgAAbADi8AIgABVEnWc2AABgAwAACAAAQAAAAAJgJ78CyBS+uP2BDwFobez5GnID4DcAEAFAJRHnmisAUvjo6df/jwAhACAAsA0AQAAgAgAQAJRyfg0gAgAEAHgvAEAA0D0EABAAFLTrGkAEAAgAcCUAIADoHgIACACKuOoaQAQACABwJQAgAOgeAgAIABI75BpABAAIABABAAKAzhEgBAABAAkdew1gGwAgAEAEAAIAOkeAEAAEACQxxjWAbQAgAAARAAgAEAEAAgBCGvsaYDMChAAgAMA2AEAAgAgAEACwqKmuAbYjQAgAAgBsAwAEAIgAAAEAs5vjGmA7AoQAIADANgBAAIAIABAAMIu5rwFEACAAAO8FAAIAuocAgACAGS15DSACAAEAuBIABAB03ALYBgACAGwDfAiAAAARACAAYHTRrgE2I0AIAAIAbAMABACIAAABANcS9RpgOwKEACAAwDYAQACACAAQAHCwDNcA2xEgBAABALYBAAIARACAAIC9ZLsGEAGAAAC8FwAIAOgeAgACAA6Q+RpABAACAHAlAAgA6B4CAAIArlDlGkAEAAIAcCUACADoHgIAAgB2qHgNIAIAAQCIAEAAQOcIEAKAAIAN1a8BbAMAAQCIAEAAQOcIEAKAAKC9TtcAtgGAAABEACAAQAQAAgCa6XoNsBkBQgAEAGAbAAgAQAQAAgCK6n4NsB0BQgAEAGAbAAgAQAQAAgAKcQ1weQQIARAAgG0Agbz68o4PAQEAiIAunp6+Nzw9fU8EIABgDK4BRECGoX8++Lc3AUKAQ930EQDHRIBgmm/w7+vVl3eGW3/8tw8NGwBgOi8enPgQZjjxH8o2AAEAR3Cq3c/v/vSDDyHY4N8VAiAAAFuABEP/0MH/3aevRQBH8w4A4PS/4OCf2nkEeDcAGwC4gmsAw3+uE/+cbAOwAQBGHf4vHpwM737+3AcU4LRvG4AAADD43xgCIgBXALCDa4D9Tv+8efBHHP7b2wAEAMDRw99vA+QZ/NsRIAT6cgUAOPmPMPQzcyVgAwBscA1ApdO+bQACAJjk9N/pGqDS4N8VAvTgCgC49vDvMvS7cCVgAwDtuQag8mn/qgiwDRAAgNP/XipdA2QZ/Ff9PYAxQoCaXAEAowz/SoOf3RHgWsAGAFrpcg3Qefgf+9f4uoYAAgDggkzXAIa+COjMFQDQ7vRv6I8TAa4EbACgvMrXAJ2GvxO/bQA2AMCEwz/Snwg28G0DEABAIwb//CEgAnJxBQB7qnYNUHX1b82/bAS4FhAAQPPhP+dvA/g1vnghQHyuAIDUp33iRoArARsAKKPCNUCF1b/Tfp4IsA0QAEDD4T/2NYDBv9vUfw9gjBAgHlcAYPiHP+1TYxswDH5d0AYAEvMngucb/IZ/3RBAAADFT/+HXgMY/CKAebgCAMM/xGmfnhHgSsAGAFLJcg0Qffg77WMbIACAwravAQx+tiNACAgAsAUofPo3+LENEABAk+H//VdvDd9/9ZbBjwgIxkuAwGSDH64TAV4QFAAQ1kdPvx6+uP2B0/8O/3p+2NfLb05ee6C4EAIiQAAAiYb/MAzD6f2Xw8OzdyYJBrFgG4AAAAIO/6nZLlz03aevh1/+te5Xum2AAIBwIl4DIBhEAAIAnP4Xc+g1QMZgEAvzR8AwuBIQAECr1X/2WBAMtgECAIpZ6hogw/DPugWYMhg++Xa/weXfTrANEAAADd1++O1RA9E2AAEAhVn9s80Q5BD+KWAYyZx/GyDb8D+9/9ID8pN91/8gAAAnf0AAADj9gwCAUKa+Bsh8+ncNAAIAaDb8cfpHAACN2QKAAICyprgGcPoHBAA0Y/jnZ/2PAADaD3/XACAAoKw5/1EgnP5BAIDTP4AAAMM/JtcAIACgrGOvAZz867D+RwAA2AKAAACc/p3+QQBAWYdcAxj+gAAAWnANAAIAWnP6r8X6HwEAXHkNYPgDAgCc/Nupdg3g9I8AAAAEAHS26xrA6b/uFgAEALCT4V+T9T8CADD8AQEA+BPBV8l+DeD0jwAALvX7v/3XhwAIAOjo7bs3h7fv3vRBAAIAOnjx4ORCCPBzWa8BrP8RAIBtACAAgN2n/10hQM4tgNM/AgC41pC3DQAEADQ6/QsBQAAAPwuBrrJcA1j/IwCAUU7/tgGAAABsA5z+QQBAt9N/922AvxAIAgBoHAJO/yAAoO3p/7IQsAUABADYBgAIAIh0+p96SIuA+Vj/IwAA24AZuAYAAQApT/9LhABO/yAAwDYAQABA5dN/1RBwDQACADgyBLge638EAJDi9F91GwAIAKDRNmDJawCnfwQAkPL0bxsACABw4k4bAl4GBAEATv9NImVp1v8IAKA01wIgAIDmIRDZnNcATv8IAOCCKut/2wAQAABCAAQA0PH0f1kIRDLHNYD1PwIAwDYABAA4/e9/+q84MKP8N025BXD6RwAA2AaAAACn/xMfghAAAQBwHgJLmOIawPofAQA4/dsGgAAAiLwNcPoHAQBO/422Af5CIAgAoHEIAAIAnP4DhkD0LYD1PwIASDH0bAMAAQBO/8LI6R8EANBvG+BlQBAA4PTfOASc/kEAAIlCABAA4PRvG3AU1wAgAADbgCtZ/yMAAKf/ItsAWwAQAIBtgNM/CACoMbhsAwABACOz/q8RAq4BQAAABUPguqz/QQCA03/xbQAgAIBG24DLrgGc/kEAgNO/bQAIAHL4x29/7UOAPUPAy4BwOdmcyKu//2r48LPDI+De4yc+PKf/ViHw46PXO/9n1v8gAFL78LNXwz//cmuyrYFgoEIEDMNwaQgAAiDV6X8unYJhitO/++hYIXA6vBwenr3j9A8CoMbwP3QLECkYskcDCbcBZz4HEACFRIqAqaNhimBw91/fj49eD+9+/nz45M8+CxAABU7/VSIgWzCQa+gPwzD8wscBAqDi8O8WAWMGw50//MeHVHTwG/ogAFoRATjtAwKg0emfwzn95x/6wzA47YMAMPxtATD0AQHQnAhw+q86+AEB4PR/hXuPn/ibAQvxjwA57YMAYJHhf/6/597jZyLA6T/d0HfaBwHAKDHhKgBDHxAALU7/m7wP4PRv8AMCoNnwP+d9AKINfYMfBAAzxUX39wGc/g19QAC0Ov2LAJYe+gY/CAAWGv6bXAfgtA8IgIaxcevjZ+3+u+dc/3f7NwCc9kEAkOD0f/5/01UAhj4gABoN/01drgK8/Dfd0Df4QQCQMD5uffzM+wAY+tDcykfQ6/S/+f/DvcdPnP65MPgvW/Mb/mADQOLhv70JgMtO+078IAAorOJVgNO/oQ8IAKf/PbYA3gcw9A1+EAA0GP67Vv9VIsDp32kfEABcMfSrRsASov0jQE77gABofPo/5iW/zBHQ/fRv6AMCoOnw91a/oW/wAwKgiSmGfsYtQLfTv9M+IAAanv7nOOl7H8BpHxAABBj+S6z3s0RA5dO/oQ8IgIYi3OnbBMQc+gY/IACKnf69yNf39G/wAwKg2fCPPvRtAQx9QAAwkmwn/YgREOX0f+g/ArTv0Df4AQFQ4PRfYbVvEzD9Sd/QBwRAgeFf8T4/SgRkufs3+AEB0ESHl/hsAgx9QAA4/f/0J3Ux9A9h8AMCwInfFuBA0db/3uQHBAAiAIMfEACIgOqnf0MfEACIAAx+QABAp9O/wQ8IAGwBnPYBBAAioNrp3+AHBAA02QQY+oAAgJkjYMnTv8EPCABosgkw9AEBAAub8/Rv8AMCAJpsAQx9QABAsAiY8vRv8AMCABptAgx+AAFA4AgY8/Rv6AMIABox+AEEAIm2ANc5/Rv6AAKAxBFg8AMIABpFwCGnf0MfQADQaBNg8AMIAApFwJtO/4Y+gACgEYMfQABQeAuwefo39AGmt/IRECECzge/4Q8gAGjE4AcQAACAAAAABAAAIAAAAAEAAAgAAEAAAAACAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAIZhGM7uvu8nA0AZEefa6AFw/9E3ftIAEHy+ugIAgIYEAAAIAABAAAAAAmBOfhMAgAqizjMbAACwARiHXwUEgNhz1QYAAGwAAAABsDAvAgKQWeQ5ZgMAADYA4/EiIADEnac2AABgAxCP9wAAyCj6/LIBAAAbgHF5DwAAYs7RFBsA1wAAZJJhbrkCAICGJg8A1wAAEG9+ptkAuAYAwLxqGAAAQNMAsAUAwJxKFADeAwCAWHPTFQAANDRbAIxVM64BAIhorPk019bcBgAAbAB6VRYAdJ1LswaAlwEBIMacTHsFYAsAgHmUKABsAQBg+fmY+iVAWwAAzKFEATBm5YgAALIP/yW2434NEAAaKhEAtgAAmDtJAsDLgACw3DwscwVgCwCAeZMkAMauHhEAQKbhv+Q2fPENgKsAADpaev6V+y0AWwAAzJckAeAqAIBOwz/C9nvlhwUA/eZJmADwLgAAHUSZd6X/JUBbAADMkQQBMEUViQAAosyPSNvucBsAEQCA4d8wADL9MAEwL7IKGQBTVZIIAGCJORHxRfewGwC/FQBABVHn2arbh2YLAMBc8yHyYXblhwyA4d9vLoQPAO8DAJBx+Ee/yr6xXq/X3evM+wYABn+3uZLmCmDKD9M2AMDw73aoXHkMRACA7/t+UgXA1FXloQAw/Duc/lNuAEQAAIb/9aV5CXCJQe3lQACDv+q8SPsOwBwftm0AgOFf9bCY+iVAEQCA4X+ctFcASwxpVwIAZkKVmVDi1wDn+iHYBgAY/lUOhCU2AEsMaNsAAN//AqDpQyAEAHznZ1XuXwKc+4fjWgDA8LcBaPxg2AYA+H4XAI0fEiEA4DtdADR+YIQAgO9xAdD44REDAL63BYAHSggA+J4WAF0fLjEA4HtZADR/2MQAYOj7HhYAHkBBAPi+9X0rALo/lB5SwPeq71UB4GH1AAO+O313CgAPMwAG//FWPgIPBYDveRsAbAMADH4BgBAAMPgFgBAAwOAvwTsAHiYA39c2ANgGABj8AgAxAGDoCwCEAIDBLwAQAgAGvwBADAAY+gIAIQBg8AsABAGAgS8AEAMAhr4AQBAABj4CAFEAGPYIAMQBYMgjAACAa/LHgABAAAAAAgAAEAAAgAAAAAQAACAAAAABAAAIAABAAAAAAgAAEAAAgAAAAAQAACAAAAABAAAIAABAAABAT/8DBvCM69CRBP0AAAAASUVORK5CYII=")


@app.get("/manifest.json")
def serve_manifest():
    manifest = {
        "id": "/admin",
        "name": "КДЛ на Измайлова — Статистика",
        "short_name": "КДЛ Админ",
        "start_url": "/admin",
        "scope": "/",
        "display": "standalone",
        "background_color": "#F5F4F1",
        "theme_color": "#AD2B23",
        "icons": [
            {
                "src": "/icon-192.png",
                "sizes": "192x192",
                "type": "image/png",
                "purpose": "any maskable",
            },
            {
                "src": "/icon-512.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "any maskable",
            },
        ],
    }
    return JSONResponse(manifest, media_type="application/manifest+json")


@app.get("/icon-192.png")
def serve_icon_192():
    return Response(content=ICON_192_PNG, media_type="image/png")


@app.get("/icon-512.png")
def serve_icon_512():
    return Response(content=ICON_512_PNG, media_type="image/png")


@app.get("/sw.js")
def serve_sw():
    sw = """
const CACHE_NAME = 'kdl-admin-v1';
self.addEventListener('install', (event) => {
  self.skipWaiting();
});
self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});
self.addEventListener('fetch', (event) => {
  if (event.request.url.includes('/api/')) return;
  event.respondWith(
    fetch(event.request).catch(() => caches.match(event.request))
  );
});
"""
    return PlainTextResponse(sw.strip(), media_type="application/javascript")


@app.post("/api/feedback")
def submit_feedback(payload: FeedbackIn, request: Request):
    now = datetime.now(timezone.utc)
    device_cookie = request.cookies.get("kdl_device_uid") or payload.deviceId
    device_hash = hash_value(device_cookie)

    forwarded = request.headers.get("x-forwarded-for", "")
    client_ip = forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else "unknown")
    ip_hash = hash_value(client_ip)

    device_cutoff = (now - timedelta(hours=COOLDOWN_HOURS)).isoformat()
    ip_cutoff = (now - timedelta(hours=1)).isoformat()

    with get_db() as conn:
        existing = conn.execute(
            "SELECT id FROM feedback WHERE device_hash = ? AND created_at >= ? LIMIT 1",
            (device_hash, device_cutoff),
        ).fetchone()
        if existing:
            raise HTTPException(status_code=429, detail="С этого устройства уже оставлен отзыв за последние 24 часа")

        ip_count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM feedback WHERE ip_hash = ? AND created_at >= ?",
            (ip_hash, ip_cutoff),
        ).fetchone()["cnt"]
        if ip_count >= MAX_IP_PER_HOUR:
            raise HTTPException(status_code=429, detail="Слишком много запросов с одного IP")

        conn.execute(
            """
            INSERT INTO feedback (device_hash, ip_hash, rating, q_reg, q_wait, q_doc, nps, comment, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                device_hash,
                ip_hash,
                payload.rating,
                payload.q_reg if payload.q_reg else None,
                (payload.q_wait or "").strip(),
                payload.q_doc if payload.q_doc else None,
                payload.nps,
                (payload.comment or "").strip(),
                now.isoformat(),
            ),
        )

    return {"ok": True}


@app.get("/api/admin/stats")
def get_admin_stats(x_admin_pin: str = Header(default="")):
    if x_admin_pin != ADMIN_PIN:
        raise HTTPException(status_code=401, detail="Неверный ПИН-код")

    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT rating, q_reg, q_wait, q_doc, nps, comment, created_at
            FROM feedback
            ORDER BY created_at DESC
            LIMIT 500
            """
        ).fetchall()

    items = [
        {
            "rating": r["rating"],
            "q_reg": r["q_reg"],
            "q_wait": r["q_wait"],
            "q_doc": r["q_doc"],
            "nps": r["nps"],
            "comment": r["comment"],
            "createdAt": r["created_at"],
        }
        for r in rows
    ]
    return {"items": items}
