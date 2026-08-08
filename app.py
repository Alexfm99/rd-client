# -*- coding: utf-8 -*-
"""
app.py — Mini-servidor de skins (reemplazo de Ely.by), con verificación
real de identidad vía Firebase (mismo sistema de login que ya usa el
launcher, sin inventar nada nuevo).
--------------------------------------------------------------------------
Guarda y sirve la skin activa de cada jugador, para que un plugin como
SkinsRestorer (en Aternos u otro server Spigot/Paper) la cargue por URL.

Seguridad — cómo se garantiza que solo el dueño actualiza su skin:
  1. El launcher manda, junto con el .png, el idToken de Firebase de la
     sesión activa (el mismo que ya genera _get_firebase_token() en
     main.py; no hace falta ningún login nuevo).
  2. Este servidor verifica la firma de ese idToken contra las claves
     públicas de Google (usando FIREBASE_PROJECT_ID) — así confirma que
     el token es auténtico y no ha sido falsificado, y saca el UID de
     Firebase Auth del usuario.
  3. Con ese UID, consulta Firestore (colección "usuarios/<uid>") y lee
     el campo "minecraftName" que el propio usuario registró.
  4. La skin se guarda SIEMPRE bajo ese minecraftName real (nunca bajo
     un username que mande el cliente en la URL), así que es imposible
     que alguien autenticado como "Pepito" suba una skin a nombre de
     "Juanito": el servidor decide el nombre, no el cliente.

Endpoints:
  POST /api/skin
       Header:   Authorization: Bearer <idToken de Firebase>
       Form:     file=<png>, model=classic|slim
       Verifica el token, resuelve el minecraftName real del usuario en
       Firestore, y guarda/sustituye su skin. Devuelve la URL pública.

  GET  /skin/<username>.png
       Público, sin auth (así lo puede leer SkinsRestorer libremente).
       Devuelve el .png de la skin activa de ese username.

  GET  /api/skin/<username>/model
       Público. Devuelve {"model": "classic"|"slim"}.

  GET  /health
       Comprobación simple de que el servicio está vivo.
"""
import os
import re
import time
import logging
from flask import Flask, request, send_file, jsonify, abort
from PIL import Image
import requests
import jwt
from jwt import PyJWKClient

app = Flask(__name__)
logging.basicConfig(level=logging.INFO)

# ---------------------------------------------------------------------
# Configuración — mismo proyecto Firebase que usa el launcher.
# ---------------------------------------------------------------------
FIREBASE_PROJECT_ID = os.environ.get("FIREBASE_PROJECT_ID", "radiostudio99")

FIREBASE_JWKS_URL = (
    "https://www.googleapis.com/service_accounts/v1/jwk/"
    "securetoken@system.gserviceaccount.com"
)
_jwk_client = PyJWKClient(FIREBASE_JWKS_URL)

FIRESTORE_BASE = (
    f"https://firestore.googleapis.com/v1/projects/{FIREBASE_PROJECT_ID}"
    f"/databases/(default)/documents"
)

SKINS_DIR = os.path.join(os.path.dirname(__file__), "skins_data")
os.makedirs(SKINS_DIR, exist_ok=True)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,16}$")  # nombres válidos de Minecraft

# Pequeña caché en memoria del minecraftName por UID, para no golpear
# Firestore en cada subida (se refresca cada 5 min).
_name_cache = {}  # uid -> (minecraftName, timestamp)
_NAME_CACHE_TTL = 300


# ---------------------------------------------------------------------
# Verificación del idToken de Firebase
# ---------------------------------------------------------------------
def _verify_firebase_token(id_token):
    """
    Verifica la firma y validez del idToken de Firebase Authentication.
    Devuelve el UID (campo 'sub' del token) si es válido.
    Lanza ValueError con un mensaje claro si no lo es.
    """
    if not id_token:
        raise ValueError("Falta el token de sesión (Authorization: Bearer ...).")
    try:
        signing_key = _jwk_client.get_signing_key_from_jwt(id_token)
        payload = jwt.decode(
            id_token,
            signing_key.key,
            algorithms=["RS256"],
            audience=FIREBASE_PROJECT_ID,
            issuer=f"https://securetoken.google.com/{FIREBASE_PROJECT_ID}",
        )
    except jwt.ExpiredSignatureError:
        raise ValueError("Tu sesión ha caducado, vuelve a abrir el launcher e inicia sesión.")
    except Exception as e:
        raise ValueError(f"Token de sesión inválido: {e}")

    uid = payload.get("sub") or payload.get("user_id")
    if not uid:
        raise ValueError("El token no contiene un UID de usuario válido.")
    return uid


def _get_minecraft_name(uid, id_token):
    """
    Resuelve el minecraftName real del usuario consultando Firestore
    (colección 'usuarios/<uid>', campo 'minecraftName'), igual que lo
    guarda register_firebase_account() en main.py. Usa caché de 5 min.
    """
    cached = _name_cache.get(uid)
    if cached and (time.time() - cached[1]) < _NAME_CACHE_TTL:
        return cached[0]

    url = f"{FIRESTORE_BASE}/usuarios/{uid}"
    headers = {"Authorization": f"Bearer {id_token}"}
    try:
        r = requests.get(url, headers=headers, timeout=10)
    except requests.exceptions.RequestException as e:
        raise ValueError(f"No se pudo consultar Firestore: {e}")

    if r.status_code == 404:
        raise ValueError("No se encontró tu perfil de jugador en Firestore.")
    if r.status_code != 200:
        raise ValueError(f"Firestore respondió con error ({r.status_code}).")

    fields = r.json().get("fields", {})
    name = fields.get("minecraftName", {}).get("stringValue", "").strip()
    if not name:
        raise ValueError(
            "Tu cuenta no tiene un nombre de Minecraft (minecraftName) "
            "registrado en Firestore."
        )
    if not USERNAME_RE.match(name):
        raise ValueError("El nombre de Minecraft registrado no es válido.")

    _name_cache[uid] = (name, time.time())
    return name


def _safe_username(username):
    if not username or not USERNAME_RE.match(username):
        abort(400, description="Nombre de usuario inválido.")
    return username.lower()


def _png_path(username):
    return os.path.join(SKINS_DIR, f"{username}.png")


def _model_path(username):
    return os.path.join(SKINS_DIR, f"{username}.model")


# ---------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------
@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/api/skin", methods=["POST"])
def upload_skin():
    """
    Sube/reemplaza la skin del usuario autenticado. El nombre bajo el
    que se guarda lo decide el propio servidor (minecraftName resuelto
    vía Firestore a partir del token), nunca un valor mandado por el
    cliente, así nadie puede subir una skin a nombre de otro jugador.
    """
    auth_header = request.headers.get("Authorization", "")
    id_token = auth_header[7:] if auth_header.startswith("Bearer ") else None

    try:
        uid = _verify_firebase_token(id_token)
        username = _get_minecraft_name(uid, id_token)
    except ValueError as e:
        abort(401, description=str(e))

    if "file" not in request.files:
        abort(400, description="Falta el archivo 'file'.")

    f = request.files["file"]
    try:
        img = Image.open(f.stream).convert("RGBA")
    except Exception:
        abort(400, description="El archivo no es una imagen PNG válida.")

    w, h = img.size
    if (w, h) == (64, 32):
        canvas = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        canvas.paste(img, (0, 0))
        img = canvas
    elif (w, h) != (64, 64):
        abort(400, description=f"La skin debe ser 64x64 o 64x32 px (se recibió {w}x{h}).")

    username = username.lower()
    img.save(_png_path(username), "PNG")

    model = request.form.get("model", "classic")
    if model not in ("classic", "slim"):
        model = "classic"
    with open(_model_path(username), "w", encoding="utf-8") as mf:
        mf.write(model)

    return jsonify({"ok": True, "username": username, "model": model})


@app.route("/skin/<username>.png")
def get_skin(username):
    username = _safe_username(username)
    path = _png_path(username)
    if not os.path.exists(path):
        abort(404, description="Ese jugador no tiene skin subida.")
    return send_file(path, mimetype="image/png")


@app.route("/api/skin/<username>/model")
def get_model(username):
    username = _safe_username(username)
    path = _model_path(username)
    model = "classic"
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as mf:
            model = mf.read().strip() or "classic"
    return jsonify({"model": model})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
