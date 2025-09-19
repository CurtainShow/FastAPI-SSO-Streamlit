import uvicorn
from fastapi import FastAPI, Security, Header, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi_azure_auth import SingleTenantAzureAuthorizationCodeBearer
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse

from pydantic import AnyHttpUrl, computed_field
from pydantic_settings import BaseSettings

from contextlib import asynccontextmanager
from typing import AsyncGenerator
from jose import jwt
from jose.utils import base64url_decode  # potentially useful if custom validation is needed
from urllib.parse import urlencode

import secrets
import hashlib
import base64
import httpx
import os


class Settings(BaseSettings):
    BACKEND_CORS_ORIGINS: list[str | AnyHttpUrl] = ['http://localhost:8000', 'http://localhost:8501']
    OPENAPI_CLIENT_ID: str = ""
    APP_CLIENT_ID: str = ""
    TENANT_ID: str = ""
    SCOPE_DESCRIPTION: str = "user_impersonation"
    REDIRECT_URI: str = ""  # Optionnel: URL de callback après login (front ou back)

    @computed_field
    @property
    def SCOPE_NAME(self) -> str:
        return f'api://{self.APP_CLIENT_ID}/{self.SCOPE_DESCRIPTION}'

    @computed_field
    @property
    def SCOPES(self) -> dict:
        return {
            self.SCOPE_NAME: self.SCOPE_DESCRIPTION,
        }

    @computed_field
    @property
    def OPENAPI_AUTHORIZATION_URL(self) -> str:
        return f"https://login.microsoftonline.com/{self.TENANT_ID}/oauth2/v2.0/authorize"

    @computed_field
    @property
    def OPENAPI_TOKEN_URL(self) -> str:
        return f"https://login.microsoftonline.com/{self.TENANT_ID}/oauth2/v2.0/token"

    class Config:
        env_file = '.env'
        env_file_encoding = 'utf-8'
        case_sensitive = True

settings = Settings()

@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """
    Load OpenID config on startup.
    """
    await azure_scheme.openid_config.load_config()
    yield

app = FastAPI(
    swagger_ui_oauth2_redirect_url='/oauth2-redirect',
    swagger_ui_init_oauth={
        'usePkceWithAuthorizationCodeGrant': True,
        'clientId': settings.OPENAPI_CLIENT_ID,
        'scopes': settings.SCOPE_NAME,
    },
)

if settings.BACKEND_CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[str(origin) for origin in settings.BACKEND_CORS_ORIGINS],
        allow_credentials=True,
        allow_methods=['*'],
        allow_headers=['*'],
    )


azure_scheme = SingleTenantAzureAuthorizationCodeBearer(
    app_client_id=settings.APP_CLIENT_ID,
    tenant_id=settings.TENANT_ID,
    scopes=settings.SCOPES,
)

# Static files mount (frontend minimal)
public_dir = os.path.join(os.path.dirname(__file__), "public")
if not os.path.isdir(public_dir):
    os.makedirs(public_dir, exist_ok=True)
app.mount("/app", StaticFiles(directory=public_dir, html=True), name="static")


PKCE_STORE: dict[str, str] = {}


def _default_swagger_redirect_uri() -> str:
    # Essaie de déduire à partir de BACKEND_CORS_ORIGINS, sinon fallback localhost
    try:
        origin = str(settings.BACKEND_CORS_ORIGINS[0]).rstrip("/")
        return f"{origin}/oauth2-redirect" #{origin}/oauth2-redirect
    except Exception:
        return "http://localhost:8000/oauth2-redirect" #http://localhost:8000/oauth2-redirect


def _resolve_redirect_uri_for_swagger_flow() -> str:
    configured = getattr(settings, "REDIRECT_URI", "")
    return configured if configured else _default_swagger_redirect_uri()


def _generate_pkce_pair() -> tuple[str, str]:
    # Génère un code_verifier et son code_challenge S256
    verifier = secrets.token_urlsafe(64)
    sha256 = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(sha256).decode("ascii").rstrip("=")
    return verifier, challenge


def build_authorization_url_swagger_style() -> str:
    """Construit l’URL d’autorisation identique à Swagger UI.

    - client_id: OPENAPI_CLIENT_ID
    - scope: uniquement settings.SCOPE_NAME
    - redirect_uri: absolu vers /oauth2-redirect
    - PKCE: code_challenge S256
    """
    scope = settings.SCOPE_NAME
    redirect_uri_value = _resolve_redirect_uri_for_swagger_flow()

    # PKCE
    code_verifier, code_challenge = _generate_pkce_pair()
    state = secrets.token_urlsafe(24)
    PKCE_STORE[state] = code_verifier

    params = {
        "response_type": "code",
        "client_id": settings.OPENAPI_CLIENT_ID,
        "redirect_uri": "http://localhost:8501", #redirect_uri_value
        "scope": scope,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    return f"{settings.OPENAPI_AUTHORIZATION_URL}?{urlencode(params)}"

# --- JWT decode util
async def decode_azure_jwt(bearer_token: str) -> dict:
    """Décoder et valider un JWT Azure AD en utilisant la configuration OpenID et les JWKS.

    - Supprime le préfixe "Bearer " si présent
    - Valide la signature via la clé JWKS correspondante
    - Vérifie issuer et audience
    - Retourne les claims (dict)
    """
    if bearer_token.lower().startswith("bearer "):
        token = bearer_token.split(" ", 1)[1].strip()
    else:
        token = bearer_token.strip()

    # S'assurer que la config OIDC est chargée
    if not azure_scheme.openid_config.loaded:
        await azure_scheme.openid_config.load_config()

    unverified_header = jwt.get_unverified_header(token)
    kid = unverified_header.get("kid")
    if not kid:
        raise ValueError("JWT sans en-tête 'kid'.")

    jwks = azure_scheme.openid_config.jwks
    if not jwks or not jwks.get("keys"):
        raise ValueError("JWKS introuvables pour valider le token.")

    matching_keys = [k for k in jwks["keys"] if k.get("kid") == kid]
    if not matching_keys:
        raise ValueError("Clé publique correspondante (kid) introuvable dans JWKS.")

    public_key_jwk = matching_keys[0]

    # Paramètres de validation standard Azure AD v2.0
    issuer = f"https://login.microsoftonline.com/{settings.TENANT_ID}/v2.0"
    audience = settings.APP_CLIENT_ID

    # python-jose accepte un JWK dict comme clé publique pour RS256
    claims = jwt.decode(
        token,
        public_key_jwk,
        algorithms=["RS256"],
        audience=audience,
        issuer=issuer,
        options={
            "verify_aud": True,
            "verify_signature": True,
            "verify_exp": True,
        },
    )
    # claims est déjà un dict
    return dict(claims)


def extract_bearer_from_header(authorization_header: str | None) -> str:
    """Extrait le token Bearer depuis un header Authorization."""
    if not authorization_header:
        raise ValueError("Header Authorization manquant.")
    parts = authorization_header.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise ValueError("Format du header Authorization invalide. Attendu: 'Bearer <token>'.")
    return parts[1]


async def get_current_claims(user=Security(azure_scheme)) -> dict:
    """Retourne automatiquement les claims du token vérifié sous forme de dict.

    La dépendance `Security(azure_scheme)` valide le token côté Azure AD et
    fournit un objet utilisateur/jeton vérifié avec ses claims.
    """
    try:
        # `user` possède généralement un attribut `claims` (mapping-like)
        return dict(getattr(user, "claims", {}))
    except Exception as exc:
        raise HTTPException(status_code=401, detail=f"Impossible de lire les claims: {exc}")


@app.get("/", dependencies=[Security(azure_scheme)])
async def root():
    return {"message": "Hello World"}


@app.get("/auth/authorize_url")
async def get_authorize_url():
    """Retourne l’URL d’autorisation Azure AD (mêmes paramètres que Swagger)."""
    return {"authorization_url": build_authorization_url_swagger_style()}


@app.get("/auth/login")
async def auth_login():
    """Redirige l’utilisateur vers Azure AD (PKCE, mêmes paramètres que Swagger)."""
    return RedirectResponse(build_authorization_url_swagger_style(), status_code=302)


@app.get("/auth/callback")
async def auth_callback(code: str | None = None, state: str | None = None, error: str | None = None, error_description: str | None = None):
    """Callback OAuth2: échange le code contre des tokens à l’aide de PKCE.

    Renvoie la réponse du token endpoint (access_token, id_token, ...).
    """
    if error:
        raise HTTPException(status_code=400, detail=f"Azure error: {error} - {error_description}")
    if not code or not state:
        raise HTTPException(status_code=400, detail="Paramètres 'code' et 'state' requis")

    # Récupérer le code_verifier associé au state
    code_verifier = PKCE_STORE.pop(state, None)
    if not code_verifier:
        raise HTTPException(status_code=400, detail="State invalide ou expiré")

    token_url = settings.OPENAPI_TOKEN_URL
    redirect_uri_value = _resolve_redirect_uri_for_swagger_flow()

    data = {
        "grant_type": "authorization_code",
        "client_id": settings.OPENAPI_CLIENT_ID,
        "code": code,
        "redirect_uri": "http://localhost:8501",
        "code_verifier": code_verifier,
    }

    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(token_url, data=data, headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": "http://localhost:8000"})
    if resp.status_code >= 400:
        try:
            detail = resp.json()
        except Exception:
            detail = {"error": resp.text}
        raise HTTPException(status_code=resp.status_code, detail=detail)

    token_response = resp.json()
    # Option: vous pouvez ici stocker le token en cookie sécurisé/httpOnly si nécessaire
    return token_response


@app.get("/me")
async def me(claims: dict = Depends(get_current_claims)):
    # Ex: récupérer l’UPN, l’oid, les roles, etc., sans gérer le header manuellement
    return {"name": claims.get("name"), "email": claims.get("preferred_username")}


if __name__ == '__main__':
    uvicorn.run('appstreamlitsso:app', reload=True)