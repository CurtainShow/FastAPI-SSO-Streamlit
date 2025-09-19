import streamlit as st
import requests

BACKEND_BASE_URL = "http://localhost:8000"

st.set_page_config(page_title="SSO Azure - Streamlit", page_icon="🔐")

if "access_token" not in st.session_state:
    st.session_state.access_token = None
if "last_token_response" not in st.session_state:
    st.session_state.last_token_response = None

st.title("SSO Azure (FastAPI)- Streamlit")

# Lecture fiable des query params
try:
    params = st.query_params.to_dict()
except Exception:
    params = {}

code = params.get("code", [None])[0] if isinstance(params.get("code"), list) else params.get("code")
state = params.get("state", [None])[0] if isinstance(params.get("state"), list) else params.get("state")

# Échange du code contre les tokens (une fois)
if code and state and not st.session_state.access_token:
    with st.spinner("Échange du code contre des tokens..."):
        try:
            resp = requests.get(
                f"{BACKEND_BASE_URL}/auth/callback",
                params={"code": code, "state": state},
                timeout=20,
            )
            st.session_state.last_token_response = {
                "status_code": resp.status_code,
                "body": None,
            }
            try:
                st.session_state.last_token_response["body"] = resp.json()
            except Exception:
                st.session_state.last_token_response["body"] = resp.text
            resp.raise_for_status()
            token_payload = resp.json()
            access_token = token_payload.get("access_token")
            if access_token:
                st.session_state.access_token = access_token
                st.success("Connecté avec succès")
                # Nettoyer l’URL pour éviter de ré-exécuter l’échange
                st.query_params.clear()
            else:
                st.error("Aucun access_token renvoyé par le backend.")
        except Exception as e:
            st.error(f"Erreur lors de l'échange du code: {e}")

col1, col2 = st.columns(2)

with col1:
    if not st.session_state.access_token:
        st.write("Vous n'êtes pas connecté.")
        if st.button("Se connecter avec Azure"):
            try:
                # Récupérer l'URL d'autorisation
                r = requests.get(f"{BACKEND_BASE_URL}/auth/authorize_url", timeout=10)
                r.raise_for_status()
                url = r.json().get("authorization_url")
                if url:
                    st.markdown(f"[Cliquez ici pour vous connecter]({url})")
                else:
                    st.error("URL d'autorisation non disponible.")
            except Exception as e:
                st.error(f"Erreur: {e}")
    else:
        #st.success("Vous êtes connecté.")
        if st.button("Se déconnecter"):
            st.session_state.access_token = None

with col2:
    st.subheader("Profil utilisateur")
    if st.session_state.access_token:
        try:
            r = requests.get(
                f"{BACKEND_BASE_URL}/me",
                headers={"Authorization": f"Bearer {st.session_state.access_token}"},
                timeout=10,
            )
            if r.status_code == 200:
                st.json(r.json())
            else:
                st.warning(f"/me a renvoyé {r.status_code}: {r.text}")
        except Exception as e:
            st.error(f"Erreur lors de l'appel à /me: {e}")
    else:
        st.write("Connectez-vous pour voir votre profil.")

st.divider()
with st.expander("Debug tokens (dernier appel /auth/callback)"):
    st.write(st.session_state.last_token_response)

st.caption("Backend: " + BACKEND_BASE_URL)
