## FastAPI-SSO-Streamlit - Azure AD SSO with FastAPI (backend) and Streamlit (frontend)

This project demonstrates an OAuth2/OIDC authentication flow with Azure Active Directory:
- FastAPI backend secured by `fastapi-azure-auth` (Authorization Code + PKCE)
- Streamlit frontend that triggers auth, exchanges the code for tokens via the backend, and calls `/me`

### Quick architecture
- **Backend**: `api_sso.py`
  - Exposes `/auth/authorize_url`, `/auth/login`, `/auth/callback`, `/me`
  - Uses `SingleTenantAzureAuthorizationCodeBearer` to protect endpoints
  - Builds an authorization URL identical to Swagger UI (PKCE, scopes, redirect)
- **Frontend**: `streamlit_frontend.py`
  - Opens the browser to the Azure AD authorization URL built by the backend
  - Receives `code` and `state` in the query string after login and calls `/auth/callback`
  - Stores the `access_token` in `st.session_state` and displays the profile via `/me`

### Prerequisites
- Python 3.10+
- An Azure AD tenant and a registered application (App Registration)
- Backend environment variables (in `.env`):
  - `OPENAPI_CLIENT_ID` (client ID used for Swagger/Token)
  - `APP_CLIENT_ID` (API audience)
  - `TENANT_ID` (tenant ID)
  - Optional: `REDIRECT_URI` if you want to override automatic deduction

### Installation
```bash
cd /Users/veekah/Downloads/FastAPI-SSO-Streamlit
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Create a `.env` file at the project root:
```env
OPENAPI_CLIENT_ID="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
APP_CLIENT_ID="yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy"
TENANT_ID="zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"
# REDIRECT_URI="http://localhost:8000/oauth2-redirect"
```

### Run the backend
```bash
# In one terminal
source .venv/bin/activate
uvicorn api_sso:app --reload --port 8000
```

### Run the frontend
```bash
# In another terminal
source .venv/bin/activate
streamlit run streamlit_frontend.py --server.port 8501
```

### Authentication flow
1. On the Streamlit page, click “Sign in with Azure”
2. The frontend calls the backend `/auth/authorize_url` and redirects you to Azure AD
3. After login, Azure AD redirects back to the frontend (`http://localhost:8501`) with `code` and `state`
4. The frontend calls `/auth/callback` to exchange the code for tokens (a spinner is shown)
5. On success, the `access_token` is stored in session and `/me` can be called

### Key endpoints (backend)
- `GET /auth/authorize_url`: builds the authorization URL (PKCE)
- `GET /auth/login`: HTTP 302 redirect to Azure AD
- `GET /auth/callback`: exchanges `code` for tokens with Azure AD token endpoint
- `GET /me`: returns a subset of claims (`name`, `preferred_username`)

### Security notes
- The backend validates tokens and can decode JWTs using `python-jose`
- CORS is configured to allow `http://localhost:8000` and `http://localhost:8501`
- The frontend only stores the `access_token` in memory (`st.session_state`)—no HttpOnly cookie here
- For production: consider secure cookies, server-side storage, key rotation, logging, and metrics

### Troubleshooting
- Verify tenant, client IDs, and scopes are correct
- Ensure Azure AD app registration includes `http://localhost:8501` as an allowed redirect
- Use the “Debug tokens” section on the Streamlit page to inspect the last `/auth/callback` response

### Main dependencies
- FastAPI, Uvicorn
- fastapi-azure-auth (Azure OIDC)
- httpx (token endpoint calls)
- python-jose (JWT decoding)
- Streamlit (UI)
- requests (frontend-to-backend calls)
