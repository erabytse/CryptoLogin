"""
CryptoLogin – Application entry point
Passwordless authentication without stored passwords
"""
import logging
import os
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from slowapi.errors import RateLimitExceeded

from .config import get_settings
from .api.routes import auth, user, health
from .api.dependencies import limiter, rate_limit_exceeded_handler
from .storage.sqlite import SQLiteStorage

# ============================================================
# LOGGING
# ============================================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

# ============================================================
# CONFIGURATION
# ============================================================
settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Gestion du cycle de vie de l'application.
    """
    # Startup
    logger.info("Starting CryptoLogin API v%s", settings.APP_VERSION)
    
    # Initialize the database
    try:
        db_path = settings.DATABASE_URL.replace("sqlite:///", "")
        storage = SQLiteStorage(db_path=db_path, auto_migrate=True)
        logger.info("Database initialized at: %s", db_path)
    except Exception as e:
        logger.error("Failed to initialize database: %s", e)
        raise
    
    yield
    
    # Shutdown
    logger.info("Shutting down CryptoLogin API")


# ============================================================
# APPLICATION
# ============================================================
app = FastAPI(
    title="CryptoLogin API",
    version=settings.APP_VERSION,
    description="""
## CryptoLogin – Passwordless authentication without stored passwords

The server stores no password, no password hash and no email. Users prove
knowledge of a master secret that never leaves their device.

### Recommended flow: V3 (Ed25519 signatures)
1. The client derives an Ed25519 key pair from its `master_secret`
   (PBKDF2-HMAC-SHA256, 600,000 iterations, per-user salt).
2. `POST /auth/v3/register` with `user_id`, `public_key`, `kdf_salt` and a signature
   proving possession of the private key. The server stores the **public key only**.
3. `POST /auth/v3/login/init` returns a random, single-use challenge (valid 60 s).
4. The client signs the challenge; `POST /auth/v3/login/verify` checks the signature
   and returns an **opaque bearer token** (stored hashed on the server).
5. `POST /auth/v3/logout` revokes the token.

A copy of the database contains no value that allows logging in.

### Deprecated flows: V1 and V2
- **V1** sends the master secret to the server. Do not use.
- **V2** has a known weakness: the login proof can be computed from the `user_id`,
  which the server stores and uses as the session value. See `SECURITY.md`.
  Both remain available for backward compatibility and will be removed in 3.0.

### Trade-offs
- No "forgot password": losing the master secret means losing the account.
- Not independently audited yet.

---

**Source**: [GitHub](https://github.com/erabytse/CryptoLogin) ·
**PyPI**: [cryptologin](https://pypi.org/project/cryptologin/) ·
**Protocol**: [docs/protocol_v3.md](https://github.com/erabytse/CryptoLogin/blob/main/docs/protocol_v3.md)
""",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    contact={
        "name": "CryptoLogin Support",
        "url": "https://github.com/erabytse/CryptoLogin/issues",
        "email": "support@erabytse.com"
    },
    license_info={
        "name": "MIT",
        "url": "https://opensource.org/licenses/MIT"
    },
    terms_of_service="https://github.com/erabytse/CryptoLogin/blob/main/LICENSE"
)

# ============================================================
# MIDDLEWARE
# ============================================================

# CORS - Secure configuration
# In development: allow localhost
# In production: restrict to specific domains
ALLOWED_ORIGINS = [
    # Développement local
    "http://127.0.0.1:8000",
    "http://127.0.0.1:8080",
    "http://localhost:8080",
    "http://localhost:8000",
    "http://localhost:3000",
    
    # Production - Demo website
    "https://erabytse.github.io",
    "https://erabytse.github.io/cryptologin-website",
    "https://erabytse.github.io/cryptologin-website/",
    
    # Production - API
    "https://api.docudeeper.com",
]

# Add origins from the configuration (if defined)
if hasattr(settings, 'ALLOWED_ORIGINS') and settings.ALLOWED_ORIGINS:
    ALLOWED_ORIGINS.extend(settings.ALLOWED_ORIGINS)

# In production, do NOT use ‘*’
# In development, we can be more lenient
is_production = os.getenv("ENVIRONMENT", "development") == "production"

# Never combine a wildcard origin with credentials. In development, any
# localhost / 127.0.0.1 port is allowed in addition to the explicit list.
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_origin_regex=None if is_production else r"https?://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
    allow_headers=[
        "Content-Type",
        "Authorization",
        "X-Requested-With",
        "Accept",
        "Origin",
        "User-Agent",
        "X-CSRF-Token",
    ],
    expose_headers=[
        "Content-Length",
        "Content-Type",
        "X-Request-ID",
    ],
    max_age=600,  # 10 minutes
)

# Trusted Host - Secure configuration
# In production, restrict to specific domains
# In development, allow all hosts
if is_production:
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=[
            "api.docudeeper.com",
            "erabytse.github.io",
            "localhost",
            "127.0.0.1",
        ]
    )
else:
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=["*"]
    )

# Rate Limiting
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)

# ============================================================
# ROUTES
# ============================================================
app.include_router(auth.router, prefix=settings.API_PREFIX)
app.include_router(user.router, prefix=settings.API_PREFIX)
app.include_router(health.router, prefix=settings.API_PREFIX)


# ============================================================
# ROOT ENDPOINTS
# ============================================================
@app.get(
    "/",
    tags=["Root"],
    summary="API Root",
    description="Returns basic API information"
)
async def root():
    """API root endpoint."""
    return {
        "name": "CryptoLogin",
        "version": settings.APP_VERSION,
        "description": "Passwordless authentication without stored passwords",
        "docs": "/docs",
        "redoc": "/redoc",
        "health": "/api/v1/health",
        "github": "https://github.com/erabytse/CryptoLogin",
        "demo": "https://erabytse.github.io/cryptologin-website/demo_v2.html"
    }


@app.get(
    "/ping",
    tags=["Health"],
    summary="Ping",
    description="Simple health check endpoint"
)
async def ping():
    """Simple ping to check if the API is active."""
    return {
        "status": "alive",
        "pong": True,
        "version": settings.APP_VERSION
    }


@app.get(
    "/info",
    tags=["Root"],
    summary="System Information",
    description="Returns detailed system information"
)
async def info():
    """Detailed system information."""
    return {
        "name": "CryptoLogin",
        "version": settings.APP_VERSION,
        "environment": os.getenv("ENVIRONMENT", "development"),
        "features": {
            "v1_authentication": True,
            "v2_authentication": True,
            "v3_authentication": True,
            "rate_limiting": True,
            "cors": True,
        },
        "security": {
            "recommended_flow": "v3",
            "authentication": "Ed25519 signature over a single-use challenge (v3)",
            "sessions": "Opaque random tokens, stored hashed (v3)",
            "legacy_flows": "v1/v2 deprecated, see SECURITY.md",
        }
    }