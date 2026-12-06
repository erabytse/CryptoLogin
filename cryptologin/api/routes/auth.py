"""
Authentication paths
"""
import logging
from typing import Any
from fastapi import APIRouter, Depends, HTTPException, status, Request

from ...core.user_manager import UserManager
from ...core.user_manager_v2 import UserManagerV2
from ...core.auth_v3 import AuthManagerV3
from ...core.exceptions import (
    UserNotFoundError,
    UserAlreadyExistsError,
    AuthenticationError,
    InvalidSecretError
)
from ..models import (
    RegisterRequest,
    RegisterV2Request,
    LoginInitRequest,
    LoginInitV2Request,
    LoginVerifyRequest,
    LoginVerifyV2Request,
    RegisterV3Request,
    LoginInitV3Request,
    LoginVerifyV3Request,
    LoginInitV3Response,
    TokenV3Response,
    AuthInitResponse,
    AuthResponse,
    MessageResponse,
    ErrorResponse
)
from ..dependencies import (
    get_current_user, 
    get_user_manager, 
    get_user_manager_v2, 
    get_limiter,
    get_auth_v3,
    security,
)
from fastapi.security import HTTPAuthorizationCredentials
from typing import Optional

from ..dependencies import limiter as rate_limiter

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["Authentication"])

# ============================================================
# V1 ROUTES (Legacy)
# ============================================================

@router.post(
    "/register",
    response_model=MessageResponse,
    responses={
        400: {"model": ErrorResponse},
        409: {"model": ErrorResponse},
        500: {"model": ErrorResponse}
    }
)
@rate_limiter.limit("10/minute")
async def register(
    request: Request,
    user_data: RegisterRequest,
    user_manager: UserManager = Depends(get_user_manager)
) -> Any:
    """V1: Register a new user (legacy)."""
    try:
        user_id = user_manager.register_user(
            user_data.master_secret,
            user_data.user_data or {}
        )
        
        return MessageResponse(
            message="User registered successfully",
            data={"user_id": user_id}
        )
        
    except InvalidSecretError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except UserAlreadyExistsError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(e)
        )
    except Exception as e:
        logger.exception("Registration failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Registration failed"
        )


@router.post(
    "/login/init",
    response_model=AuthInitResponse,
    responses={
        400: {"model": ErrorResponse},
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
        500: {"model": ErrorResponse}
    }
)
@rate_limiter.limit("30/minute")
async def login_init(
    request: Request,
    login_data: LoginInitRequest,
    user_manager: UserManager = Depends(get_user_manager)
) -> Any:
    """V1: Initiate login (legacy)."""
    try:
        challenge = user_manager.initiate_login(login_data.master_secret)
        
        return AuthInitResponse(
            challenge=challenge,
            message="Please decrypt the challenge and submit it with /verify"
        )
        
    except InvalidSecretError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except UserNotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e)
        )
    except AuthenticationError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e)
        )
    except Exception as e:
        logger.exception("Login initiation failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Login initiation failed"
        )


@router.post(
    "/login/verify",
    response_model=AuthResponse,
    responses={
        400: {"model": ErrorResponse},
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
        500: {"model": ErrorResponse}
    }
)
@rate_limiter.limit("30/minute")
async def login_verify(
    request: Request,
    verify_data: LoginVerifyRequest,
    user_manager: UserManager = Depends(get_user_manager)
) -> Any:
    """V1: Verify login (legacy)."""
    try:
        session = user_manager.complete_login(
            verify_data.master_secret,
            verify_data.challenge_response
        )
        
        return AuthResponse(
            user_id=session.user_id,
            session_id=session.user_id,
            expires_at=session.expires_at,
            message="Authentication successful"
        )
        
    except InvalidSecretError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except UserNotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e)
        )
    except AuthenticationError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e)
        )
    except Exception as e:
        logger.exception("Login verification failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Login verification failed"
        )


# ============================================================
# V2 ROUTES (Zero-Knowledge-Inspired)
# ============================================================

@router.post(
    "/register_v2",
    response_model=MessageResponse,
    responses={
        400: {"model": ErrorResponse},
        409: {"model": ErrorResponse},
        500: {"model": ErrorResponse}
    }
)
@rate_limiter.limit("10/minute")
async def register_v2(
    request: Request,
    register_data: RegisterV2Request,
    user_manager_v2: UserManagerV2 = Depends(get_user_manager_v2)
) -> Any:
    """
    V2: Register a new user (Zero-Knowledge-Inspired).
    
    The user_id is derived from master_secret on the client side.
    The server NEVER sees the master_secret.
    """
    try:
        
        result = user_manager_v2.register_user_v2(
            register_data.user_id,
            register_data.user_data or {}
        )
        
        return MessageResponse(
            message="User registered successfully (V2)",
            data={"user_id": result}
        )
        
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except UserAlreadyExistsError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(e)
        )
    except Exception as e:
        logger.exception("Registration failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Registration failed"
        )


@router.post(
    "/login/init_v2",
    response_model=AuthInitResponse,
    responses={
        400: {"model": ErrorResponse},
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
        500: {"model": ErrorResponse}
    }
)
@rate_limiter.limit("30/minute")
async def login_init_v2(
    request: Request,
    init_data: LoginInitV2Request,
    user_manager_v2: UserManagerV2 = Depends(get_user_manager_v2)
) -> Any:
    """
    V2: Initiate login - returns encrypted challenge.
    
    The client must decrypt this challenge using the master_secret.
    """
    try:
        
        challenge_token = user_manager_v2.initiate_login_v2(init_data.user_id)
        
        return AuthInitResponse(
            challenge=challenge_token,
            message="Please decrypt the challenge and submit it with /verify_v2"
        )
        
    except UserNotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e)
        )
    except Exception as e:
        logger.exception("Login initiation failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Login initiation failed"
        )


@router.post(
    "/login/verify_v2",
    response_model=AuthResponse,
    responses={
        400: {"model": ErrorResponse},
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
        500: {"model": ErrorResponse}
    }
)
@rate_limiter.limit("30/minute")
async def login_verify_v2(
    request: Request,
    verify_data: LoginVerifyV2Request,
    user_manager_v2: UserManagerV2 = Depends(get_user_manager_v2)
) -> Any:
    """
    V2: Verify login - decrypts and verifies the challenge.
    
    The client sends the encrypted challenge back.
    The server decrypts it using Flash512 and verifies it.
    """
    try:
    
        session = user_manager_v2.complete_login_v2(
            verify_data.user_id,
            verify_data.challenge_response
        )
        
        return AuthResponse(
            user_id=session.user_id,
            session_id=session.user_id,
            expires_at=session.expires_at,
            message="Authentication successful (V2)"
        )
        
    except UserNotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e)
        )
    except AuthenticationError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(e)
        )
    except Exception as e:
        logger.exception("Login verification failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Login verification failed"
        )



# ============================================================
# V3 ROUTES (recommended): Ed25519 signatures + opaque sessions
# ============================================================

@router.post(
    "/v3/register",
    response_model=MessageResponse,
    status_code=status.HTTP_201_CREATED,
    responses={400: {"model": ErrorResponse}, 409: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
@rate_limiter.limit("10/minute")
async def register_v3(
    request: Request,
    body: RegisterV3Request,
    auth_v3: AuthManagerV3 = Depends(get_auth_v3),
) -> Any:
    """
    V3: register an Ed25519 public key.

    The client derives its key pair from the master secret and signs the
    registration message. The server stores the public key and salt only.
    """
    try:
        credential = auth_v3.register(body.user_id, body.public_key, body.kdf_salt, body.signature)
        return MessageResponse(message="User registered successfully (V3)", data={"user_id": credential.user_id})
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except AuthenticationError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid registration signature")
    except UserAlreadyExistsError:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User already exists")
    except Exception:
        logger.exception("V3 registration failed")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Registration failed")


@router.post(
    "/v3/login/init",
    response_model=LoginInitV3Response,
    responses={400: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
@rate_limiter.limit("30/minute")
async def login_init_v3(
    request: Request,
    body: LoginInitV3Request,
    auth_v3: AuthManagerV3 = Depends(get_auth_v3),
) -> Any:
    """V3: get a single-use challenge (valid 60 s) and the salt needed to re-derive the key."""
    try:
        c = auth_v3.initiate_login(body.user_id)
        return LoginInitV3Response(
            challenge_id=c.challenge_id, challenge=c.challenge, kdf_salt=c.kdf_salt, expires_at=c.expires_at
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except Exception:
        logger.exception("V3 login initiation failed")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Login initiation failed")


@router.post(
    "/v3/login/verify",
    response_model=TokenV3Response,
    responses={401: {"model": ErrorResponse}, 500: {"model": ErrorResponse}},
)
@rate_limiter.limit("30/minute")
async def login_verify_v3(
    request: Request,
    body: LoginVerifyV3Request,
    auth_v3: AuthManagerV3 = Depends(get_auth_v3),
) -> Any:
    """V3: verify the signed challenge and return an opaque bearer token."""
    try:
        session = auth_v3.complete_login(body.user_id, body.challenge_id, body.signature)
        return TokenV3Response(access_token=session.access_token, user_id=session.user_id, expires_at=session.expires_at)
    except AuthenticationError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication failed",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except Exception:
        logger.exception("V3 login verification failed")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Login verification failed")


@router.post(
    "/v3/logout",
    response_model=MessageResponse,
    responses={401: {"model": ErrorResponse}},
)
@rate_limiter.limit("60/minute")
async def logout_v3(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    auth_v3: AuthManagerV3 = Depends(get_auth_v3),
) -> Any:
    """V3: revoke the bearer token used for this request."""
    if not credentials or not auth_v3.revoke_token(credentials.credentials):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return MessageResponse(message="Logged out successfully")



@router.post(
    "/logout",
    response_model=MessageResponse,
    responses={
        401: {"model": ErrorResponse},
        500: {"model": ErrorResponse}
    }
)
@rate_limiter.limit("60/minute")
async def logout(
    request: Request,
    user_id: str = Depends(get_current_user),
    user_manager: UserManager = Depends(get_user_manager),
    user_manager_v2: UserManagerV2 = Depends(get_user_manager_v2),
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    auth_v3: AuthManagerV3 = Depends(get_auth_v3),
) -> Any:
    """Logout user."""
    try:
        logger.info(f"Logout request for user: {user_id[:16]}...")

        if credentials and auth_v3.revoke_token(credentials.credentials):
            return MessageResponse(message="Logged out successfully")
        
        if hasattr(user_manager_v2, '_sessions') and user_id in user_manager_v2._sessions:
            user_manager_v2.logout(user_id)
            logger.info(f"Logout successful (V2) for user: {user_id[:16]}...")
        elif hasattr(user_manager, '_sessions') and user_id in user_manager._sessions:
            user_manager.logout(user_id)
            logger.info(f"Logout successful (V1) for user: {user_id[:16]}...")
        else:
            logger.warning(f"No active session found for user: {user_id[:16]}...")
            return MessageResponse(
                message="No active session found"
            )
        
        return MessageResponse(
            message="Logged out successfully"
        )
        
    except Exception as e:
        logger.exception("Logout failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Logout failed"
        )