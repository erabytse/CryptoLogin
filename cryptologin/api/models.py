"""
Pydantic models for the CryptoLogin API – Pydantic v2
"""
from pydantic import BaseModel, Field, field_validator
from typing import Optional, Dict, Any
from datetime import datetime

# ============================================================
# REQUESTS
# ============================================================

class RegisterRequest(BaseModel):
    """Application for registration."""
    master_secret: str = Field(..., min_length=32, description="User’s secret master key")
    user_data: Optional[Dict[str, Any]] = Field(default=None, description="Initial user data")
    
    @field_validator('master_secret')
    @classmethod
    def validate_secret(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError('Master secret must be at least 32 characters')
        return v
    
class RegisterV2Request(BaseModel):
    """Application for registration V2."""
    user_id: str = Field(..., description="User ID derived from master_secret (64 hex chars)")
    user_data: Optional[Dict[str, Any]] = Field(default=None, description="User data")
    
    @field_validator('user_id')
    @classmethod
    def validate_user_id(cls, v: str) -> str:
        if len(v) != 64 or not all(c in '0123456789abcdef' for c in v):
            raise ValueError('user_id must be 64 hexadecimal characters')
        return v


class LoginInitRequest(BaseModel):
    """Request for login initialization."""
    master_secret: str = Field(..., min_length=32, description="User’s secret master key")
    
    @field_validator('master_secret')
    @classmethod
    def validate_secret(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError('Master secret must be at least 32 characters')
        return v

class LoginInitV2Request(BaseModel):
    """Request for login initialization V2."""
    user_id: str = Field(..., description="User ID derived from master_secret")
    
    @field_validator('user_id')
    @classmethod
    def validate_user_id(cls, v: str) -> str:
        if len(v) != 64 or not all(c in '0123456789abcdef' for c in v):
            raise ValueError('user_id must be 64 hexadecimal characters')
        return v

class LoginVerifyRequest(BaseModel):
    """Request for login verification."""
    master_secret: str = Field(..., min_length=32, description="User’s secret master key")
    challenge_response: str = Field(..., description="Response to the challenge (decrypted)")
    
    @field_validator('master_secret')
    @classmethod
    def validate_secret(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError('Master secret must be at least 32 characters')
        return v
    
class LoginVerifyV2Request(BaseModel):
    """Request for login verification V2."""
    user_id: str = Field(..., description="User ID")
    challenge_response: str = Field(..., description="Encrypted challenge from server")
    
    @field_validator('user_id')
    @classmethod
    def validate_user_id(cls, v: str) -> str:
        if len(v) != 64 or not all(c in '0123456789abcdef' for c in v):
            raise ValueError('user_id must be 64 hexadecimal characters')
        return v
    
    @field_validator('challenge_response')
    @classmethod
    def validate_challenge(cls, v: str) -> str:
        if len(v) < 10:  
            raise ValueError('Invalid challenge format')
        return v

class UpdateDataRequest(BaseModel):
    """Request for updating user data."""
    master_secret: str = Field(..., min_length=32, description="User’s secret master key")
    data: Dict[str, Any] = Field(..., description="New data")
    
    @field_validator('master_secret')
    @classmethod
    def validate_secret(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError('Master secret must be at least 32 characters')
        return v


class RotateSecretRequest(BaseModel):
    """Request for rotating the master secret."""
    old_secret: str = Field(..., min_length=32, description="Old master secret")
    new_secret: str = Field(..., min_length=32, description="New master secret")
    
    @field_validator('old_secret', 'new_secret')
    @classmethod
    def validate_secret(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError('Master secret must be at least 32 characters')
        return v


class DeleteUserRequest(BaseModel):
    """Request for deleting a user."""
    master_secret: str = Field(..., min_length=32, description="User’s secret master key")
    
    @field_validator('master_secret')
    @classmethod
    def validate_secret(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError('Master secret must be at least 32 characters')
        return v

# ============================================================
# V3 (recommended): Ed25519 signatures + opaque sessions
# ============================================================

class RegisterV3Request(BaseModel):
    """V3 registration. Built client-side by CryptoClient.registration_payload_v3()."""
    user_id: str = Field(..., description="64 hex chars, derived from the master secret on the client")
    public_key: str = Field(..., max_length=64, description="Ed25519 public key, base64url (32 bytes)")
    kdf_salt: str = Field(..., max_length=64, description="Per-user salt chosen by the client (32 hex chars)")
    signature: str = Field(..., max_length=128, description="Signature of the registration message (proof of possession)")


class LoginInitV3Request(BaseModel):
    """V3 login, step 1."""
    user_id: str = Field(..., max_length=64, description="64 hex chars")


class LoginVerifyV3Request(BaseModel):
    """V3 login, step 2."""
    user_id: str = Field(..., max_length=64)
    challenge_id: str = Field(..., max_length=64)
    signature: str = Field(..., max_length=128, description="Ed25519 signature of the login message, base64url")


class LoginInitV3Response(BaseModel):
    """Challenge to sign. kdf_salt lets the client re-derive its key pair."""
    challenge_id: str
    challenge: str
    kdf_salt: str
    expires_at: datetime
    protocol: str = "v3"


class TokenV3Response(BaseModel):
    """Opaque bearer token. Send it as `Authorization: Bearer <access_token>`."""
    access_token: str
    token_type: str = "bearer"
    user_id: str
    expires_at: datetime


# ============================================================
# RESPONSES
# ============================================================


class UserResponse(BaseModel):
    """User response."""
    user_id: str
    created_at: datetime
    updated_at: datetime
    last_activity_at: Optional[datetime]
    has_data: bool
    has_vault: bool


class DataResponse(BaseModel):
    """Data response."""
    data: Dict[str, Any]
    version: str = "1.0"


class AuthInitResponse(BaseModel):
    """Response for login initialization."""
    challenge: str
    message: str = "Please decrypt the challenge and submit it with /verify"


class AuthResponse(BaseModel):
    """Response for authentication."""
    user_id: str
    session_id: str
    expires_at: datetime
    message: str = "Authentication successful"


class MessageResponse(BaseModel):
    """Response for simple messages."""
    message: str
    success: bool = True
    data: Optional[Dict[str, Any]] = None


class ErrorResponse(BaseModel):
    """Response for error messages."""
    error: str
    detail: Optional[str] = None
    status_code: int