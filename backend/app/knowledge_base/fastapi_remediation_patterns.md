# FastAPI Security Remediation Patterns

## Pattern 1: Strict JWT Verification (Reject alg:none)
```python
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import jwt, JWTError

security = HTTPBearer()
ALLOWED_ALGORITHMS = ["HS256"]

def get_current_user(creds: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(
            creds.credentials,
            SECRET_KEY,
            algorithms=ALLOWED_ALGORITHMS,
            options={"require_exp": True, "require_sub": True},
        )
        return payload
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
        )
```

## Pattern 2: Object-Level Ownership Guard (Prevent BOLA / IDOR)
```python
from fastapi import Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

@router.get("/api/v1/documents/{doc_id}")
async def read_document(
    doc_id: int,
    current_user: dict = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Document).where(
            Document.id == doc_id,
            Document.owner_id == current_user["sub"],
        )
    )
    doc = result.scalar_one_or_none()
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")
    return doc
```

## Pattern 3: Whitelist DTOs (Prevent Mass Assignment & Data Exposure)
```python
from pydantic import BaseModel, ConfigDict

class ProfileUpdateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str
    bio: str

class ProfilePublicOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str
    display_name: str
    # Sensitive fields (password_hash, ssn, is_admin) are excluded

@router.put("/api/v1/profile", response_model=ProfilePublicOut)
async def update_profile(payload: ProfileUpdateIn, current_user: User = Depends(get_current_user)):
    current_user.display_name = payload.display_name
    current_user.bio = payload.bio
    return current_user
```

## Pattern 4: Rate Limiting Auth & OTP Endpoints
```python
from slowapi import Limiter
from slowapi.util import get_remote_address
from fastapi import Request

limiter = Limiter(key_func=get_remote_address)

@router.post("/api/v1/auth/login")
@limiter.limit("5/minute")
async def login(request: Request, creds: LoginRequest):
    # Authenticate user safely
    pass
```

## Pattern 5: Role-Based Function Guard (Prevent BFLA)
```python
def require_admin(current_user: dict = Depends(get_current_user)):
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Administrator privileges required")
    return current_user

@router.delete("/api/v1/admin/users/{user_id}")
async def delete_user(user_id: int, admin: dict = Depends(require_admin)):
    pass
```
