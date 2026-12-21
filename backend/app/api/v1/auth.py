"""Phase 4 authentication endpoints: register, login, and current user profile."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import settings
from app.core.security import create_access_token, hash_password, verify_password
from app.db.models.auth import User
from app.db.session import get_db
from app.schemas.auth import LoginRequest, LoginResponse, RegisterRequest, UserOut

router = APIRouter(prefix="/auth", tags=["auth"])


def _normalize_email(email: str) -> str:
    """Normalize emails so duplicate casing cannot create multiple accounts."""
    return email.strip().lower()


@router.post(
    "/register",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new viewer account (always assigns lowest-privilege role)",
)
def register_user(
    payload: RegisterRequest,
    db: Session = Depends(get_db),
) -> User:
    """Create a user account. Self-elevation is blocked (`role` is forced to 'viewer')."""
    email = _normalize_email(payload.email)
    if email.count("@") != 1 or " " in email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide a valid email address.",
        )

    existing = db.scalar(select(User).where(User.email == email))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role="viewer",  # Always least-privilege on self-signup.
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@router.post(
    "/login",
    response_model=LoginResponse,
    summary="Sign in with email and password to receive a JWT access token",
)
def login_user(
    payload: LoginRequest,
    db: Session = Depends(get_db),
) -> LoginResponse:
    """Verify Argon2 password hash and issue a signed JWT."""
    email = _normalize_email(payload.email)
    user = db.scalar(select(User).where(User.email == email))

    # Generic message prevents user-enumeration attacks.
    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    try:
        token = create_access_token(
            user_id=str(user.id),
            email=user.email,
            role=user.role,
        )
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc

    return LoginResponse(
        access_token=token,
        token_type="bearer",
        expires_in=settings.JWT_EXPIRE_MINUTES * 60,
        user=UserOut.model_validate(user),
    )


@router.get(
    "/me",
    response_model=UserOut,
    summary="Return the currently authenticated user's profile",
)
def get_me(current_user: User = Depends(get_current_user)) -> User:
    """Protected endpoint returning the JWT user profile."""
    return current_user
