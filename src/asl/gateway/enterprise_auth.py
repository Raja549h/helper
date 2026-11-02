"""Enterprise OIDC Token Authenticator with real PyJWT verification (Group 1, item 1.6).

Replaces the mock base64-decode with cryptographic JWT verification:
* Algorithm allowlist: EdDSA, RS256, ES256 only (no HS256, none, etc.)
* Requires exp, aud, iss claims
* Verifies signature against configured JWKS or static keys
* If unconfigured (no JWKS URL and no static keys), raises RuntimeError (fail closed)
* Roles and tenant come only from verified claims — never from the client
"""

import json
import time

import jwt
from jwt import PyJWKClient

from asl.policy.models import RBACRole

ALLOWED_ALGORITHMS = {"EdDSA", "RS256", "ES256"}

REQUIRED_CLAIMS = {"exp", "aud", "iss"}


class PermissionDeniedError(Exception):
    pass


class AuthContext:
    def __init__(self, tenant_id: str, user_id: str, roles: list[RBACRole]):
        self.tenant_id = tenant_id
        self.user_id = user_id
        self.roles = roles

    def has_role(self, role: RBACRole) -> bool:
        return role in self.roles

    def enforce_role(self, role: RBACRole):
        if not self.has_role(role):
            raise PermissionDeniedError(f"Missing required RBAC role: {role.value}")


class OIDCAuthenticator:
    """
    Enterprise OIDC Token Authenticator.
    Validates JWTs from identity providers (Okta, Auth0, Dex) using PyJWT with
    cryptographic signature verification.
    """

    def __init__(
        self,
        jwks_url: str | None = None,
        audience: str | None = None,
        issuer: str | None = None,
        static_keys: dict[str, str] | None = None,
    ):
        """
        :param jwks_url: URL to fetch JWKS public keys from (for RS256/ES256/EdDSA)
        :param audience: Expected ``aud`` claim value
        :param issuer: Expected ``iss`` claim value
        :param static_keys: Mapping of kid -> PEM public key string (for offline verification)
        """
        self.jwks_url = jwks_url
        self.audience = audience
        self.issuer = issuer
        self.static_keys = static_keys or {}

        # Fail closed: if no verification keys are configured, the authenticator
        # cannot verify any token and must refuse to operate.
        if not jwks_url and not static_keys:
            self._jwks_client = None
            self._configured = False
        else:
            self._jwks_client = PyJWKClient(jwks_url) if jwks_url else None
            self._configured = True

    def _get_signing_key(self, token: str) -> str | None:
        """Resolve the public key for a token's kid from JWKS or static keys."""
        if not self._configured:
            return None

        # Try static keys first
        try:
            unverified_header = jwt.get_unverified_header(token)
        except Exception:
            return None

        kid = unverified_header.get("kid")
        if kid and kid in self.static_keys:
            return self.static_keys[kid]

        # Fall back to JWKS
        if self._jwks_client:
            try:
                signing_key = self._jwks_client.get_signing_key_from_jwt(token)
                return signing_key.key
            except Exception:
                return None

        return None

    def authenticate(self, token: str) -> AuthContext:
        """
        Validates a JWT and extracts Tenant ID, User ID, and Roles.

        Fail closed: any verification failure raises PermissionDeniedError.
        If the authenticator is unconfigured (no JWKS/static keys), raises
        RuntimeError before attempting any verification.
        """
        if not self._configured:
            raise RuntimeError(
                "OIDCAuthenticator is unconfigured: no JWKS URL or static keys "
                "provided; refusing to verify any token (fail closed)"
            )

        if not token.startswith("Bearer "):
            raise PermissionDeniedError("Invalid token format")

        jwt_token = token.split(" ", 1)[1]

        try:
            signing_key = self._get_signing_key(jwt_token)
            if signing_key is None:
                raise PermissionDeniedError("No signing key found for token")

            # Get the algorithm from the header and enforce the allowlist
            header = jwt.get_unverified_header(jwt_token)
            algorithm = header.get("alg")
            if algorithm not in ALLOWED_ALGORITHMS:
                raise PermissionDeniedError(f"Algorithm {algorithm!r} not in allowlist")

            # Decode and verify with PyJWT
            options = {
                "verify_signature": True,
                "require": ["exp", "aud", "iss"],
                "verify_exp": True,
                "verify_aud": bool(self.audience),
                "verify_iss": bool(self.issuer),
            }

            payload = jwt.decode(
                jwt_token,
                signing_key,
                algorithms=[algorithm],
                audience=self.audience,
                issuer=self.issuer,
                options=options,
            )

            tenant_id = payload.get("tenant_id")
            user_id = payload.get("sub")
            raw_roles = payload.get("roles", [])

            if not tenant_id or not user_id:
                raise PermissionDeniedError("Missing 'tenant_id' or 'sub' claims in token")

            roles = []
            for r in raw_roles:
                try:
                    roles.append(RBACRole(r))
                except ValueError:
                    pass  # Ignore unknown roles

            return AuthContext(tenant_id=str(tenant_id), user_id=str(user_id), roles=roles)

        except PermissionDeniedError:
            raise
        except jwt.ExpiredSignatureError as e:
            raise PermissionDeniedError("Token has expired") from e
        except jwt.InvalidAudienceError as e:
            raise PermissionDeniedError("Invalid audience") from e
        except jwt.InvalidIssuerError as e:
            raise PermissionDeniedError("Invalid issuer") from e
        except jwt.InvalidSignatureError as e:
            raise PermissionDeniedError("Invalid signature") from e
        except jwt.DecodeError as e:
            raise PermissionDeniedError(f"Token decode error: {type(e).__name__}") from e
        except jwt.InvalidTokenError as e:
            raise PermissionDeniedError(f"Invalid token: {type(e).__name__}") from e
        except Exception as e:
            # Never return str(e) or tracebacks to callers
            raise PermissionDeniedError("Token verification failed") from e
