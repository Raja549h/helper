import json
import base64
from typing import Dict, Any, List
from asl.policy.models import RBACRole

class PermissionDeniedError(Exception):
    pass

class AuthContext:
    def __init__(self, tenant_id: str, user_id: str, roles: List[RBACRole]):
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
    Validates JWTs from identity providers (Okta, Auth0, Dex) to establish Multi-tenant context.
    """
    def __init__(self, jwks_url: str = None, audience: str = None):
        self.jwks_url = jwks_url
        self.audience = audience

    def authenticate(self, token: str) -> AuthContext:
        """
        Validates token and extracts Tenant ID, User ID, and Roles.
        (For the scope of this repo, we mock the cryptographic verification 
        and decode the payload directly to demonstrate the architecture).
        """
        if not token.startswith("Bearer "):
            raise ValueError("Invalid token format")
            
        jwt_token = token.split(" ")[1]
        
        try:
            # Mock JWT parsing (header.payload.signature)
            parts = jwt_token.split(".")
            if len(parts) != 3:
                raise ValueError("Malformed JWT")
                
            # Base64 decode payload (adding padding if necessary)
            payload_b64 = parts[1]
            payload_b64 += "=" * ((4 - len(payload_b64) % 4) % 4)
            payload_json = base64.b64decode(payload_b64).decode('utf-8')
            payload = json.loads(payload_json)
            
            tenant_id = payload.get("tenant_id")
            user_id = payload.get("sub")
            raw_roles = payload.get("roles", [])
            
            if not tenant_id or not user_id:
                raise ValueError("Missing 'tenant_id' or 'sub' claims in token")
                
            roles = []
            for r in raw_roles:
                try:
                    roles.append(RBACRole(r))
                except ValueError:
                    pass # Ignore unknown roles
                    
            return AuthContext(tenant_id=tenant_id, user_id=user_id, roles=roles)
            
        except Exception as e:
            raise PermissionDeniedError(f"OIDC Authentication failed: {e}")
