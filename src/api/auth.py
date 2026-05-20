"""API credential validation and authorization helpers."""

import os
import time
from dataclasses import dataclass, field
from typing import Dict, Optional, Set


@dataclass
class ApiPrincipal:
    subject: str
    workspace_id: str
    scopes: Set[str] = field(default_factory=set)
    roles: Set[str] = field(default_factory=set)


@dataclass
class ApiCredential:
    token: str
    subject: str
    workspace_id: str
    scopes: Set[str]
    roles: Set[str]
    expires_at: Optional[float] = None
    revoked: bool = False
    disabled: bool = False

    def is_active(self, now: Optional[float] = None) -> bool:
        if self.revoked or self.disabled:
            return False
        if self.expires_at is not None and self.expires_at <= (now or time.time()):
            return False
        return True

    def to_principal(self) -> ApiPrincipal:
        return ApiPrincipal(
            subject=self.subject,
            workspace_id=self.workspace_id,
            scopes=set(self.scopes),
            roles=set(self.roles),
        )


class CredentialStore:
    def get(self, token: str) -> Optional[ApiCredential]:
        raise NotImplementedError


class InMemoryCredentialStore(CredentialStore):
    def __init__(self, credentials: Optional[Dict[str, ApiCredential]] = None):
        self._credentials = credentials or {}

    def put(self, credential: ApiCredential) -> None:
        self._credentials[credential.token] = credential

    def get(self, token: str) -> Optional[ApiCredential]:
        return self._credentials.get(token)


class AuthService:
    def __init__(self, credential_store: Optional[CredentialStore] = None):
        self.credential_store = credential_store or InMemoryCredentialStore()

    def authenticate(self, token: str) -> Optional[ApiPrincipal]:
        credential = self.credential_store.get(token)
        if credential is None or not credential.is_active():
            return None
        return credential.to_principal()

    def authorize(
        self,
        principal: ApiPrincipal,
        required_scope: Optional[str] = None,
        required_roles: Optional[Set[str]] = None,
    ) -> bool:
        if required_scope and required_scope not in principal.scopes:
            return False
        if required_roles and principal.roles.isdisjoint(required_roles):
            return False
        return True


def default_auth_service() -> AuthService:
    store = InMemoryCredentialStore()
    api_key = os.getenv("AO_API_KEY")
    if api_key:
        scopes = {
            scope.strip()
            for scope in os.getenv("AO_API_SCOPES", "tasks:monitor,agents:read,agents:write").split(",")
            if scope.strip()
        }
        roles = {
            role.strip()
            for role in os.getenv("AO_API_ROLES", "workspace:operator").split(",")
            if role.strip()
        }
        store.put(
            ApiCredential(
                token=api_key,
                subject=os.getenv("AO_API_SUBJECT", "api-key"),
                workspace_id=os.getenv("AO_WORKSPACE_ID", "default"),
                scopes=scopes,
                roles=roles,
            )
        )
    return AuthService(store)
