"""
OmniBioAI app.schemas.lakehouse_delegation.

Purpose:
    Request/response models for Workbench -> Lakehouse API delegation (ADR-LH-001).

    Requests forbid unknown fields, so a caller cannot smuggle identity or authorization claims
    (`user_id`, `sub`, `audience`, `roles`, ...) into issuance: the user, organization and
    permissions are always resolved by Auth from verified state.
"""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

PermissionName = Annotated[str, StringConstraints(min_length=1, max_length=64)]


class LakehouseDelegationTokenRequest(BaseModel):
    """The Workbench client token authorizes the request; `initiating_token` is the user's
    verified platform access token. `organization_id` may only restate the session's org."""
    model_config = ConfigDict(extra="forbid")

    initiating_token: str = Field(min_length=1, max_length=8192)
    organization_id: int | None = Field(default=None, gt=0)
    permissions: list[PermissionName] = Field(min_length=1, max_length=4)


class LakehouseDelegationTokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    delegation_id: str
    audience: str
    permissions: list[str]


class LakehouseDelegationIntrospectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=1, max_length=8192)


class LakehouseDelegationIntrospectionOut(BaseModel):
    """Mirrors DelegatedExecutionIntrospectionOut, plus `audience`, `token_type` and `expires_at`
    (epoch seconds) so the Lakehouse can cap its positive cache at expiry (D-12)."""
    valid: bool
    client_id: str | None = None
    user_id: str | None = None
    organization_id: str | None = None
    permissions: list[str] = []
    delegation_id: str | None = None
    audience: str | None = None
    token_type: str | None = None
    expires_at: int | None = None
