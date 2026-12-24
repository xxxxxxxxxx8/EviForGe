from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from eviforge.core.auth import ack_dependency, get_current_active_user
from eviforge.worker import MODULE_REGISTRY, ensure_modules_registered

router = APIRouter(prefix="/modules", tags=["modules"], dependencies=[Depends(ack_dependency), Depends(get_current_active_user)])


def catalog() -> list[dict[str, Any]]:
    ensure_modules_registered()
    modules = [module() for module in MODULE_REGISTRY.values()]
    return [{"name": module.name, "description": module.description, "requires_evidence": module.requires_evidence, "available": True} for module in modules]


@router.get("/catalog")
def modules_catalog() -> dict[str, list[dict[str, Any]]]:
    """Every module this server can run, in the order in which it would run them."""
    return {"modules": catalog()}
