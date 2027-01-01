"""API v1 router aggregation."""

from fastapi import APIRouter, Depends

from app.api.v1 import admin, auth, files, folders, keys, monitoring, sharing
from app.middleware.rate_limit import api_rate_limit

api_router = APIRouter(dependencies=[Depends(api_rate_limit)])
api_router.include_router(auth.router)
api_router.include_router(keys.router)
api_router.include_router(files.router)
api_router.include_router(sharing.router)
api_router.include_router(folders.router)
api_router.include_router(monitoring.router)
api_router.include_router(admin.router)
