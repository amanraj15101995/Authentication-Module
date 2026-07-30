import time
import uvicorn
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request

from app.common.database_config import engine, Base
from app.routes.auth_route import router as auth_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Auto-create tables (only recommended for simple apps, Alembic is better for prod)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    # Cleanup on shutdown
    await engine.dispose()

app = FastAPI(
    title="Authentication API", 
    version="1.0", 
    description="A complete JWT Authentication System",
    lifespan=lifespan
)

app.include_router(auth_router)

@app.get("/")
async def root():
    return {"message": "Welcome to Authentication API"}

@app.middleware("http")
async def add_process_time_header(request: Request, call_next):
    start_time = time.perf_counter()
    response = await call_next(request)
    process_time = time.perf_counter() - start_time
    response.headers["X-Process-Time"] = str(process_time)
    return response

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8002, reload=True)
