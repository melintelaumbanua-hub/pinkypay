"""
main.py — Entry point VaultPay Backend
Jalankan: python -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload
Frontend: http://localhost:8000/app
"""

import asyncio
import logging
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from config import settings
from database import Base, engine
import models  # noqa: F401
from routes import auth, wallet, admin, monitoring
from services.host_monitor_service import start_host_monitor

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s — %(message)s")
logger = logging.getLogger(__name__)

app = FastAPI(
    title=f"{settings.APP_NAME} API",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(wallet.router)
app.include_router(admin.router)
app.include_router(monitoring.router)


@app.get("/app", tags=["Frontend"])
def serve_frontend():
    """Serve frontend HTML."""
    html_path = os.path.join(os.path.dirname(__file__), "vaultpay-ewallet.html")
    return FileResponse(html_path, media_type="text/html")


@app.get("/admin", tags=["Frontend"])
@app.get("/admin/", tags=["Frontend"])
@app.get("/admin.", tags=["Frontend"])
def serve_admin():
    """Serve admin dashboard HTML."""
    html_path = os.path.join(os.path.dirname(__file__), "pinkypay-admin.html")
    return FileResponse(html_path, media_type="text/html")


@app.get("/bg-cat.png", tags=["Frontend"])
def serve_bg_cat():
    """Serve the cat background image for login page."""
    img_path = os.path.join(os.path.dirname(__file__), "bg-cat.png")
    if os.path.exists(img_path):
        return FileResponse(img_path, media_type="image/png")
    return {"error": "Image not found"}


@app.get("/bg-desk.jpg", tags=["Frontend"])
def serve_bg_desk():
    """Serve the desk background image for login page."""
    img_path = os.path.join(os.path.dirname(__file__), "bg-desk.jpg")
    if os.path.exists(img_path):
        return FileResponse(img_path, media_type="image/jpeg")
    return {"error": "Image not found"}


@app.get("/bg-dashboard.jpg", tags=["Frontend"])
def serve_bg_dashboard():
    """Serve the dashboard background image."""
    img_path = os.path.join(os.path.dirname(__file__), "bg-dashboard.jpg")
    if os.path.exists(img_path):
        return FileResponse(img_path, media_type="image/jpeg")
    return {"error": "Image not found"}


@app.get("/bunny-points.jpg", tags=["Frontend"])
def serve_bunny_points():
    """Serve the bunny points illustration."""
    img_path = os.path.join(os.path.dirname(__file__), "bunny-points.jpg")
    if os.path.exists(img_path):
        return FileResponse(img_path, media_type="image/jpeg")
    return {"error": "Image not found"}


@app.get("/shop", tags=["Frontend"])
def serve_shopping_cart():
    """Serve shopping cart HTML."""
    html_path = os.path.join(os.path.dirname(__file__), "vaultpay-shopping-cart.html")
    return FileResponse(html_path, media_type="text/html")


@app.get("/checkout", tags=["Frontend"])
def serve_checkout():
    """Serve checkout HTML."""
    html_path = os.path.join(os.path.dirname(__file__), "vaultpay-checkout.html")
    return FileResponse(html_path, media_type="text/html")


@app.get("/history", tags=["Frontend"])
def serve_transaction_history():
    """Serve transaction history HTML."""
    html_path = os.path.join(os.path.dirname(__file__), "vaultpay-transaction-history.html")
    return FileResponse(html_path, media_type="text/html")


@app.on_event("startup")
async def startup_event():
    logger.info("=== VaultPay Backend Starting ===")
    Base.metadata.create_all(bind=engine)
    logger.info("Database tables ready.")
    asyncio.create_task(start_host_monitor())
    logger.info("Frontend: http://localhost:8000/app")


@app.get("/", tags=["Health"])
def root():
    return {"success": True, "message": f"{settings.APP_NAME} API is running", "version": "1.0.0", "frontend": "/app", "docs": "/docs"}


@app.get("/health", tags=["Health"])
def health():
    return {"success": True, "status": "healthy"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
