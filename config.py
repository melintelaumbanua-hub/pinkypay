"""
config.py — Konfigurasi aplikasi menggunakan Pydantic Settings.
Semua nilai dibaca dari environment variable atau file .env.
"""

from pydantic_settings import BaseSettings
from pydantic import EmailStr
from functools import lru_cache


class Settings(BaseSettings):
    # ── Database ──────────────────────────────────────────────────────────────
    DATABASE_URL: str = "mysql+pymysql://root:@localhost:3306/ewallet_db"

    # ── JWT ───────────────────────────────────────────────────────────────────
    SECRET_KEY: str = "change-me-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # ── SMTP ──────────────────────────────────────────────────────────────────
    SMTP_HOST: str = "smtp.gmail.com"
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM: str = ""

    # ── App ───────────────────────────────────────────────────────────────────
    APP_NAME: str = "SecureEWallet"
    ADMIN_EMAIL: str = "admin@ewallet.com"

    # ── XDR Thresholds ────────────────────────────────────────────────────────
    BRUTE_FORCE_WINDOW_MINUTES: int = 30   # window cek brute force (30 menit)
    BRUTE_FORCE_LEVEL1: int = 3            # 3 gagal → warning email ke pemilik akun
    BRUTE_FORCE_CRITICAL: int = 6          # 6 gagal → auto-blokir akun + email notifikasi
    PINKYPAY_SUPPORT_EMAIL: str = "security@pinkypay.id"  # email untuk unblock akun

    OTP_EXPIRE_MINUTES: int = 5
    ANOMALY_ZSCORE_THRESHOLD: float = 3.0  # threshold z-score transaksi
    HOST_CPU_THRESHOLD: float = 90.0
    HOST_RAM_THRESHOLD: float = 90.0
    HOST_MONITOR_INTERVAL: int = 60        # detik

    class Config:
        env_file = ".env"
        case_sensitive = True


@lru_cache()
def get_settings() -> Settings:
    """Cached singleton settings — dipanggil via Depends(get_settings)."""
    return Settings()


settings = get_settings()
