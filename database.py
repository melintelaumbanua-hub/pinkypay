"""
database.py — Konfigurasi SQLAlchemy engine, session factory, dan Base.
Semua model harus import Base dari sini agar tabel terdaftar.
"""

from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from config import settings

# Pool settings — MySQL-specific args are skipped for SQLite
_is_sqlite = settings.DATABASE_URL.startswith("sqlite")

if _is_sqlite:
    engine = create_engine(
        settings.DATABASE_URL,
        connect_args={"check_same_thread": False},  # required for SQLite + FastAPI
    )
else:
    engine = create_engine(
        settings.DATABASE_URL,
        pool_pre_ping=True,       # cek koneksi sebelum dipakai (hindari lost connection)
        pool_recycle=1800,        # recycle koneksi setiap 30 menit
        pool_size=10,
        max_overflow=20,
    )

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def get_db():
    """
    Dependency FastAPI untuk mendapatkan sesi database.
    Dipakai via Depends(get_db) di setiap route.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
