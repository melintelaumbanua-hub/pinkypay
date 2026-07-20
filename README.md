# VaultPay — Secure E-Wallet Backend

## Setup & Menjalankan

### 1. Pastikan MySQL berjalan dan buat database
```sql
CREATE DATABASE ewallet_db;
```

### 2. Konfigurasi .env
Edit file `.env` sesuai dengan konfigurasi lokal kamu:
```
DATABASE_URL=mysql+pymysql://root:@localhost:3306/ewallet_db
SECRET_KEY=ganti-dengan-secret-yang-kuat
SMTP_USER=your-email@gmail.com
SMTP_PASSWORD=your-app-password
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Jalankan backend
```bash
python -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

### 5. Buka frontend
Buka browser ke: **http://localhost:8000/app**

### 6. API Docs
Buka browser ke: **http://localhost:8000/docs**

---

## Struktur Project
```
vaultpay-project/
├── main.py              # Entry point FastAPI
├── config.py            # Konfigurasi dari .env
├── database.py          # SQLAlchemy engine & session
├── requirements.txt     # Dependencies
├── vaultpay-ewallet.html # Frontend (served di /app)
├── .env                 # Konfigurasi environment
├── models/              # SQLAlchemy models
├── routes/              # FastAPI routers
├── schemas/             # Pydantic schemas
└── services/            # Business logic
```
