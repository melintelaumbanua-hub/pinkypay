"""
behavioural_math.py — ML Anomaly Detection Service using Scikit-learn.
Extracts rolling window feature vectors from user transactions and flags
outliers 3+ standard deviations away from historical baselines.
"""

import numpy as np
import logging
from datetime import datetime
from sqlalchemy.orm import Session
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest
from models.transaction import Transaction, TransactionStatus

logger = logging.getLogger(__name__)

# Minimum transactions required to build a baseline profile
MIN_BASELINE_TXS = 5
ROLLING_WINDOW_SIZE = 30

def check_transaction_anomaly_ml(user_id: int, current_amount: float, db: Session) -> dict:
    """
    Perform behavioural ML anomaly detection on transaction amount and timing.
    Returns:
        dict: {
            "is_anomaly": bool,
            "risk_score": float (0.0 to 1.0),
            "z_score_amount": float,
            "z_score_time": float,
            "details": str
        }
    """
    # 1. Fetch historical successful transactions
    history = (
        db.query(Transaction)
        .filter(
            Transaction.sender_id == user_id,
            Transaction.status == TransactionStatus.success
        )
        .order_by(Transaction.created_at.desc())
        .limit(ROLLING_WINDOW_SIZE)
        .all()
    )
    
    # Cold-start case
    if len(history) < MIN_BASELINE_TXS:
        return {
            "is_anomaly": False,
            "risk_score": 0.1,
            "z_score_amount": 0.0,
            "z_score_time": 0.0,
            "details": "Insufficient baseline transaction history (cold start)."
        }

    # 2. Extract features from history: [amount, hour_of_day, time_delta]
    features = []
    prev_time = None
    
    # Reverse to read chronologically
    history_sorted = sorted(history, key=lambda x: x.created_at)
    
    for tx in history_sorted:
        tx_time = tx.created_at or datetime.utcnow()
        hour = tx_time.hour + tx_time.minute / 60.0
        
        if prev_time is None:
            time_delta = 3600.0  # default 1 hour
        else:
            time_delta = (tx_time - prev_time).total_seconds()
            
        prev_time = tx_time
        features.append([float(tx.amount), hour, time_delta])
        
    X_train = np.array(features)
    
    # 3. Calculate current features
    now = datetime.utcnow()
    current_hour = now.hour + now.minute / 60.0
    if len(history_sorted) > 0:
        last_tx_time = history_sorted[-1].created_at or now
        current_time_delta = (now - last_tx_time).total_seconds()
    else:
        current_time_delta = 3600.0
        
    X_current = np.array([[current_amount, current_hour, current_time_delta]])
    
    # 4. Fit StandardScaler using scikit-learn to get exact standard deviations (Z-Scores)
    scaler = StandardScaler()
    scaler.fit(X_train)
    
    X_train_scaled = scaler.transform(X_train)
    X_current_scaled = scaler.transform(X_current)[0]
    
    z_amount = abs(X_current_scaled[0])
    z_time_delta = abs(X_current_scaled[2]) # deviation in frequency/interval
    
    # 5. Fit IsolationForest model for robust multidimensional anomaly scoring
    # Set contamination to estimate percentage of outliers
    clf = IsolationForest(n_estimators=50, random_state=42, contamination=0.1)
    clf.fit(X_train)
    
    # Predict: 1 = normal, -1 = anomaly
    pred = clf.predict(X_current)[0]
    anomaly_score = float(-clf.decision_function(X_current)[0]) # higher score = more anomalous
    
    # Map score to 0..1 range
    risk_score = min(max((anomaly_score + 0.5), 0.0), 1.0)
    
    # Check if either amount or timing is 3 standard deviations outside regular window
    is_anomaly = False
    reasons = []
    
    if z_amount >= 3.0:
        is_anomaly = True
        reasons.append(f"Amount Rp {current_amount:,.2f} is {z_amount:.2f} standard deviations outside normal")
    if z_time_delta >= 3.0:
        # Avoid triggering on long idle periods, only trigger on sudden rapid requests (very low time_delta)
        # i.e., current interval is much smaller than mean interval
        mean_delta = scaler.mean_[2]
        if current_time_delta < mean_delta and z_time_delta >= 3.0:
            is_anomaly = True
            reasons.append(f"Transaction frequency is {z_time_delta:.2f} standard deviations faster than normal baseline")

    # If Isolation Forest is highly confident of multidimensional anomaly
    if pred == -1 and risk_score > 0.75:
        is_anomaly = True
        reasons.append(f"Isolation Forest flagged behavioral profile anomaly (score: {risk_score:.2f})")
        
    details = "; ".join(reasons) if is_anomaly else "Behavior matches user profile."
    
    logger.info(f"[XDR ML] User #{user_id} Tx check: amount={current_amount}, z_amount={z_amount:.2f}, z_time={z_time_delta:.2f}, score={risk_score:.2f}, is_anomaly={is_anomaly}")
    
    return {
        "is_anomaly": is_anomaly,
        "risk_score": risk_score,
        "z_score_amount": z_amount,
        "z_score_time": z_time_delta,
        "details": details
    }
