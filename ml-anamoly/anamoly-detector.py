"""
SafeSocket – AI/ML Anomaly Detection Module
Member 4: Security Operations Lead
Uses Isolation Forest + LSTM for behavioural anomaly detection
"""

import json
import time
import logging
import numpy as np
import pandas as pd
from datetime import datetime, timedelta
from collections import defaultdict

# scikit-learn
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

# Optional: TensorFlow for LSTM (comment out if not available)
try:
    import tensorflow as tf
    from tensorflow.keras.models import Sequential, load_model
    from tensorflow.keras.layers import LSTM, Dense, Dropout
    from tensorflow.keras.callbacks import EarlyStopping
    TF_AVAILABLE = True
except ImportError:
    TF_AVAILABLE = False
    print("[WARN] TensorFlow not available – LSTM model disabled, using Isolation Forest only")

logging.basicConfig(
    level=logging.INFO,
    format='{"time": "%(asctime)s", "level": "%(levelname)s", "msg": "%(message)s"}'
)
logger = logging.getLogger("anomaly-detector")


# ─────────────────────────────────────────────────────────────
# Feature Engineering
# ─────────────────────────────────────────────────────────────

def extract_features(events: list[dict]) -> pd.DataFrame:
    """
    Convert raw SafeSocket log events into a numeric feature matrix.

    Features:
    - requests_per_minute   : HTTP request rate
    - auth_failure_rate     : Auth failures / total requests
    - jwt_rejection_rate    : JWT rejections / total requests
    - unique_ips_1m         : Distinct source IPs in 1 minute
    - avg_response_ms       : Mean response latency
    - rate_limit_hits       : Rate-limit 429 responses count
    - hour_of_day           : Hour (0-23) for temporal pattern
    - day_of_week           : Day (0=Mon, 6=Sun)
    - admin_login_count     : Admin role logins
    - socket_connections    : WebSocket connection count
    """
    df = pd.DataFrame(events)

    if df.empty:
        return pd.DataFrame()

    df['timestamp'] = pd.to_datetime(df.get('timestamp', pd.Timestamp.now()))
    df['window'] = df['timestamp'].dt.floor('1min')

    grouped = df.groupby('window').agg(
        requests_per_minute=('event', 'count'),
        auth_failure_count=('event', lambda x: (x == 'auth_failure').sum()),
        jwt_rejection_count=('event', lambda x: (x == 'jwt_rejected').sum()),
        rate_limit_hits=('status', lambda x: (x == 429).sum()),
        unique_ips=('ip', 'nunique'),
        avg_response_ms=('response_ms', lambda x: x.mean() if 'response_ms' in df.columns else 0),
        admin_logins=('jwt_role', lambda x: (x == 'admin').sum()),
        socket_connections=('event', lambda x: (x == 'socket_connect').sum()),
    ).reset_index()

    # Derived rates
    grouped['auth_failure_rate'] = (
        grouped['auth_failure_count'] / grouped['requests_per_minute'].clip(lower=1)
    )
    grouped['jwt_rejection_rate'] = (
        grouped['jwt_rejection_count'] / grouped['requests_per_minute'].clip(lower=1)
    )

    # Temporal features
    grouped['hour_of_day'] = grouped['window'].dt.hour
    grouped['day_of_week'] = grouped['window'].dt.dayofweek

    feature_cols = [
        'requests_per_minute', 'auth_failure_rate', 'jwt_rejection_rate',
        'rate_limit_hits', 'unique_ips', 'avg_response_ms',
        'admin_logins', 'socket_connections', 'hour_of_day', 'day_of_week'
    ]

    return grouped[['window'] + feature_cols].fillna(0)


# ─────────────────────────────────────────────────────────────
# Isolation Forest Model
# ─────────────────────────────────────────────────────────────

class IsolationForestDetector:
    """
    Isolation Forest for unsupervised anomaly detection.
    Trained on 7 days of normal SafeSocket traffic baseline.
    """

    def __init__(self, contamination: float = 0.05, n_estimators: int = 200):
        self.pipeline = Pipeline([
            ('scaler', StandardScaler()),
            ('iforest', IsolationForest(
                n_estimators=n_estimators,
                contamination=contamination,
                random_state=42,
                n_jobs=-1
            ))
        ])
        self.is_trained = False
        self.feature_cols = [
            'requests_per_minute', 'auth_failure_rate', 'jwt_rejection_rate',
            'rate_limit_hits', 'unique_ips', 'avg_response_ms',
            'admin_logins', 'socket_connections', 'hour_of_day', 'day_of_week'
        ]

    def train(self, df: pd.DataFrame):
        """Train on historical baseline data."""
        X = df[self.feature_cols].values
        self.pipeline.fit(X)
        self.is_trained = True
        logger.info("Isolation Forest trained on %d samples", len(X))

    def predict(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Returns dataframe with anomaly_score and is_anomaly columns.
        anomaly_score: 0.0 (normal) → 1.0 (high anomaly)
        """
        if not self.is_trained:
            raise RuntimeError("Model not trained. Call train() first.")

        X = df[self.feature_cols].values
        # IsolationForest returns: -1 (anomaly), 1 (normal)
        raw_scores = self.pipeline.named_steps['iforest'].score_samples(
            self.pipeline.named_steps['scaler'].transform(X)
        )
        # Normalize to [0, 1] – higher = more anomalous
        min_score, max_score = raw_scores.min(), raw_scores.max()
        normalized = 1 - (raw_scores - min_score) / (max_score - min_score + 1e-9)

        result = df.copy()
        result['anomaly_score'] = normalized
        result['is_anomaly'] = normalized > 0.85
        return result

    def save(self, path: str = "models/isolation_forest.pkl"):
        import joblib
        import os
        os.makedirs(os.path.dirname(path), exist_ok=True)
        joblib.dump(self.pipeline, path)
        logger.info("Model saved to %s", path)

    def load(self, path: str = "models/isolation_forest.pkl"):
        import joblib
        self.pipeline = joblib.load(path)
        self.is_trained = True
        logger.info("Model loaded from %s", path)


# ─────────────────────────────────────────────────────────────
# LSTM Sequence Model (TensorFlow)
# ─────────────────────────────────────────────────────────────

class LSTMAnomalyDetector:
    """
    LSTM autoencoder for temporal sequence anomaly detection.
    Learns normal time-series patterns; high reconstruction error = anomaly.
    """

    SEQUENCE_LEN = 10  # 10-minute rolling window

    def __init__(self, threshold_multiplier: float = 3.0):
        self.model = None
        self.scaler = StandardScaler()
        self.threshold = None
        self.threshold_multiplier = threshold_multiplier
        self.feature_cols = [
            'requests_per_minute', 'auth_failure_rate', 'jwt_rejection_rate',
            'rate_limit_hits', 'unique_ips', 'hour_of_day'
        ]

    def _build_model(self, n_features: int) -> tf.keras.Model:
        model = Sequential([
            LSTM(64, input_shape=(self.SEQUENCE_LEN, n_features), return_sequences=True),
            Dropout(0.2),
            LSTM(32, return_sequences=False),
            Dropout(0.2),
            Dense(32, activation='relu'),
            Dense(self.SEQUENCE_LEN * n_features),
        ])
        model.compile(optimizer='adam', loss='mse')
        return model

    def _create_sequences(self, data: np.ndarray) -> np.ndarray:
        sequences = []
        for i in range(len(data) - self.SEQUENCE_LEN):
            sequences.append(data[i:i + self.SEQUENCE_LEN])
        return np.array(sequences)

    def train(self, df: pd.DataFrame, epochs: int = 50, batch_size: int = 32):
        if not TF_AVAILABLE:
            logger.warning("TensorFlow not available – skipping LSTM training")
            return

        X = self.scaler.fit_transform(df[self.feature_cols].values)
        sequences = self._create_sequences(X)
        n_features = len(self.feature_cols)

        self.model = self._build_model(n_features)
        early_stop = EarlyStopping(monitor='val_loss', patience=5, restore_best_weights=True)

        self.model.fit(
            sequences,
            sequences.reshape(len(sequences), -1),
            epochs=epochs,
            batch_size=batch_size,
            validation_split=0.1,
            callbacks=[early_stop],
            verbose=0
        )

        # Set threshold = mean + 3*std of reconstruction error on training data
        reconstructed = self.model.predict(sequences, verbose=0)
        errors = np.mean(np.abs(
            sequences.reshape(len(sequences), -1) - reconstructed
        ), axis=1)
        self.threshold = errors.mean() + self.threshold_multiplier * errors.std()
        logger.info("LSTM trained. Anomaly threshold: %.4f", self.threshold)

    def predict(self, df: pd.DataFrame) -> list[dict]:
        if not TF_AVAILABLE or self.model is None:
            return []

        X = self.scaler.transform(df[self.feature_cols].values)
        sequences = self._create_sequences(X)

        reconstructed = self.model.predict(sequences, verbose=0)
        errors = np.mean(np.abs(
            sequences.reshape(len(sequences), -1) - reconstructed
        ), axis=1)

        results = []
        for i, error in enumerate(errors):
            is_anomaly = error > self.threshold
            score = min(error / (self.threshold + 1e-9), 1.0)
            results.append({
                'window_idx': i + self.SEQUENCE_LEN,
                'reconstruction_error': float(error),
                'anomaly_score': float(score),
                'is_anomaly': bool(is_anomaly)
            })
        return results


# ─────────────────────────────────────────────────────────────
# Ensemble Detector
# ─────────────────────────────────────────────────────────────

class EnsembleAnomalyDetector:
    """
    Combines Isolation Forest + LSTM. Final score = weighted average.
    """

    def __init__(self):
        self.iforest = IsolationForestDetector()
        self.lstm = LSTMAnomalyDetector() if TF_AVAILABLE else None
        self.iforest_weight = 0.6
        self.lstm_weight = 0.4

    def train(self, df: pd.DataFrame):
        logger.info("Training Isolation Forest...")
        self.iforest.train(df)
        if TF_AVAILABLE and self.lstm:
            logger.info("Training LSTM autoencoder...")
            self.lstm.train(df)

    def detect(self, events: list[dict]) -> list[dict]:
        """
        Main detection entry point.
        Accepts raw events, returns list of anomaly dicts for SIEM forwarding.
        """
        df = extract_features(events)
        if df.empty:
            return []

        iforest_results = self.iforest.predict(df)
        alerts = []

        for _, row in iforest_results.iterrows():
            score = row['anomaly_score']
            is_anomaly = row['is_anomaly']

            # Merge LSTM score if available
            if TF_AVAILABLE and self.lstm and self.lstm.model:
                # Simplified – would align by window index in production
                lstm_score = score * 0.9  # placeholder
                score = (self.iforest_weight * score + self.lstm_weight * lstm_score)
                is_anomaly = score > 0.85

            if is_anomaly:
                alert = {
                    "job": "anomaly-detector",
                    "time": row['window'].isoformat(),
                    "anomaly_score": round(float(score), 4),
                    "is_anomaly": True,
                    "features": {
                        "requests_per_minute": int(row.get('requests_per_minute', 0)),
                        "auth_failure_rate": round(float(row.get('auth_failure_rate', 0)), 3),
                        "jwt_rejection_rate": round(float(row.get('jwt_rejection_rate', 0)), 3),
                        "unique_ips": int(row.get('unique_ips', 0)),
                        "rate_limit_hits": int(row.get('rate_limit_hits', 0)),
                    },
                    "severity": "CRITICAL" if score > 0.95 else "HIGH" if score > 0.85 else "MEDIUM",
                    "mitre_technique": "T1078 / T1110 / T1498",
                }
                alerts.append(alert)
                logger.warning(json.dumps(alert))  # Loki picks this up

        return alerts


# ─────────────────────────────────────────────────────────────
# Synthetic Training Data Generator (for demonstration)
# ─────────────────────────────────────────────────────────────

def generate_synthetic_baseline(days: int = 7) -> pd.DataFrame:
    """
    Generate realistic normal SafeSocket traffic for model training.
    """
    np.random.seed(42)
    timestamps = pd.date_range(end=datetime.utcnow(), periods=days * 24 * 60, freq='1min')
    n = len(timestamps)

    # Business hours pattern (UTC+5 = Pakistan Standard Time)
    hour = timestamps.hour
    is_business = ((hour >= 9) & (hour <= 18)).astype(float)

    data = {
        'window': timestamps,
        'requests_per_minute': (
            np.random.poisson(50, n) * (1 + is_business * 1.5)
        ).clip(0, 500),
        'auth_failure_rate': np.random.beta(2, 40, n),
        'jwt_rejection_rate': np.random.beta(1, 100, n),
        'rate_limit_hits': np.random.poisson(1, n),
        'unique_ips': np.random.poisson(10, n) * (1 + is_business),
        'avg_response_ms': np.random.normal(80, 20, n).clip(10, 500),
        'admin_logins': np.random.poisson(0.5, n),
        'socket_connections': np.random.poisson(20, n),
        'hour_of_day': hour,
        'day_of_week': timestamps.dayofweek,
    }
    return pd.DataFrame(data)


# ─────────────────────────────────────────────────────────────
# Main / Demo Run
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    logger.info("SafeSocket AI/ML Anomaly Detector – Initialising")

    # 1. Generate training baseline
    logger.info("Generating synthetic 7-day baseline...")
    baseline = generate_synthetic_baseline(days=7)

    # 2. Train ensemble
    detector = EnsembleAnomalyDetector()
    detector.train(baseline)

    # 3. Save Isolation Forest
    detector.iforest.save("models/isolation_forest.pkl")

    # 4. Simulate a brute-force attack event stream
    logger.info("Simulating attack event stream...")
    attack_events = []
    base_time = datetime.utcnow()
    for i in range(200):
        event = {
            "timestamp": (base_time + timedelta(seconds=i * 2)).isoformat(),
            "event": "auth_failure" if i < 150 else "login_success",
            "ip": f"192.168.1.{(i % 5) + 10}",
            "user": f"user_{i % 20}",
            "status": 401 if i < 150 else 200,
            "response_ms": np.random.randint(10, 100),
            "jwt_role": "user",
        }
        attack_events.append(event)

    # 5. Run detection
    alerts = detector.detect(attack_events)
    logger.info("Detection complete. %d anomalies found.", len(alerts))
    for alert in alerts:
        print(json.dumps(alert, indent=2))