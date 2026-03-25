import numpy as np
import joblib
from pathlib import Path
from typing import Tuple, Dict, Any, Optional
from loguru import logger
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.ensemble import GradientBoostingClassifier
import xgboost as xgb
import pandas as pd

from backend.config import settings

MODEL_PATH = Path(settings.model_path)
MODEL_PATH.mkdir(parents=True, exist_ok=True)

MODEL_FILE = MODEL_PATH / "xgboost_model.pkl"
SCALER_FILE = MODEL_PATH / "scaler.pkl"
ENSEMBLE_FILE = MODEL_PATH / "hybrid_ensemble.pkl"

# Feature list (41 features)
FEATURE_NAMES = [
    'url_length', 'domain_length', 'has_ip_address', 'url_entropy',
    'digit_ratio', 'special_char_ratio', 'dot_count', 'slash_count',
    'subdomain_count', 'tld_risk_score', 'has_https', 'has_port',
    'path_depth', 'query_param_count', 'fragment_present', 'url_token_count',
    'brand_in_path', 'typosquat_distance', 'has_at_symbol', 'has_double_slash',
    'has_hex_encoding', 'redirects_count', 'domain_age_days', 'domain_expiry_days',
    'whois_privacy_masked', 'ssl_valid', 'ssl_self_signed', 'ssl_days_remaining',
    'ssl_wildcard', 'forms_count', 'password_fields', 'external_resource_domains',
    'internal_links', 'external_links', 'empty_anchors', 'internal_links_ratio',
    'external_links_ratio', 'iframe_count', 'meta_redirect_present',
    'cross_domain_resource_count', 'login_forms_found'
]

class MLPipeline:
    def __init__(self):
        self.model = None
        self.scaler = None
        self.models: Dict[str, Any] = {}
        self.model_weights = {
            "random_forest": 0.25,
            "xgboost": 0.45,
            "lightgbm": 0.30,
        }
        self.load_or_train()
    
    def load_or_train(self):
        """Load existing model or train new one"""
        if MODEL_FILE.exists() and SCALER_FILE.exists():
            self.load_model()
        else:
            self.train_model()
    
    def load_model(self):
        """Load pre-trained model"""
        try:
            self.scaler = joblib.load(SCALER_FILE)

            if ENSEMBLE_FILE.exists():
                payload = joblib.load(ENSEMBLE_FILE)
                self.models = payload.get("models", {}) or {}
                saved_weights = payload.get("weights", {}) or {}
                for key, default_weight in self.model_weights.items():
                    self.model_weights[key] = float(saved_weights.get(key, default_weight))

            # Backward-compatible fallback for older single-model artifacts.
            if not self.models and MODEL_FILE.exists():
                self.model = joblib.load(MODEL_FILE)
                self.models = {"xgboost": self.model}
            elif self.models:
                self.model = self.models.get("xgboost") or next(iter(self.models.values()))

            logger.info("Model loaded successfully")
        except Exception as e:
            logger.error(f"Model loading failed: {e}")
            self.train_model()
    
    def _build_lightgbm_model(self):
        """Build LightGBM model if package is available, else fallback."""
        try:
            import lightgbm as lgb

            return lgb.LGBMClassifier(
                n_estimators=160,
                learning_rate=0.08,
                num_leaves=31,
                subsample=0.9,
                colsample_bytree=0.9,
                random_state=42,
                class_weight="balanced",
            )
        except Exception as e:
            logger.warning(f"LightGBM unavailable, falling back to GradientBoosting: {e}")
            return GradientBoostingClassifier(random_state=42)

    def train_model(self):
        """Train hybrid model stack with strong fallbacks."""
        try:
            logger.info("Starting model training...")
            
            # Try to download UCI Phishing Dataset
            try:
                import pandas as pd
                from sklearn.datasets import fetch_openml
                
                # Load UCI Phishing dataset
                logger.info("Downloading UCI Phishing dataset...")
                data = fetch_openml('phishing', version=1, as_frame=True, parser='auto')
                X = data.data
                y = (data.target == -1).astype(int)  # Convert to binary (1=phishing, 0=legitimate)
                
                logger.info(f"Dataset shape: {X.shape}")
                
            except Exception as e:
                logger.warning(f"Could not load UCI dataset: {e}. Creating synthetic data...")
                # Create synthetic training data
                n_samples = 5000
                X = pd.DataFrame(
                    np.random.randn(n_samples, len(FEATURE_NAMES)),
                    columns=FEATURE_NAMES
                )
                # Add some signal
                y = np.random.binomial(1, 0.3, n_samples)
                X.loc[y == 1, 'typosquat_distance'] = np.abs(
                    np.random.randn(sum(y == 1)) - 3
                )
                X.loc[y == 1, 'domain_age_days'] = np.abs(
                    np.random.randn(sum(y == 1)) - 30
                )
            
            # Handle missing values
            X = X.fillna(0)
            
            # Ensure we have exactly 41 features
            for feat in FEATURE_NAMES:
                if feat not in X.columns:
                    X[feat] = 0
            
            X = X[FEATURE_NAMES]
            
            # Initialize scaler
            self.scaler = StandardScaler()
            X_scaled = self.scaler.fit_transform(X)
            trained_models = self._fit_hybrid_models(X_scaled, y)

            if not trained_models:
                raise RuntimeError("No ML models could be trained")

            self.models = trained_models
            self.model = self.models.get("xgboost") or next(iter(self.models.values()))

            # Save backward-compatible files and ensemble artifact.
            joblib.dump(self.model, MODEL_FILE)
            joblib.dump(self.scaler, SCALER_FILE)
            joblib.dump({"models": self.models, "weights": self.model_weights}, ENSEMBLE_FILE)
            logger.info(f"Model saved to {MODEL_FILE}")
            
        except Exception as e:
            logger.error(f"Model training failed: {e}")
            raise

    def train_from_dataframe(self, X: pd.DataFrame, y: pd.Series):
        """Retrain model stack using externally prepared feature frame and labels."""
        if X is None or y is None or len(X) == 0:
            raise ValueError("Training frame cannot be empty")

        frame = X.copy()
        for feat in FEATURE_NAMES:
            if feat not in frame.columns:
                frame[feat] = 0
        frame = frame[FEATURE_NAMES].fillna(0)

        y_series = pd.Series(y).astype(int)
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(frame)
        trained_models = self._fit_hybrid_models(X_scaled, y_series)

        if not trained_models:
            raise RuntimeError("No models trained from provided dataset")

        self.models = trained_models
        self.model = self.models.get("xgboost") or next(iter(self.models.values()))
        joblib.dump(self.model, MODEL_FILE)
        joblib.dump(self.scaler, SCALER_FILE)
        joblib.dump({"models": self.models, "weights": self.model_weights}, ENSEMBLE_FILE)
        logger.info("External retraining completed and saved")

    def _fit_hybrid_models(self, X_scaled: np.ndarray, y: pd.Series) -> Dict[str, Any]:
        trained_models: Dict[str, Any] = {}

        # Train RandomForest baseline
        try:
            logger.info("Training RandomForest classifier...")
            rf_model = RandomForestClassifier(
                n_estimators=220,
                max_depth=18,
                min_samples_leaf=2,
                random_state=42,
                class_weight="balanced_subsample",
            )
            rf_model.fit(X_scaled, y)
            trained_models["random_forest"] = rf_model
            logger.info("RandomForest training complete")
        except Exception as e:
            logger.warning(f"RandomForest training failed: {e}")

        # Train XGBoost (primary model)
        try:
            logger.info("Training XGBoost classifier...")
            xgb_model = xgb.XGBClassifier(
                n_estimators=180,
                max_depth=7,
                learning_rate=0.07,
                subsample=0.9,
                colsample_bytree=0.9,
                reg_lambda=1.0,
                random_state=42,
                eval_metric='logloss'
            )
            xgb_model.fit(X_scaled, y)
            trained_models["xgboost"] = xgb_model
            logger.info("XGBoost training complete")
        except Exception as e:
            logger.warning(f"XGBoost training failed: {e}")

        # Train LightGBM (or sklearn gradient-boost fallback)
        try:
            logger.info("Training LightGBM-compatible classifier...")
            lgbm_model = self._build_lightgbm_model()
            lgbm_model.fit(X_scaled, y)
            trained_models["lightgbm"] = lgbm_model
            logger.info("LightGBM-compatible training complete")
        except Exception as e:
            logger.warning(f"LightGBM-compatible model training failed: {e}")

        return trained_models
    
    def extract_feature_vector(self, url_features: Dict[str, Any],
                              hyperlink_features: Dict[str, Any]) -> np.ndarray:
        """Convert feature dict to feature vector"""
        features = []
        
        for feat_name in FEATURE_NAMES:
            # Try url_features first, then hyperlink_features
            value = url_features.get(feat_name)
            if value is None:
                value = hyperlink_features.get(feat_name)
            
            # Convert booleans to 0/1
            if isinstance(value, bool):
                value = 1 if value else 0
            elif value is None:
                value = 0
            
            # Ensure numeric
            try:
                value = float(value)
            except (ValueError, TypeError):
                value = 0.0
            
            features.append(value)
        
        return np.array([features], dtype=np.float32)
    
    def predict(self, feature_vector: np.ndarray) -> Tuple[float, int]:
        """Predict phishing probability and label"""
        if self.model is None or self.scaler is None:
            logger.error("Model not initialized")
            return 0.5, 0
        
        try:
            # Deterministic risk override for clearly malicious feature patterns.
            fv = feature_vector[0]
            has_ip = fv[FEATURE_NAMES.index('has_ip_address')] >= 1
            tld_risk = fv[FEATURE_NAMES.index('tld_risk_score')]
            domain_age = fv[FEATURE_NAMES.index('domain_age_days')]
            subdomain_count = fv[FEATURE_NAMES.index('subdomain_count')]
            special_ratio = fv[FEATURE_NAMES.index('special_char_ratio')]

            confidence = self.predict_ensemble(feature_vector)

            if has_ip and (tld_risk >= 0.8 or (domain_age > 0 and domain_age < 7)):
                confidence = max(confidence, 0.85)
            if subdomain_count >= 4 and special_ratio >= 0.12:
                confidence = max(confidence, 0.72)
            
            # Get label (1=phishing, 0=legitimate)
            label = 1 if confidence > 0.5 else 0
            
            return confidence, label
        
        except Exception as e:
            logger.error(f"Prediction error: {e}")
            return 0.5, 0

    def predict_component_scores(self, feature_vector: np.ndarray) -> Dict[str, float]:
        """Return per-model phishing probability scores."""
        if not self.models or self.scaler is None:
            return {"xgboost": 0.5}

        component_scores: Dict[str, float] = {}
        X_scaled = self.scaler.transform(feature_vector)
        for name, model in self.models.items():
            try:
                if hasattr(model, "predict_proba"):
                    proba = model.predict_proba(X_scaled)
                    score = float(proba[0][1])
                else:
                    score = float(model.predict(X_scaled)[0])
                component_scores[name] = min(max(score, 0.0), 1.0)
            except Exception as e:
                logger.debug(f"Component prediction failed for {name}: {e}")

        if not component_scores:
            component_scores["xgboost"] = 0.5

        return component_scores

    def predict_ensemble(self, feature_vector: np.ndarray) -> float:
        """Weighted average score from all available ML models."""
        component_scores = self.predict_component_scores(feature_vector)
        weighted_sum = 0.0
        total_weight = 0.0

        for model_name, score in component_scores.items():
            weight = float(self.model_weights.get(model_name, 0.2))
            weighted_sum += score * weight
            total_weight += weight

        if total_weight <= 0:
            return 0.5

        return min(max(weighted_sum / total_weight, 0.0), 1.0)
    
    def get_feature_names(self) -> list:
        """Get list of feature names"""
        return FEATURE_NAMES

# Global instance
ml_pipeline = MLPipeline()

async def predict_url(url_features: Dict[str, Any],
                      hyperlink_features: Dict[str, Any]) -> Tuple[float, int]:
    """Async wrapper for prediction"""
    feature_vector = ml_pipeline.extract_feature_vector(url_features, hyperlink_features)
    confidence, label = ml_pipeline.predict(feature_vector)
    return confidence, label


async def predict_url_components(url_features: Dict[str, Any], hyperlink_features: Dict[str, Any]) -> Dict[str, float]:
    """Async wrapper returning per-model phishing scores."""
    feature_vector = ml_pipeline.extract_feature_vector(url_features, hyperlink_features)
    return ml_pipeline.predict_component_scores(feature_vector)
