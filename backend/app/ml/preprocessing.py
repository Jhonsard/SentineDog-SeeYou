"""
Module de prétraitement ML — Stub pour compatibilité.
Les vrais prétraitements sont gérés dans tree_runtime.py.
Ce module existe pour éviter les erreurs d'import.
"""
import logging

logger = logging.getLogger("ids_ips.ml.preprocessing")

# Ces fonctions sont des stubs - la vraie logique est dans tree_runtime.py
def preprocess_features(raw_features: dict) -> dict:
    """Stub - passe à travers les features."""
    return raw_features

def inverse_preprocess(scaled_features: dict) -> dict:
    """Stub - passe à travers les features."""
    return scaled_features

# Exports pour compatibilité
__all__ = ["preprocess_features", "inverse_preprocess"]