#!/usr/bin/env python3
"""Compare les distributions des features synthétiques vs réelles (si tu as un échantillon réel)."""
import pandas as pd
import numpy as np
from app.ml.preprocessing import preprocessor

# Charge ton CSV synthétique
df_synthetic = pd.read_csv("data/synthetic_cicids.csv")

# S'il y a un échantillon réel (ex: Monday-WorkingHours), charge-le aussi
# df_real = pd.read_csv("data/real_sample.csv") 

# Applique le préprocesseur pour avoir les valeurs normalisées
# (Tu dois adapter cela selon ton API preprocessor)
# Si build_state retourne un objet avec .state78, utilise-le
# Sinon, applique manuellement imputer + scaler

# Exemple si preprocessor a une méthode transform
# df_synthetic_processed = preprocessor.transform(df_synthetic)

# Affiche les statistiques des 10 features les plus importantes
features = preprocessor.feature_columns
stats = df_synthetic[features].describe()
print("STATISTIQUES SYNTHÉTIQUES (brutes, avant scaling) :")
print(stats.T)

# Si tu as un échantillon réel, affiche ses stats pour comparaison
# stats_real = df_real[features].describe()
# print("\nSTATISTIQUES RÉELLES :")
# print(stats_real.T)
