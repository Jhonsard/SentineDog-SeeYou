#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Expérience 2 : performances de détection vs consommation de ressources.

Chaque modèle est mesuré dans un PROCESSUS SÉPARÉ afin que la RAM d'un modèle
ne fausse pas celle du suivant. Tous les modèles reçoivent la même charge
simulée (RATE flux/s) sur un seul cœur.

Utilisation :
    source ~/venv_ids/bin/activate
    python3 ~/ids_ips/exp2_mesures.py

Fichiers attendus dans ~/ids_ips/ :
    features.json, scaler.joblib, test.parquet, models/*.joblib
"""

# --- Doit être fait AVANT l'import de numpy / scikit-learn -------------------
# Force un seul thread (sinon le Gradient Boosting, et les BLAS de la LR/SVM,
# utiliseraient plusieurs cœurs et fausseraient la comparaison du CPU).
import os
for _v in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS',
           'NUMEXPR_NUM_THREADS'):
    os.environ[_v] = '1'

import sys
import json
import time
import gc
import platform
import subprocess

import numpy as np
import pandas as pd
import psutil
import joblib
import sklearn
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                             f1_score, confusion_matrix)

# --- Paramètres --------------------------------------------------------------
DATA = os.path.expanduser('/home/jhonsard/Documents/Programation/TFC/SentineDog-SeeYou/backend/ids_ips')
LABEL = 'label_binary'
SKLEARN_ATTENDU = '1.6.1'      # version utilisée sur Colab pour l'entraînement

MODELES = {
    'Logistic Regression': 'logistic_regression.joblib',
    'Decision Tree':       'decision_tree.joblib',
    'Random Forest':       'random_forest.joblib',
    'Linear SVM':          'linear_svm.joblib',
    'Naive Bayes':         'naive_bayes.joblib',
    'Gradient Boosting':   'gradient_boosting.joblib',
}

RATE = 50          # flux/s simulés (charge identique pour tous les modèles)
N_UNIT = 1000      # nombre de prédictions individuelles mesurées
N_WARMUP = 50      # échauffement (non mesuré)
BATCH = 1000       # taille d'un lot pour le débit par lot
N_BATCH = 5        # nombre de lots mesurés
SEED = 42


def mesurer(nom):
    """Mesure un modèle. Appelée dans un sous-processus dédié."""
    proc = psutil.Process()

    features = json.load(open(f'{DATA}/features.json'))
    scaler = joblib.load(f'{DATA}/scaler.joblib')
    test = pd.read_parquet(f'{DATA}/test.parquet')
    X = scaler.transform(test[features]).astype(np.float64)
    y = test[LABEL].values.astype(int)
    del test
    gc.collect()

    rng = np.random.default_rng(SEED)
    Xs = X[rng.choice(len(X), N_UNIT, replace=False)]
    chemin = f'{DATA}/models/{MODELES[nom]}'

    # --- RAM : avant / après chargement du modèle ---------------------------
    gc.collect()
    rss0 = proc.memory_info().rss
    model = joblib.load(chemin)
    if hasattr(model, 'n_jobs'):
        model.n_jobs = 1               # un seul cœur : machine modeste simulée
    rss1 = proc.memory_info().rss

    # --- Échauffement --------------------------------------------------------
    for x in Xs[:N_WARMUP]:
        model.predict(x.reshape(1, -1))

    # --- Latence unitaire + CPU à débit constant -----------------------------
    lat = []
    cpu0 = sum(proc.cpu_times()[:2])
    t_start = time.perf_counter()
    for i, x in enumerate(Xs):
        attente = (t_start + i / RATE) - time.perf_counter()
        if attente > 0:
            time.sleep(attente)
        t0 = time.perf_counter()
        model.predict(x.reshape(1, -1))
        lat.append((time.perf_counter() - t0) * 1000)
    wall = time.perf_counter() - t_start
    cpu = sum(proc.cpu_times()[:2]) - cpu0
    rss2 = proc.memory_info().rss

    # --- Débit par lot ---------------------------------------------------------
    Xb = X[:BATCH]
    t0 = time.perf_counter()
    for _ in range(N_BATCH):
        model.predict(Xb)
    lot = (time.perf_counter() - t0) / (N_BATCH * BATCH) * 1000

    # --- Qualité de détection sur tout le jeu de test -------------------------
    y_hat = model.predict(X)
    tn, fp, fn, tp = confusion_matrix(y, y_hat).ravel()

    return {
        'Modèle': nom,
        'Accuracy': accuracy_score(y, y_hat),
        'Precision': precision_score(y, y_hat),
        'Recall': recall_score(y, y_hat),
        'F1': f1_score(y, y_hat),
        'FPR': fp / (fp + tn),
        'FP': int(fp), 'FN': int(fn),
        'Inférence moy. (ms)': float(np.mean(lat)),
        'Inférence médiane (ms)': float(np.median(lat)),
        'Inférence p95 (ms)': float(np.percentile(lat, 95)),
        'Inférence lot (ms/éch.)': lot,
        f'CPU % (1 coeur, {RATE} flux/s)': cpu / wall * 100,
        'CPU par prédiction (ms)': cpu / N_UNIT * 1000,
        'RAM modèle chargé (MB)': max(0.0, (rss1 - rss0) / 1e6),
        'RAM pendant prédictions (MB)': max(0.0, (rss2 - rss0) / 1e6),
        'RAM processus total (MB)': rss2 / 1e6,
        'Taille modèle (MB)': os.path.getsize(chemin) / 1e6,
    }


def modele_cpu():
    try:
        for ligne in open('/proc/cpuinfo'):
            if ligne.startswith('model name'):
                return ligne.split(':', 1)[1].strip()
    except Exception:
        pass
    return platform.processor()


def verifier_fichiers():
    manquants = [f for f in ('features.json', 'scaler.joblib', 'test.parquet')
                 if not os.path.exists(f'{DATA}/{f}')]
    manquants += [f'models/{m}' for m in MODELES.values()
                  if not os.path.exists(f'{DATA}/models/{m}')]
    if manquants:
        sys.exit('Fichiers manquants dans ' + DATA + ' :\n  - ' + '\n  - '.join(manquants))
    if sklearn.__version__ != SKLEARN_ATTENDU:
        print(f'ATTENTION : scikit-learn {sklearn.__version__} installé, '
              f'les modèles ont été entraînés avec {SKLEARN_ATTENDU}.\n'
              f'  -> pip install scikit-learn=={SKLEARN_ATTENDU}\n')


if __name__ == '__main__':
    # Mode « un seul modèle » (appelé par le processus principal)
    if len(sys.argv) == 3 and sys.argv[1] == '--one':
        print('RESULT ' + json.dumps(mesurer(sys.argv[2])))
        sys.exit(0)

    # Mode principal : orchestre les mesures
    verifier_fichiers()
    machine = {
        'cpu': modele_cpu(),
        'coeurs_physiques': psutil.cpu_count(logical=False),
        'coeurs_logiques': psutil.cpu_count(),
        'ram_totale_GB': round(psutil.virtual_memory().total / 1e9, 1),
        'os': platform.platform(),
        'python': platform.python_version(),
        'sklearn': sklearn.__version__,
        'parametres': {'flux_par_seconde': RATE, 'predictions_unitaires': N_UNIT,
                       'taille_lot': BATCH, 'nombre_lots': N_BATCH,
                       'threads': 1},
    }
    json.dump(machine, open(f'{DATA}/machine.json', 'w'), indent=2, ensure_ascii=False)
    print(json.dumps(machine, indent=2, ensure_ascii=False))
    print('\nConseil : ferme les autres applications, branche le chargeur, '
          'ne touche pas à la machine pendant la mesure.\n')

    lignes = []
    for nom in MODELES:
        print(f'>>> Mesure : {nom}', flush=True)
        r = subprocess.run([sys.executable, os.path.abspath(__file__), '--one', nom],
                           capture_output=True, text=True)
        res = [l for l in r.stdout.splitlines() if l.startswith('RESULT ')]
        if not res:
            print(r.stderr[-1500:])
            sys.exit('Échec pour ' + nom)
        lignes.append(json.loads(res[0][7:]))

    df = pd.DataFrame(lignes)
    df.to_csv(f'{DATA}/resultats_experience3.csv', index=False)
    pd.set_option('display.width', 250, 'display.max_columns', None)
    print('\n=== EXPÉRIENCE 2 ===')
    print(df.round(4).set_index('Modèle').T.to_string())
    print(f'\nRésultats enregistrés dans {DATA}/resultats_experience3.csv')
