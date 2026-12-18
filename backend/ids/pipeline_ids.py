#!/usr/bin/env python3
"""
pipeline_ids.py - Pipeline complet du memoire : entrainement -> mesures -> resultats.

Trois etapes, chacune lancee par une commande :

  1. entrainer   (une fois, sur Colab)
     Charge le CSV, nettoie, separe entrainement/test AVANT la normalisation,
     entraine les 7 modeles en chronometrant fit(), sauvegarde les modeles,
     le scaler et le jeu de test, calcule les metriques de detection.

  2. mesurer     (sur Colab, puis a l'identique sur Kali)
     Lance mesure_ressources.py (meme dossier) avec 1 thread puis tous les
     threads : latence unitaire, latence par lot, debit, CPU, RAM, taille.
     Option --reentrainer : mesure aussi le temps d'entrainement sur la machine.

  3. rapport     (n'importe ou, une fois les dossiers resultats/ reunis)
     Assemble les tableaux 1 a 5 du guide (CSV + Markdown) et les figures 1 a 4.

Exemple complet :
  # Sur Colab
  python pipeline_ids.py entrainer --csv donnees.csv --label Label --normal BENIGN
  python pipeline_ids.py mesurer --machine Colab

  # Copier le dossier travail/ sur Kali, puis sur Kali :
  python pipeline_ids.py mesurer --machine Kali --reentrainer
  
  # Rapatrier travail/resultats/ de Kali dans celui de Colab (memes noms, pas d'ecrasement), puis :
  python pipeline_ids.py rapport --machines Colab Kali

Dependances : pip install numpy pandas scikit-learn joblib psutil matplotlib tensorflow
"""

import argparse
import csv
import glob
import json
import os
import subprocess
import sys
import time

DOSSIER_SCRIPT = os.path.dirname(os.path.abspath(__file__))
GRAINE = 42
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

# Ordre d'affichage et noms lisibles des modeles
NOMS = {
    "decision_tree": "Decision Tree",
    "random_forest": "Random Forest",
    "gradient_boosting": "Gradient Boosting",
    "logistic_regression": "Logistic Regression",
    "linear_svm": "Linear SVM",
    "naive_bayes": "Naive Bayes",
    "mlp": "MLP (Keras)",
}


# --------------------------------------------------------------------------
# Modeles
# --------------------------------------------------------------------------
def modeles_sklearn():
    """Les 6 modeles scikit-learn. Ajuste les hyperparametres a ceux de ton memoire.
    n_jobs=1 : l'entrainement et l'inference sont mesures a capacite egale ;
    le script de mesure regle lui-meme le nombre de threads."""
    from sklearn.tree import DecisionTreeClassifier
    from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.svm import LinearSVC
    from sklearn.naive_bayes import GaussianNB
    return {
        "decision_tree": DecisionTreeClassifier(random_state=GRAINE),
        "random_forest": RandomForestClassifier(n_estimators=100, random_state=GRAINE, n_jobs=1),
        "gradient_boosting": GradientBoostingClassifier(n_estimators=100, random_state=GRAINE),
        "logistic_regression": LogisticRegression(max_iter=1000, random_state=GRAINE),
        "linear_svm": LinearSVC(random_state=GRAINE, max_iter=5000),
        "naive_bayes": GaussianNB(),
    }


def construire_mlp(n_entrees, label_smoothing=0.05):
    import tensorflow as tf
    tf.keras.utils.set_random_seed(GRAINE)
    modele = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(n_entrees,)),
        tf.keras.layers.Dense(128, activation="relu"),
        tf.keras.layers.Dropout(0.2),
        tf.keras.layers.Dense(64, activation="relu"),
        tf.keras.layers.Dropout(0.2),
        tf.keras.layers.Dense(1, activation="sigmoid"),
    ])
    modele.compile(optimizer=tf.keras.optimizers.Adam(1e-3),
                   loss=tf.keras.losses.BinaryCrossentropy(label_smoothing=label_smoothing),
                   metrics=["accuracy"])
    return modele


def entrainer_mlp(X_train, y_train, epoques, fine_tuning=True):
    """Entraine le MLP et renvoie (modele, temps_fit_s). Le temps inclut le
    fine-tuning s'il est active : le dire dans le memoire."""
    import tensorflow as tf
    n_pos = int(y_train.sum())
    n_neg = len(y_train) - n_pos
    poids = {0: len(y_train) / (2 * n_neg), 1: len(y_train) / (2 * n_pos)}
    arret = tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=3, restore_best_weights=True)
    modele = construire_mlp(X_train.shape[1])
    t0 = time.perf_counter()
    modele.fit(X_train, y_train, epochs=epoques, batch_size=512, validation_split=0.1,
               class_weight=poids, callbacks=[arret], verbose=2)
    if fine_tuning:
        modele.optimizer.learning_rate.assign(1e-4)
        modele.fit(X_train, y_train, epochs=max(1, epoques // 4), batch_size=512,
                   validation_split=0.1, class_weight=poids, callbacks=[arret], verbose=2)
    duree = time.perf_counter() - t0
    return modele, duree


# --------------------------------------------------------------------------
# Etape 1 : entrainement, sauvegarde, metriques de detection
# --------------------------------------------------------------------------
def charger_donnees(a):
    import numpy as np
    import pandas as pd
    fichiers = sorted(glob.glob(a.csv)) if any(c in a.csv for c in "*?") else [a.csv]
    df = pd.concat([pd.read_csv(f, low_memory=False) for f in fichiers], ignore_index=True)
    df.columns = df.columns.str.strip()
    if a.label not in df.columns:
        sys.exit(f"Colonne d'etiquette '{a.label}' introuvable. Colonnes : {list(df.columns)[:20]}...")
    print(f"Lignes chargees : {len(df):,}")

    y_brut = df.pop(a.label).astype(str).str.strip()
    X = df.select_dtypes(include="number").replace([np.inf, -np.inf], np.nan)
    ignorees = [c for c in df.columns if c not in X.columns]
    if ignorees:
        print(f"Colonnes non numeriques ignorees : {ignorees}")
    garder = X.notna().all(axis=1)
    X, y_brut = X[garder], y_brut[garder]
    print(f"Lignes avec NaN/inf retirees : {(~garder).sum():,}")

    constantes = [c for c in X.columns if X[c].nunique() <= 1]
    X = X.drop(columns=constantes)
    if constantes:
        print(f"Colonnes constantes retirees : {len(constantes)}")

    y = (y_brut != a.normal).astype("int8")   # 1 = attaque, 0 = normal
    if a.dedoublonner:
        avant = len(X)
        complet = X.assign(_y=y.values).drop_duplicates()
        X, y = complet.drop(columns="_y"), complet["_y"]
        print(f"Doublons retires (evite qu'un meme flux soit en entrainement ET en test) : {avant - len(X):,}")
    if a.echantillon and a.echantillon < len(X):
        X = X.sample(a.echantillon, random_state=GRAINE)
        y = y.loc[X.index]
        print(f"Sous-echantillon : {len(X):,} lignes")
    print(f"Jeu final : {len(X):,} flux, {X.shape[1]} caracteristiques, {y.mean():.1%} d'attaques")
    return X.astype("float32"), y


def metriques_detection(y_vrai, y_pred):
    from sklearn.metrics import confusion_matrix
    vn, fp, fn, vp = confusion_matrix(y_vrai, y_pred, labels=[0, 1]).ravel()
    precision = vp / (vp + fp) if vp + fp else 0.0
    rappel = vp / (vp + fn) if vp + fn else 0.0
    return {
        "accuracy_pct": 100 * (vp + vn) / (vp + vn + fp + fn),
        "precision_pct": 100 * precision,
        "recall_pct": 100 * rappel,
        "f1": 2 * precision * rappel / (precision + rappel) if precision + rappel else 0.0,
        "fpr_pct": 100 * fp / (fp + vn) if fp + vn else 0.0,
        "VP": int(vp), "FP": int(fp), "FN": int(fn), "VN": int(vn),
    }


def ecrire_csv(chemin, lignes):
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    with open(chemin, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(lignes[0]))
        w.writeheader()
        w.writerows(lignes)


def entrainer(a, machine="Kaggle", sauvegarder=True):
    import joblib
    import numpy as np
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import StandardScaler

    trav = a.travail
    dossier_modeles = os.path.join(trav, "modeles")
    os.makedirs(dossier_modeles, exist_ok=True)

    if sauvegarder:
        X, y = charger_donnees(a)
        # 1) Separation AVANT toute normalisation : le scaler ne voit jamais le test.
        X_train, X_test, y_train, y_test = train_test_split(
            X.values, y.values, test_size=a.taille_test, stratify=y.values, random_state=GRAINE)
        # 2) Normalisation apprise sur l'entrainement seulement.
        scaler = StandardScaler().fit(X_train)
        X_train = scaler.transform(X_train).astype("float32")
        X_test = scaler.transform(X_test).astype("float32")
        joblib.dump(scaler, os.path.join(dossier_modeles, "scaler.joblib"))
        np.save(os.path.join(trav, "X_train.npy"), X_train)
        np.save(os.path.join(trav, "y_train.npy"), y_train)
        np.save(os.path.join(trav, "X_test.npy"), X_test)
        np.save(os.path.join(trav, "y_test.npy"), y_test)
        with open(os.path.join(trav, "caracteristiques.json"), "w") as f:
            json.dump(list(X.columns), f)
    else:
        # Re-entrainement sur une autre machine : memes donnees deja pretraitees.
        X_train = np.load(os.path.join(trav, "X_train.npy"))
        y_train = np.load(os.path.join(trav, "y_train.npy"))
        X_test = np.load(os.path.join(trav, "X_test.npy"))
        y_test = np.load(os.path.join(trav, "y_test.npy"))

    print(f"\nEntrainement : {len(X_train):,} flux | Test : {len(X_test):,} flux")
    lignes_entr, lignes_det = [], []
    for nom, modele in modeles_sklearn().items():
        if nom in a.exclure:
            continue
        print(f"-> {NOMS[nom]} ...", end=" ", flush=True)
        t0 = time.perf_counter()
        modele.fit(X_train, y_train)                      # seul fit() est chronometre
        duree = time.perf_counter() - t0
        print(f"{duree:.1f} s")
        lignes_entr.append({"machine": machine, "modele": nom, "entrainement_s": duree})
        if sauvegarder:
            joblib.dump(modele, os.path.join(dossier_modeles, f"{nom}.joblib"))
            lignes_det.append({"modele": nom, **metriques_detection(y_test, modele.predict(X_test))})

    if "mlp" not in a.exclure:
        try:
            import tensorflow  # noqa: F401
            print(f"-> {NOMS['mlp']} ...")
            mlp, duree = entrainer_mlp(X_train, y_train, a.epoques)
            print(f"   {duree:.1f} s")
            lignes_entr.append({"machine": machine, "modele": "mlp", "entrainement_s": duree})
            if sauvegarder:
                mlp.save(os.path.join(dossier_modeles, "mlp.keras"))
                y_pred = (mlp.predict(X_test, batch_size=4096, verbose=0).ravel() >= 0.5).astype(int)
                lignes_det.append({"modele": "mlp", **metriques_detection(y_test, y_pred)})
        except ImportError:
            print("TensorFlow absent : MLP ignore (pip install tensorflow).")

    res = os.path.join(trav, "resultats")
    ecrire_csv(os.path.join(res, f"entrainement_{machine}.csv"), lignes_entr)
    if sauvegarder:
        ecrire_csv(os.path.join(res, "detection.csv"), lignes_det)
        print("\nMetriques de detection (jeu de test) :")
        for l in lignes_det:
            print(f"  {NOMS[l['modele']]:<20} F1 {l['f1']:.4f}  FPR {l['fpr_pct']:.2f} %  "
                  f"Recall {l['recall_pct']:.2f} %")
    print(f"\nFichiers ecrits dans {trav}/")


# --------------------------------------------------------------------------
# Etape 2 : mesures de ressources sur la machine courante
# --------------------------------------------------------------------------
def mesurer(a):
    script = os.path.join(DOSSIER_SCRIPT, "mesure_ressources.py")
    if not os.path.exists(script):
        sys.exit("mesure_ressources.py doit etre dans le meme dossier que pipeline_ids.py")
    trav = a.travail
    for threads in (1, 0):
        cmd = [sys.executable, script, "--modeles", os.path.join(trav, "modeles"),
               "--x-test", os.path.join(trav, "X_test.npy"), "--machine", a.machine,
               "--threads", str(threads), "--repetitions", str(a.repetitions),
               "--sortie", os.path.join(trav, "resultats")]
        print("\n$ " + " ".join(cmd))
        subprocess.run(cmd, check=True)
    if a.reentrainer:
        print(f"\nRe-entrainement sur {a.machine} pour mesurer le temps de fit()")
        entrainer(a, machine=a.machine, sauvegarder=False)


# --------------------------------------------------------------------------
# Etape 3 : tableaux et figures
# --------------------------------------------------------------------------
def lire_csv(chemin):
    with open(chemin) as f:
        return list(csv.DictReader(f))


def fmt(v, d):
    return f"{v:,.{d}f}".replace(",", " ").replace(".", ",")


def fmt_pm(m, e, d):
    return f"{fmt(m, d)} ± {fmt(e, d)}"


def table_md(titre, entetes, lignes, note=""):
    s = [f"### {titre}\n", "| " + " | ".join(entetes) + " |", "|" + " --- |" * len(entetes)]
    s += ["| " + " | ".join(str(c) for c in l) + " |" for l in lignes]
    if note:
        s += ["", note]
    return "\n".join(s) + "\n"


def rapport(a):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    res = os.path.join(a.travail, "resultats")
    sortie = os.path.join(a.travail, "rapport")
    os.makedirs(sortie, exist_ok=True)
    m1, m2 = a.machines  # machine performante, machine contrainte

    det = {l["modele"]: {k: float(v) for k, v in l.items() if k != "modele"}
           for l in lire_csv(os.path.join(res, "detection.csv"))}
    ordre = [m for m in NOMS if m in det]

    def resume(machine, suffixe):
        chemin = os.path.join(res, f"resume_{machine}_{suffixe}.csv")
        if not os.path.exists(chemin):
            print(f"Absent : {chemin}")
            return {}
        return {l["modele"]: {k: float(v) for k, v in l.items()
                              if k not in ("machine", "threads", "modele")}
                for l in lire_csv(chemin)}

    r = {(m, s): resume(m, s) for m in (m1, m2) for s in ("1t", "tous")}
    entr = {}
    for m in (m1, m2):
        chemin = os.path.join(res, f"entrainement_{m}.csv")
        if os.path.exists(chemin):
            entr[m] = {l["modele"]: float(l["entrainement_s"]) for l in lire_csv(chemin)}

    def val(machine, modele, cle, suffixe="1t"):
        d = r[(machine, suffixe)].get(modele)
        return (d[cle + "_moy"], d[cle + "_ecart"]) if d else None

    def cellule(v, d):
        return fmt_pm(*v, d) if v else "non mesuré"

    md = [f"# Résultats expérimentaux — {m1} vs {m2}\n"]
    plat = []  # tous les chiffres dans un seul CSV

    # Tableau 1 - detection
    lignes = []
    meilleur_f1 = max(det[m]["f1"] for m in ordre)
    meilleur_fpr = min(det[m]["fpr_pct"] for m in ordre)
    for m in sorted(ordre, key=lambda x: -det[x]["f1"]):
        d = det[m]
        f1 = fmt(d["f1"], 4)
        fpr = fmt(d["fpr_pct"], 2)
        lignes.append([NOMS[m], fmt(d["accuracy_pct"], 2), fmt(d["precision_pct"], 2),
                       fmt(d["recall_pct"], 2), f"**{f1}**" if d["f1"] == meilleur_f1 else f1,
                       f"**{fpr}**" if d["fpr_pct"] == meilleur_fpr else fpr])
        plat += [{"tableau": 1, "modele": m, "machine": "-", "metrique": k, "valeur": v} for k, v in d.items()]
    md.append(table_md("Tableau 1 — Performances de détection (jeu de test)",
                       ["Modèle", "Accuracy (%)", "Precision (%)", "Recall (%)", "F1-score", "FPR (%)"],
                       lignes, "FPR : plus faible = meilleur ; autres colonnes : plus élevé = meilleur."))

    # Tableau 2 - latence unitaire
    lignes = []
    for m in ordre:
        a1, a2 = val(m1, m, "lat_unit_moy_ms"), val(m2, m, "lat_unit_moy_ms")
        p1, p2 = val(m1, m, "lat_unit_p95_ms"), val(m2, m, "lat_unit_p95_ms")
        ratio = fmt(a2[0] / a1[0], 2) if a1 and a2 and a1[0] else "—"
        lignes.append([NOMS[m], cellule(a1, 3), cellule(p1, 3), cellule(a2, 3), cellule(p2, 3), ratio])
    md.append(table_md("Tableau 2 — Latence d'inférence unitaire (1 flux par appel, 1 thread)",
                       ["Modèle", f"{m1} moy. (ms)", f"{m1} P95 (ms)", f"{m2} moy. (ms)", f"{m2} P95 (ms)",
                        f"Ratio {m2}/{m1}"], lignes,
                       "Moyenne ± écart-type sur les répétitions. Plus faible = meilleur."))

    # Tableau 3 - lot et debit
    lignes = []
    for m in ordre:
        l1, l2 = val(m1, m, "lat_lot_ms_par_flux"), val(m2, m, "lat_lot_ms_par_flux")
        d1, d2 = val(m1, m, "debit_flux_par_s"), val(m2, m, "debit_flux_par_s")
        lignes.append([NOMS[m], cellule(l1, 5), cellule(l2, 5), cellule(d1, 0), cellule(d2, 0)])
    md.append(table_md("Tableau 3 — Traitement par lots de 1 000 flux et débit (1 thread)",
                       ["Modèle", f"{m1} (ms/flux)", f"{m2} (ms/flux)", f"{m1} (flux/s)", f"{m2} (flux/s)"],
                       lignes, "Débit = 1 000 / latence par lot."))

    # Tableau 4 - CPU et RAM (tous threads pour le CPU : c'est la ou les modeles different)
    lignes = []
    for m in ordre:
        c1, c2 = val(m1, m, "cpu_lot_pct_coeur", "tous"), val(m2, m, "cpu_lot_pct_coeur", "tous")
        ram1, ram2 = val(m1, m, "ram_modele_mo"), val(m2, m, "ram_modele_mo")
        pic2 = val(m2, m, "ram_pic_inference_mo")
        lignes.append([NOMS[m], cellule(c1, 0), cellule(c2, 0), cellule(ram1, 1), cellule(ram2, 1), cellule(pic2, 1)])
    md.append(table_md("Tableau 4 — Consommation de ressources en inférence",
                       ["Modèle", f"CPU {m1} (% cœur)", f"CPU {m2} (% cœur)", f"RAM modèle {m1} (Mo)",
                        f"RAM modèle {m2} (Mo)", f"RAM pic {m2} (Mo)"], lignes,
                       "CPU mesuré en lots, tous threads autorisés ; 100 % = un cœur occupé à plein. "
                       "RAM mesurée avec 1 thread."))

    # Tableau 5 - entrainement et taille
    lignes = []
    for m in ordre:
        t1 = entr.get(m1, {}).get(m)
        t2 = entr.get(m2, {}).get(m)
        taille = val(m1, m, "taille_fichier_mo") or val(m2, m, "taille_fichier_mo")
        lignes.append([NOMS[m], fmt(t1, 1) if t1 is not None else "non mesuré",
                       fmt(t2, 1) if t2 is not None else "non mesuré",
                       fmt(taille[0], 3) if taille else "non mesuré"])
    md.append(table_md("Tableau 5 — Coût d'entraînement et taille de déploiement",
                       ["Modèle", f"Entraînement {m1} (s)", f"Entraînement {m2} (s)", "Taille du fichier (Mo)"],
                       lignes, "Durée de fit() seul, une exécution."))

    # CSV a plat de toutes les mesures de ressources
    for (machine, suffixe), d in r.items():
        for m, vals in d.items():
            for k, v in vals.items():
                plat.append({"tableau": "ressources", "modele": m, "machine": f"{machine}_{suffixe}",
                             "metrique": k, "valeur": v})
    for machine, d in entr.items():
        for m, v in d.items():
            plat.append({"tableau": 5, "modele": m, "machine": machine, "metrique": "entrainement_s", "valeur": v})
    ecrire_csv(os.path.join(sortie, "toutes_les_mesures.csv"), plat)
    with open(os.path.join(sortie, "tableaux.md"), "w") as f:
        f.write("\n".join(md))

    # ---------------- Figures ----------------
    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False})
    gris, bleu, orange = "#9aa0a6", "#1f6fb2", "#d9822b"
    noms = [NOMS[m] for m in ordre]

    # Figure 1 : F1 et FPR
    tri = sorted(ordre, key=lambda x: det[x]["f1"])
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4), sharey=True)
    ax1.barh([NOMS[m] for m in tri], [det[m]["f1"] for m in tri], color=bleu)
    ax1.set_xlabel("F1-score (plus élevé = meilleur)")
    ax1.set_xlim(min(det[m]["f1"] for m in tri) * 0.95, 1.0)
    ax2.barh([NOMS[m] for m in tri], [det[m]["fpr_pct"] for m in tri], color=orange)
    ax2.set_xlabel("Taux de faux positifs, % (plus faible = meilleur)")
    for ax, cle, d in ((ax1, "f1", 4), (ax2, "fpr_pct", 2)):
        for i, m in enumerate(tri):
            ax.text(det[m][cle], i, " " + fmt(det[m][cle], d), va="center", fontsize=8)
    fig.suptitle("Figure 1 — Qualité de détection par modèle")
    fig.tight_layout()
    fig.savefig(os.path.join(sortie, "figure1_detection.png"), dpi=200)
    plt.close(fig)

    # Figure 2 : latence unitaire m1 vs m2, moustache = P95
    import numpy as np
    x = np.arange(len(ordre))
    fig, ax = plt.subplots(figsize=(10, 4.5))
    for k, (machine, couleur) in enumerate(((m1, gris), (m2, bleu))):
        moy = [(val(machine, m, "lat_unit_moy_ms") or (np.nan, 0))[0] for m in ordre]
        p95 = [(val(machine, m, "lat_unit_p95_ms") or (np.nan, 0))[0] for m in ordre]
        haut = [max(0, p - mo) if not np.isnan(p) else 0 for p, mo in zip(p95, moy)]
        ax.bar(x + (k - 0.5) * 0.38, moy, 0.38, color=couleur, label=f"{machine} (moyenne, moustache = P95)",
               yerr=[np.zeros(len(moy)), haut], capsize=3, ecolor="#444")
    if a.budget_ms:
        ax.axhline(a.budget_ms, color=orange, ls="--", lw=1)
        ax.text(-0.6, a.budget_ms, f"budget {fmt(a.budget_ms, 1)} ms", color=orange,
                va="bottom", ha="left", fontsize=8)
    ax.set_yscale("log")
    ax.set_xticks(x, noms, rotation=20, ha="right")
    ax.set_ylabel("Latence d'inférence unitaire (ms, échelle log)")
    ax.legend(frameon=False)
    ax.set_title(f"Figure 2 — Latence unitaire : {m1} vs {m2} (1 thread)")
    fig.tight_layout()
    fig.savefig(os.path.join(sortie, "figure2_latence.png"), dpi=200)
    plt.close(fig)

    # Figure 3 : compromis detection / cout sur la machine contrainte
    fig, ax = plt.subplots(figsize=(7.5, 5))
    for m in ordre:
        v = val(m2, m, "lat_unit_p95_ms")
        if not v:
            continue
        ax.scatter(v[0], det[m]["f1"], s=60, color=bleu if det[m]["fpr_pct"] <= a.seuil_fpr else gris, zorder=3)
        ax.annotate(NOMS[m], (v[0], det[m]["f1"]), textcoords="offset points", xytext=(6, 4), fontsize=8)
    if a.budget_ms:
        ax.axvline(a.budget_ms, color=orange, ls="--", lw=1)
        ax.text(a.budget_ms, ax.get_ylim()[0], f" budget {fmt(a.budget_ms, 1)} ms", color=orange, fontsize=8,
                va="bottom")
    ax.set_xscale("log")
    ax.set_xlabel(f"Latence unitaire P95 sur {m2} (ms, échelle log)")
    ax.set_ylabel("F1-score")
    ax.set_title(f"Figure 3 — Compromis détection / coût sur {m2}\n"
                 f"(bleu : FPR ≤ {fmt(a.seuil_fpr, 1)} % ; meilleur compromis en haut à gauche)", fontsize=10)
    fig.tight_layout()
    fig.savefig(os.path.join(sortie, "figure3_compromis.png"), dpi=200)
    plt.close(fig)

    # Figure 4 : CPU et RAM sur la machine contrainte
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4), sharey=True)
    cpu = [(val(m2, m, "cpu_lot_pct_coeur", "tous") or (np.nan, 0))[0] for m in ordre]
    ram = [(val(m2, m, "ram_pic_inference_mo") or (np.nan, 0))[0] for m in ordre]
    ax1.barh(noms, cpu, color=bleu)
    ax1.set_xlabel("CPU en lots, tous threads (% d'un cœur)")
    ax2.barh(noms, ram, color=bleu)
    ax2.set_xlabel("RAM pic en inférence (Mo)")
    ax1.invert_yaxis()
    fig.suptitle(f"Figure 4 — Ressources consommées sur {m2}")
    fig.tight_layout()
    fig.savefig(os.path.join(sortie, "figure4_ressources.png"), dpi=200)
    plt.close(fig)

    print("\n".join(md))
    print(f"\nTableaux, CSV et figures écrits dans {sortie}/")


# --------------------------------------------------------------------------
def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--travail", default="travail", help="dossier de travail (modeles, donnees, resultats)")
    sp = p.add_subparsers(dest="etape", required=True)

    e = sp.add_parser("entrainer", help="etape 1, une fois sur Colab")
    e.add_argument("--csv", required=True, help="fichier CSV ou motif, ex. 'data/*.csv'")
    e.add_argument("--label", required=True, help="nom de la colonne d'etiquette")
    e.add_argument("--normal", required=True, help="valeur de l'etiquette du trafic normal, ex. BENIGN")
    e.add_argument("--taille-test", type=float, default=0.3)
    e.add_argument("--echantillon", type=int, default=0, help="nb de lignes a garder (0 = toutes)")
    e.add_argument("--pas-dedoublonner", dest="dedoublonner", action="store_false")
    e.add_argument("--epoques", type=int, default=20, help="epoques max du MLP")
    e.add_argument("--exclure", nargs="*", default=[], help="modeles a ne pas entrainer")

    m = sp.add_parser("mesurer", help="etape 2, sur chaque machine")
    m.add_argument("--machine", required=True)
    m.add_argument("--repetitions", type=int, default=5)
    m.add_argument("--reentrainer", action="store_true", help="mesurer aussi le temps d'entrainement ici")
    m.add_argument("--epoques", type=int, default=20)
    m.add_argument("--exclure", nargs="*", default=[], help="modeles a ne pas re-entrainer (trop longs)")

    r = sp.add_parser("rapport", help="etape 3, tableaux et figures")
    r.add_argument("--machines", nargs=2, default=["Kaggle", "Kali"], metavar=("PERFORMANTE", "CONTRAINTE"))
    r.add_argument("--budget-ms", type=float, default=1.0, help="budget de latence = 1000 / flux par seconde")
    r.add_argument("--seuil-fpr", type=float, default=1.0, help="FPR maximal acceptable (%%)")

    a = p.parse_args()
    {"entrainer": entrainer, "mesurer": mesurer, "rapport": rapport}[a.etape](a)


if __name__ == "__main__":
    main()
