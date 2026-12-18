#!/usr/bin/env python3
"""
mesure_ressources.py - Mesure des ressources d'INFERENCE des modeles IDS
avec un protocole identique sur une machine performante (Colab) et une
machine contrainte (Kali).

Ce que mesure le script, pour chaque modele et chaque repetition :
  - taille du fichier modele (Mo)
  - RAM du modele : hausse de la RSS du processus apres chargement (Mo)
  - RAM pic en inference : RSS maximale (relevee toutes les ms) pendant le chargement
    et les predictions - RSS avant chargement (Mo)
  - latence unitaire : predict() sur 1 flux, N fois (ms/flux) -> moyenne, mediane, P95, P99, ecart-type
  - latence par lot : predict() sur B flux / B (ms/flux) et debit (flux/s)
  - CPU : temps CPU du processus / duree murale, pendant 3 s de predictions
          continues, en flux unitaires puis en lots (% d'un coeur, et % de la machine = valeur / nb de coeurs utilisables)

Chaque modele est mesure dans un processus separe, pour que la memoire d'un
modele ne fausse pas la mesure du suivant.

Utilisation (memes arguments sur Colab et sur Kali) :
  pip install psutil joblib scikit-learn        (+ tensorflow pour le MLP)
  python mesure_ressources.py --modeles modeles/ --x-test X_test.npy \
         --machine Kali --threads 1 --repetitions 5
  python mesure_ressources.py --modeles modeles/ --x-test X_test.npy \
         --machine Kali --threads 0 --repetitions 5      (0 = tous les threads)

Sorties (dans --sortie, par defaut resultats/) :
  brut_<machine>_<threads>t.csv     une ligne par modele et par repetition
  resume_<machine>_<threads>t.csv   moyenne et ecart-type par modele
  environnement_<machine>.json      description materielle et logicielle

Les modeles attendus dans --modeles : *.joblib (scikit-learn) et *.keras ou
*.h5 (Keras). Le nom du fichier sert de nom de modele.
"""
import argparse
import os
import sys


def lire_arguments():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--modeles", required=True, help="dossier des modeles sauvegardes")
    p.add_argument("--x-test", required=True, help="X_test pretraite (.npy)")
    p.add_argument("--machine", required=True, help="nom court de la machine, ex. Colab ou Kali")
    p.add_argument("--threads", type=int, default=1, help="nb de threads (0 = tous)")
    p.add_argument("--repetitions", type=int, default=5)
    p.add_argument("--n-unitaire", type=int, default=1000, help="nb de predictions unitaires")
    p.add_argument("--n-echauffement", type=int, default=50)
    p.add_argument("--taille-lot", type=int, default=1000)
    p.add_argument("--n-lots", type=int, default=20)
    p.add_argument("--duree-cpu", type=float, default=3.0, help="duree (s) de chaque phase de mesure CPU")
    p.add_argument("--gpu", action="store_true", help="autoriser le GPU pour Keras (par defaut : CPU seul)")
    p.add_argument("--sortie", default="resultats")
    return p.parse_args()


ARGS = lire_arguments() if __name__ == "__main__" else None

# Le nombre de threads doit etre fixe AVANT d'importer numpy / sklearn / tensorflow.
if ARGS is not None:
    if ARGS.threads > 0:
        for var in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS",
                    "NUMEXPR_NUM_THREADS", "TF_NUM_INTRAOP_THREADS", "TF_NUM_INTEROP_THREADS"):
            os.environ[var] = str(ARGS.threads)
    if not ARGS.gpu:
        os.environ["CUDA_VISIBLE_DEVICES"] = ""
    os.environ["TF_CPP_MIN_LOG_LEVEL"] = "2"

import csv
import json
import multiprocessing as mp
import platform
import statistics
import subprocess
import time

import numpy as np
import psutil

MO = 1024 * 1024


def rss_mo():
    return psutil.Process().memory_info().rss / MO


class SurveillanceRAM:
    """Releve la RSS toutes les millisecondes dans un fil separe et garde le
    maximum. (ru_maxrss ne convient pas : c'est le pic depuis le demarrage du
    processus, imports de bibliotheques compris.)"""

    def __init__(self, intervalle=0.001):
        import threading
        self.intervalle, self.pic = intervalle, rss_mo()
        self._stop = threading.Event()
        self._fil = threading.Thread(target=self._boucle, daemon=True)

    def _boucle(self):
        proc = psutil.Process()
        while not self._stop.is_set():
            self.pic = max(self.pic, proc.memory_info().rss / MO)
            self._stop.wait(self.intervalle)

    def __enter__(self):
        self._fil.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._fil.join()
        self.pic = max(self.pic, rss_mo())


def temps_cpu():
    t = psutil.Process().cpu_times()
    return t.user + t.system


def importer_bibliotheques(chemin):
    """Importe la bibliotheque AVANT la mesure de RAM : sinon la RAM du modele
    inclurait ~100 Mo d'import de scikit-learn ou de TensorFlow."""
    if chemin.endswith((".keras", ".h5")):
        import tensorflow  # noqa: F401
    else:
        import joblib  # noqa: F401
        import sklearn.ensemble, sklearn.tree, sklearn.linear_model  # noqa: F401,E401
        import sklearn.svm, sklearn.naive_bayes, sklearn.neural_network, sklearn.pipeline  # noqa: F401,E401
        import sklearn.preprocessing  # noqa: F401


def charge_soutenue(predire, X, taille, duree_s, rng):
    """Predit en continu pendant au moins duree_s secondes et renvoie le CPU
    consomme en % d'un coeur. Une fenetre longue est necessaire : l'horloge CPU
    du systeme avance par pas d'environ 10 ms."""
    n = X.shape[0]
    cpu0, mur0 = temps_cpu(), time.perf_counter()
    while time.perf_counter() - mur0 < duree_s:
        debut = int(rng.integers(0, max(1, n - taille + 1)))
        predire(X[debut:debut + taille])
    return (temps_cpu() - cpu0) / (time.perf_counter() - mur0) * 100


def charger(chemin, threads):
    if chemin.endswith((".keras", ".h5")):
        import tensorflow as tf
        if threads > 0:
            tf.config.threading.set_intra_op_parallelism_threads(threads)
            tf.config.threading.set_inter_op_parallelism_threads(threads)
        modele = tf.keras.models.load_model(chemin, compile=False)
        # Appel direct du modele : model.predict() ajoute plusieurs ms de
        # surcout par appel, qui fausseraient la latence unitaire.
        return (lambda x: modele(x, training=False).numpy()), "keras"
    import joblib
    modele = joblib.load(chemin)
    if threads > 0 and hasattr(modele, "n_jobs"):
        modele.n_jobs = threads
    elif threads == 0 and hasattr(modele, "n_jobs"):
        modele.n_jobs = -1
    return modele.predict, "sklearn"


def mesurer_un_modele(chemin, x_test_chemin, cfg, file_resultat):
    """Execute dans un processus neuf : une repetition, un modele."""
    try:
        X = np.load(x_test_chemin).astype(np.float32)
        n = X.shape[0]
        rng = np.random.default_rng(cfg["graine"])

        importer_bibliotheques(chemin)
        rss_avant = rss_mo()
        surveillance = SurveillanceRAM().__enter__()
        t0 = time.perf_counter()
        predire, cadre = charger(chemin, cfg["threads"])
        duree_chargement = time.perf_counter() - t0
        rss_apres = rss_mo()

        # Echauffement (caches, compilation paresseuse, allocation)
        for i in rng.integers(0, n, cfg["n_echauffement"]):
            predire(X[i:i + 1])

        # Latence unitaire : 1 flux par appel
        indices = rng.integers(0, n, cfg["n_unitaire"])
        lat = []
        for i in indices:
            x = X[i:i + 1]
            t = time.perf_counter()
            predire(x)
            lat.append((time.perf_counter() - t) * 1000)

        # Latence par lot : B flux par appel
        B = min(cfg["taille_lot"], n)
        par_flux = []
        for _ in range(cfg["n_lots"]):
            debut = int(rng.integers(0, max(1, n - B + 1)))
            lot = X[debut:debut + B]
            t = time.perf_counter()
            predire(lot)
            par_flux.append((time.perf_counter() - t) * 1000 / B)
        surveillance.__exit__()

        # CPU : charge soutenue de duree_cpu secondes, en flux unitaires puis en lots
        cpu_unitaire = charge_soutenue(predire, X, 1, cfg["duree_cpu"], rng)
        cpu_lot = charge_soutenue(predire, X, B, cfg["duree_cpu"], rng)

        lat = np.array(lat)
        lot_ms = float(np.mean(par_flux))
        coeurs = cfg["coeurs"]
        file_resultat.put({
            "modele": os.path.splitext(os.path.basename(chemin))[0],
            "cadre": cadre,
            "taille_fichier_mo": os.path.getsize(chemin) / MO,
            "chargement_s": duree_chargement,
            "ram_modele_mo": rss_apres - rss_avant,
            "ram_pic_inference_mo": surveillance.pic - rss_avant,
            "lat_unit_moy_ms": float(lat.mean()),
            "lat_unit_med_ms": float(np.median(lat)),
            "lat_unit_p95_ms": float(np.percentile(lat, 95)),
            "lat_unit_p99_ms": float(np.percentile(lat, 99)),
            "lat_unit_ecart_ms": float(lat.std(ddof=1)),
            "lat_lot_ms_par_flux": lot_ms,
            "debit_flux_par_s": 1000 / lot_ms if lot_ms > 0 else float("nan"),
            "cpu_unit_pct_coeur": cpu_unitaire,
            "cpu_unit_pct_machine": cpu_unitaire / coeurs,
            "cpu_lot_pct_coeur": cpu_lot,
            "cpu_lot_pct_machine": cpu_lot / coeurs,
        })
    except Exception as e:  # le parent signale l'erreur sans arreter les autres modeles
        file_resultat.put({"modele": os.path.basename(chemin), "erreur": repr(e)})


def decrire_environnement(machine, threads):
    info = {
        "machine": machine,
        "systeme": platform.platform(),
        "python": platform.python_version(),
        "processeur": platform.processor(),
        "coeurs_logiques": psutil.cpu_count(logical=True),
        "coeurs_physiques": psutil.cpu_count(logical=False),
        "coeurs_utilisables": len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else psutil.cpu_count(),
        "ram_totale_go": round(psutil.virtual_memory().total / 1024 ** 3, 2),
        "threads_mesure": threads if threads > 0 else "tous",
    }
    try:
        with open("/proc/cpuinfo") as f:
            for ligne in f:
                if ligne.startswith("model name"):
                    info["processeur"] = ligne.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    for cmd, cle in ((["systemd-detect-virt"], "virtualisation"),
                     (["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader"], "gpu")):
        try:
            info[cle] = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout.strip() or "aucun"
        except (OSError, subprocess.SubprocessError):
            info[cle] = "inconnu"
    for paquet in ("sklearn", "numpy", "tensorflow"):
        try:
            info[paquet] = __import__(paquet).__version__
        except Exception:
            info[paquet] = "absent"
    return info


def main():
    a = ARGS
    os.makedirs(a.sortie, exist_ok=True)
    fichiers = sorted(os.path.join(a.modeles, f) for f in os.listdir(a.modeles)
                      if f.endswith((".joblib", ".pkl", ".keras", ".h5")) and not f.startswith("scaler"))
    if not fichiers:
        sys.exit(f"Aucun modele (.joblib, .pkl, .keras, .h5) dans {a.modeles}")

    env = decrire_environnement(a.machine, a.threads)
    coeurs_utilises = a.threads if a.threads > 0 else env["coeurs_utilisables"]
    with open(os.path.join(a.sortie, f"environnement_{a.machine}.json"), "w") as f:
        json.dump(env, f, indent=2, ensure_ascii=False)
    print(json.dumps(env, indent=2, ensure_ascii=False))

    ctx = mp.get_context("spawn")
    lignes = []
    for rep in range(1, a.repetitions + 1):
        for chemin in fichiers:
            cfg = {"threads": a.threads, "n_unitaire": a.n_unitaire,
                   "n_echauffement": a.n_echauffement, "taille_lot": a.taille_lot,
                   "n_lots": a.n_lots, "duree_cpu": a.duree_cpu, "graine": rep, "coeurs": env["coeurs_utilisables"]}
            q = ctx.Queue()
            proc = ctx.Process(target=mesurer_un_modele, args=(chemin, a.x_test, cfg, q))
            proc.start()
            res = q.get()
            proc.join()
            if "erreur" in res:
                print(f"[rep {rep}] {res['modele']} : ERREUR {res['erreur']}")
                continue
            res.update({"machine": a.machine, "threads": a.threads or "tous", "repetition": rep})
            lignes.append(res)
            print(f"[rep {rep}] {res['modele']:<22} unit {res['lat_unit_moy_ms']:.3f} ms  "
                  f"P95 {res['lat_unit_p95_ms']:.3f} ms  lot {res['lat_lot_ms_par_flux']:.5f} ms/flux  "
                  f"CPU {res['cpu_lot_pct_coeur']:.0f}% coeur  RAM {res['ram_modele_mo']:.1f} Mo")

    if not lignes:
        sys.exit("Aucune mesure reussie.")
    suffixe = f"{a.machine}_{a.threads}t" if a.threads else f"{a.machine}_tous"
    colonnes = ["machine", "threads", "repetition", "modele", "cadre"] + \
               [c for c in lignes[0] if c not in ("machine", "threads", "repetition", "modele", "cadre")]
    with open(os.path.join(a.sortie, f"brut_{suffixe}.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=colonnes)
        w.writeheader()
        w.writerows(lignes)

    mesures = [c for c in colonnes[5:]]
    resume = []
    for nom in sorted({l["modele"] for l in lignes}):
        sel = [l for l in lignes if l["modele"] == nom]
        ligne = {"machine": a.machine, "threads": a.threads or "tous", "modele": nom, "n_repetitions": len(sel)}
        for m in mesures:
            vals = [l[m] for l in sel]
            ligne[m + "_moy"] = statistics.mean(vals)
            ligne[m + "_ecart"] = statistics.stdev(vals) if len(vals) > 1 else 0.0
        resume.append(ligne)
    with open(os.path.join(a.sortie, f"resume_{suffixe}.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(resume[0]))
        w.writeheader()
        w.writerows(resume)
    print(f"\nResultats ecrits dans {a.sortie}/ (coeurs utilises : {coeurs_utilises})")


if __name__ == "__main__":
    main()
