"""
Tests des fonctions pures de scripts/make_dataset_v0.py (plafonnement) et de
scripts/package_kaggle.py (decoupage 70/30 par intervalle), sans fichier
reel ni capture reseau.
"""
import os
import sys

import pytest

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(BACKEND_DIR)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import importlib

md = importlib.import_module("scripts.make_dataset_v0")
pkg = importlib.import_module("scripts.package_kaggle")


def _rows_meta(n, session="20261128_diag_attaque_02", label="syn_flood", start_add=0.0):
    """n lignes 79 colonnes + meta alignees positionnellement."""
    rows = [[float(i)] + [0.0] * 77 + [label] for i in range(n)]
    meta = [[session, 100.0 + start_add + i, label] for i in range(n)]
    return rows, meta


# ------------------------------------------------------------------ make_dataset_v0


class TestLabelToBin:
    def test_normal_est_0(self):
        assert md.label_to_bin("normal") == 0

    def test_attaque_est_1(self):
        assert md.label_to_bin("syn_flood") == 1
        assert md.label_to_bin("nmap_syn_scan") == 1


class TestCapDataset:
    def test_normal_garde_entier(self):
        rows = [[0.0] * 78 + ["normal"] for _ in range(50)]
        meta = [["s", 1.0, "normal"] for _ in range(50)]
        capped_rows, capped_meta, kept = md.cap_dataset(rows, meta, cap=3)
        assert len(capped_rows) == 50
        assert kept == list(range(50))

    def test_plafond_1000_par_label_attaque_ordre_chronologique(self):
        rows, meta = _rows_meta(1200)
        capped_rows, capped_meta, kept = md.cap_dataset(rows, meta, cap=1000)
        assert len(kept) == 1000
        # Les premiers dans l'ordre chronologique de l'intervalle :
        # ici start_time croissant = position croissante -> les 1000 premiers.
        assert kept == list(range(1000))
        # L'ordre des positions est conserve (pas de re-tri aleatoire).
        assert kept == sorted(kept)

    def test_deux_labels_chacun_plafonne_separement(self):
        # 1500 syn_flood (start 100..599) + 1500 udp_flood (start 1000..1499).
        syn_rows, syn_meta = _rows_meta(1500, label="syn_flood")
        udp_rows, udp_meta = _rows_meta(1500, label="udp_flood", start_add=1000.0)
        rows = syn_rows + udp_rows
        meta = syn_meta + udp_meta
        capped_rows, capped_meta, kept = md.cap_dataset(rows, meta, cap=1000)
        by_label = {}
        for pos in kept:
            by_label.setdefault(meta[pos][2], 0)
            by_label[meta[pos][2]] += 1
        assert by_label == {"syn_flood": 1000, "udp_flood": 1000}

    def test_ordre_de_sortie_preserve_global(self):
        rows, meta = _rows_meta(1200)
        _, _, kept = md.cap_dataset(rows, meta, cap=1000)
        assert kept == sorted(kept)


# ------------------------------------------------------------------ package_kaggle


class TestPlanSplits:
    def _meta(self, n, session="s", label="syn_flood", t0=100.0):
        return [[session, t0 + i, label] for i in range(n)]

    def test_coupe_temporelle_70_30(self):
        meta = self._meta(10)
        plan = pkg.plan_splits(meta)
        # 10 flux : round(0.3*10)=3 en test -> les 3 derniers en start_time.
        assert plan == ["train"] * 7 + ["test"] * 3

    def test_groupe_normal_par_session(self):
        meta = [[s, 10.0 + i, "normal"] for s, i in
                [("a", 0), ("a", 1), ("a", 2), ("b", 0), ("b", 1), ("b", 2)]]
        plan = pkg.plan_splits(meta)
        # chaque session normale : round(0.3*3)=1 en test (le plus tardif).
        assert plan.count("test") == 2

    def test_groupe_d_attaque_par_session_plus_label(self):
        meta = [[s, i, l] for s, l in [("a", "x"), ("a", "y"), ("b", "x")]
                for i in range(10)]
        plan = pkg.plan_splits(meta)
        # 3 groupes de 10 -> 3 * 3 = 9 en test.
        assert plan.count("test") == 9

    def test_un_seul_flux_toujours_train(self):
        plan = pkg.plan_splits(self._meta(1))
        assert plan == ["train"]

    def test_deux_flux_70_30(self):
        plan = pkg.plan_splits(self._meta(2))
        assert plan == ["train", "test"]  # floor(0.3*2)=0 -> attendus :


class TestVerifySplits:
    def _rows(self, n, label="syn_flood"):
        return [[0.0] * 78 + [label] for _ in range(n)]

    def test_aucun_flux_dans_train_et_test(self):
        rows, plan = self._rows(10), ["train"] * 7 + ["test"] * 3
        exc = pkg.verify_splits(rows, plan)
        assert exc == []

    def test_labels_test_sous_ensemble_train(self):
        rows, plan = self._rows(10, "syn_flood"), ["train"] * 7 + ["test"] * 3
        assert pkg.verify_splits(rows, plan) == []

    def test_exception_si_label_absent_du_train(self):
        rows = [[0.0] * 78 + ["syn_flood"]] + [[0.0] * 78 + ["udp_flood"]]
        plan = ["train", "test"]  # udp_flood uniquement en test
        exc = pkg.verify_splits(rows, plan)
        assert "udp_flood" in exc


# ------------------------------------------------------------------ determinisme


class TestDeterminism:
    def test_cap_dataset_est_purement_deterministe(self):
        rows, meta = _rows_meta(1200)
        a = md.cap_dataset(rows, meta, cap=1000)
        b = md.cap_dataset(rows, meta, cap=1000)
        assert a == b
