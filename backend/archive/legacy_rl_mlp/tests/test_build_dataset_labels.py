"""
Tests de labellisation pour scripts/build_dataset.py.

Journaux synthetiques (tmp_path) et fonctions pures : aucun pcap reel, aucune
capture reseau. Le script lit ml_model/models/feature_columns.json en chemin
relatif a l'import, d'ou le chdir(backend) avant import.
"""
import csv
import logging
import os
import subprocess
import sys

import pytest

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(BACKEND_DIR)  # le script resout feature_columns.json en chemin relatif
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import importlib

build_dataset = importlib.import_module("scripts.build_dataset")

logger = logging.getLogger("build_dataset")


def _write_journal(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        for row in rows:
            f.write(",".join(row) + "\n")


# ------------------------------------------------------------------ find_label_for_timestamp


class TestFindLabelForTimestamp:
    def test_flow_dans_un_intervalle_retourne_nom_attaque(self):
        ranges = [(100.0, 200.0, "nmap_syn_scan")]
        assert build_dataset.find_label_for_timestamp(150.0, ranges, False) == "nmap_syn_scan"

    def test_flux_hors_intervalle_avec_journal_retourne_none(self):
        ranges = [(100.0, 200.0, "nmap_syn_scan")]
        assert build_dataset.find_label_for_timestamp(50.0, ranges, False) is None
        assert build_dataset.find_label_for_timestamp(250.0, ranges, False) is None

    def test_aucun_journal_dossier_normal_retourne_normal(self):
        assert build_dataset.find_label_for_timestamp(123.0, [], False) == "normal"

    def test_aucun_journal_dossier_attaque_retourne_none(self):
        # Un dossier d'attaque sans journal ne doit PAS produire "normal".
        assert build_dataset.find_label_for_timestamp(123.0, [], True) is None


# ------------------------------------------------------------------ garde-fou dossier d'attaque


class TestAttackFolderGuard:
    def test_dossier_attaque_sans_journal_leve_erreur(self, tmp_path):
        folder = tmp_path / "20261128_diag_attaque_02"
        folder.mkdir()  # ni journal.csv, ni pcap
        fa = build_dataset.FlowAggregator(inactive_timeout_seconds=5.0, max_duration_seconds=120.0)
        with pytest.raises(RuntimeError, match="attaque"):
            build_dataset.process_session(str(folder), fa)

    def test_dossier_attaque_journal_vide_leve_erreur(self, tmp_path):
        folder = tmp_path / "diag_attaque_xxx"
        folder.mkdir()
        _write_journal(folder / "journal.csv", [])
        fa = build_dataset.FlowAggregator(inactive_timeout_seconds=5.0, max_duration_seconds=120.0)
        with pytest.raises(RuntimeError, match="attaque"):
            build_dataset.process_session(str(folder), fa)

    def test_dossier_non_attaque_sans_journal_n_leve_pas(self, tmp_path):
        # Nom sans "attaque" + pas de journal : aucun RuntimeError, simplement aucun flux.
        folder = tmp_path / "20261128_diag_ping"
        folder.mkdir()
        fa = build_dataset.FlowAggregator(inactive_timeout_seconds=5.0, max_duration_seconds=120.0)
        rows, meta, stats = build_dataset.process_session(str(folder), fa)
        assert rows == [] and meta == []

    def test_nom_majuscules_ATTAQUE_detecte(self, tmp_path):
        folder = tmp_path / "20261128_DIAG_ATTAQUE_01"
        folder.mkdir()
        assert build_dataset._is_attack_folder(str(folder)) is True


# ------------------------------------------------------------------ load_journal_labels


class TestLoadJournalLabels:
    def test_deux_lancements_meme_nom_deux_intervalles_distincts(self, tmp_path):
        journal = tmp_path / "journal.csv"
        _write_journal(journal, [
            ["2026-11-28T08:57:33.551Z", "nmap_syn_scan", "start"],
            ["2026-11-28T09:00:33.551Z", "nmap_syn_scan", "end"],
            ["2026-11-28T09:10:00.000Z", "nmap_syn_scan", "start"],
            ["2026-11-28T09:15:00.000Z", "nmap_syn_scan", "end"],
        ])
        ranges = build_dataset.load_journal_labels(str(journal))
        assert len(ranges) == 2
        names = sorted(r[2] for r in ranges)
        assert names == ["nmap_syn_scan", "nmap_syn_scan"]
        # Les deux intervalles sont bien distincts (l'un apres l'autre).
        sorted_ranges = sorted(ranges, key=lambda r: r[0])
        assert sorted_ranges[0][2] == "nmap_syn_scan"
        assert sorted_ranges[0][1] <= sorted_ranges[1][0]

    def test_paire_incompletee_start_sans_end_ignoree_avec_warning(self, tmp_path, caplog):
        journal = tmp_path / "journal.csv"
        _write_journal(journal, [
            ["2026-11-28T08:57:33.551Z", "udp_flood", "start"],
            ["2026-11-28T09:00:00.000Z", "udp_flood", "end"],  # appari
            ["2026-11-28T09:05:00.000Z", "icmp_flood", "start"],  # jamais ferme
        ])
        with caplog.at_level(logging.WARNING, logger="build_dataset"):
            ranges = build_dataset.load_journal_labels(str(journal))
        assert [r[2] for r in ranges] == ["udp_flood"]
        assert any("incomplete" in m and "icmp_flood" in m for m in caplog.messages)

    def test_end_sans_start_ignoree_avec_warning(self, tmp_path, caplog):
        journal = tmp_path / "journal.csv"
        _write_journal(journal, [
            ["2026-11-28T09:00:00.000Z", "syn_flood", "end"],
        ])
        with caplog.at_level(logging.WARNING, logger="build_dataset"):
            ranges = build_dataset.load_journal_labels(str(journal))
        assert ranges == []
        assert any("sans 'start'" in m for m in caplog.messages)

    def test_chevauchement_signale_en_erreur(self, tmp_path, caplog):
        journal = tmp_path / "journal.csv"
        _write_journal(journal, [
            ["2026-11-28T08:00:00.000Z", "nmap_syn_scan", "start"],
            ["2026-11-28T09:00:00.000Z", "nmap_syn_scan", "end"],
            ["2026-11-28T08:30:00.000Z", "syn_flood", "start"],
            ["2026-11-28T09:30:00.000Z", "syn_flood", "end"],
        ])
        with caplog.at_level(logging.ERROR, logger="build_dataset"):
            ranges = build_dataset.load_journal_labels(str(journal))
        assert len(ranges) == 2  # conservees quand meme
        assert any("chevauchement" in m for m in caplog.messages)

    def test_journal_absent_retourne_liste_vide(self, tmp_path):
        assert build_dataset.load_journal_labels(str(tmp_path / "inexistant.csv")) == []


# ------------------------------------------------------------------ parsing UTC du suffixe Z


EXPECTED_EPOCH = 1795856253.551  # 2026-11-28T08:57:33.551Z en UTC


def _assert_epoch_in_subprocess(tz):
    """Relance le parsing dans un sous-processus avec TZ force : le resultat
    doit etre identique quel que soit le fuseau de la machine."""
    code = (
        "from scripts.build_dataset import _parse_iso_to_epoch\n"
        f"v = _parse_iso_to_epoch('2026-11-28T08:57:33.551Z')\n"
        f"assert abs(v - {EXPECTED_EPOCH}) < 1e-6, v\n"
    )
    env = dict(os.environ, TZ=tz)
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=BACKEND_DIR,
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"TZ={tz} : {proc.stderr}"


def test_parse_z_utc_independant_tz_africa_lubumbashi():
    _assert_epoch_in_subprocess("Africa/Lubumbashi")  # UTC+2 en hiver


def test_parse_z_utc_independant_tz_utc():
    _assert_epoch_in_subprocess("UTC")


def test_parse_z_in_process():
    v = build_dataset._parse_iso_to_epoch("2026-11-28T08:57:33.551Z")
    assert abs(v - EXPECTED_EPOCH) < 1e-6


# ------------------------------------------------------------------ garde-fou CSV vide (main)


def test_main_refuse_csv_vide(tmp_path, monkeypatch):
    """Aucun flux valide (sessions inexistantes) -> pas de fichier, exit(1)."""
    out = tmp_path / "dataset.csv"
    argv = ["build_dataset.py", "--sessions", str(tmp_path / "aucune_session"),
            "--out", str(out)]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit):
        build_dataset.main()
    assert not out.exists()


# ------------------------------------------------------------------ porte moteur sans repli silencieux


def _new_aggregator():
    return build_dataset.FlowAggregator(
        inactive_timeout_seconds=5.0, max_duration_seconds=120.0
    )


class TestEngineGate:
    def test_cicflowmeter_absent_sys_exit_1(self, monkeypatch):
        """Pas de repli pure Python : moteur absent -> SystemExit(1)."""
        fa = _new_aggregator()
        monkeypatch.setattr(build_dataset, "_detect_cicflowmeter", lambda: (False, None))
        with pytest.raises(SystemExit) as exc:
            build_dataset.require_engine(fa)
        assert exc.value.code == 1

    def test_cicflowmeter_present_retourne_moteur(self, monkeypatch):
        """Moteur present : on recupere son nom et sa version (ecrits au log + info.txt)."""
        fa = _new_aggregator()
        monkeypatch.setattr(build_dataset, "_detect_cicflowmeter", lambda: (True, "0.5.0"))
        info = build_dataset.require_engine(fa)
        assert info["available"] is True
        assert info["version"] == "0.5.0"
        assert info["engine"] == "cicflowmeter"

    def test_detect_cicflowmeter_detecte_la_bibliotheque(self):
        """Environnement venv (cicflowmeter==0.5.0 installe) : detecte present."""
        available, version = build_dataset._detect_cicflowmeter()
        assert available is True
        assert version
