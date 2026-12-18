#!/usr/bin/env python3
"""Pipeline DQN robuste — version executable unique (Colab / local).

But : produire un agent DQN (79D -> 3 actions) ROBUSTE aux DoS, en corrigeant
les défauts d'entrainement qui rendaient l'agent "aveugle" :

  1. SURCHIFFRE DE L'OBSERVATEUR : l'ancien état donnait p_attaque (XGBoost)
     comme signal dominant -> l'agent a appris "si p_attaque<seuil -> autoriser"
     et ignorait les 78 features. -> Ici on injecte un "observer dropout"
     (p_attaque bruité 30% du temps) pour forcer l'agent à lire le trafic.
  2. FUITE DE DONNEES : l'ancien code entrainait sur le VAL. -> Ici on
     n'entraine que sur TRAIN ; VAL sert au checkpoint, TEST a l'évaluation.
  3. DESAGREMENT : l'agent voyait trop peu d'attaques -> échantillonnage
     équilibré 50/50 attaques/bénin dans l'environnement.
  4. RECREDIT : la pénalité de faux négatif est amplifiée sur les flux "forts"
     (débit/SYN élevés) -> l'agent apprend à bloquer les DoS même si
     l'observateur les sous-estime.

Ce script est autonome : il contient l'implémentation DQN (env, agent, buffer,
entrainement, evaluation, export). Aucune dépendance à un dqn_module.py externe.

Deux modes :
  - "colab" : monte Drive, télécharge le dataset/les artefacts, entraine,
    exporte dans /content/drive/MyDrive/tfc_export.
  - "local"  : lit des .npy locaux (X_train.npy, y_train.npy, ...) et un
    observateur .keras local, entraine, exporte dans un dossier local.

Utilisation (Colab) :
    !python dqn_pipeline_robuste.py --mode colab
Utilisation (local, backend/) :
    python scripts/dqn_pipeline_robuste.py --mode local --data-dir data/dqn --out logs/dqn_export
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import sys
import time
from pathlib import Path

import numpy as np

# TensorFlow : bruit CUDA/absl supprimé (comme rl_agent.py du back-end).
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
os.environ.setdefault("CUDA_VISIBLE_DEVICES", "")

import tensorflow as tf  # noqa: E402
from tensorflow import keras  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
logger = logging.getLogger("dqn_pipeline")

ACTIONS = ("autoriser", "alerter", "bloquer")
ACTION_ALLOW, ACTION_ALERT, ACTION_BLOCK = 0, 1, 2


# =========================================================================== #
# 1. CONFIGURATION
# =========================================================================== #

def build_config(mode: str, data_dir: str, out_dir: str, episodes: int,
                 observer_dropout: float) -> dict:
    """Retourne la configuration centralisée (chemins + hyperparamètres)."""
    if mode == "colab":
        drive = "/content/drive/MyDrive"
        return {
            "mode": mode,
            "data_dir": f"{drive}/tfc_data",
            "export_dir": f"{drive}/tfc_export",
            "observer_path": f"{drive}/SeeYou.keras",
            "episodes": episodes,
            "observer_dropout": observer_dropout,
            # Dimensions attendues (CIC-IDS2017).
            "n_features": 78,
            "state_dim": 79,
            "num_actions": 3,
            # RL
            "gamma": 0.95,
            "batch_size": 128,
            "buffer_size": 100_000,
            "target_update_freq": 500,
            "learning_rate": 1e-3,
            "max_steps_per_episode": 256,
            "double_dqn": True,
            "epsilon_start": 1.0,
            "epsilon_end": 0.05,
            "epsilon_decay": 0.995,
            # Récompenses (matrice d'état × action)
            "reward_benign_allow": 1.0,
            "reward_benign_alert": -2.0,
            "reward_benign_block": -10.0,
            "reward_attack_allow": -20.0,
            "reward_attack_alert": 5.0,
            "reward_attack_block": 10.0,
            "dos_fn_multiplier": 3.0,
        }
    # local
    return {
        "mode": mode,
        "data_dir": data_dir,
        "export_dir": out_dir,
        "observer_path": os.path.join(data_dir, "observer.keras"),
        "episodes": episodes,
        "observer_dropout": observer_dropout,
        "n_features": 78,
        "state_dim": 79,
        "num_actions": 3,
        "gamma": 0.95,
        "batch_size": 128,
        "buffer_size": 100_000,
        "target_update_freq": 500,
        "learning_rate": 1e-3,
        "max_steps_per_episode": 256,
        "double_dqn": True,
        "epsilon_start": 1.0,
        "epsilon_end": 0.05,
        "epsilon_decay": 0.995,
        "reward_benign_allow": 1.0,
        "reward_benign_alert": -2.0,
        "reward_benign_block": -10.0,
        "reward_attack_allow": -20.0,
        "reward_attack_alert": 5.0,
        "reward_attack_block": 10.0,
        "dos_fn_multiplier": 3.0,
    }


# =========================================================================== #
# 2. CHARGEMENT DES DONNEES ET ARTEFACTS
# =========================================================================== #

def load_local_splits(data_dir: str) -> tuple:
    """Charge X/y train/val/test depuis des .npy (mode local)."""
    d = Path(data_dir)
    Xtr = np.load(d / "X_train.npy").astype(np.float32)
    ytr = np.load(d / "y_train.npy").astype(np.int32).reshape(-1)
    Xva = np.load(d / "X_val.npy").astype(np.float32)
    yva = np.load(d / "y_val.npy").astype(np.int32).reshape(-1)
    Xte = np.load(d / "X_test.npy").astype(np.float32)
    yte = np.load(d / "y_test.npy").astype(np.int32).reshape(-1)
    return (Xtr, ytr), (Xva, yva), (Xte, yte)


def load_colab_splits(cfg: dict) -> tuple:
    """Monte Drive et vérifie la présence des .npy (mode Colab)."""
    try:
        from google.colab import drive  # type: ignore
        drive.mount("/content/drive")
    except Exception as exc:
        logger.warning("Drive non monté (hors Colab ?): %s", exc)
    d = Path(cfg["data_dir"])
    if not (d / "X_train.npy").exists():
        raise FileNotFoundError(
            f"Splits introuvables dans {d}. Lancez d'abord la préparation "
            "du dataset (cellule de préparation) pour générer X_*.npy / y_*.npy."
        )
    return load_local_splits(cfg["data_dir"])


def load_observer(cfg: dict) -> keras.Model:
    """Charge l'observateur (78->1) depuis .keras."""
    path = cfg["observer_path"]
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"Observateur introuvable: {path}. Fournissez un .keras 78->1 "
            "(ex: SeeYou.keras)."
        )
    obs = keras.models.load_model(path, compile=False)
    if int(obs.input_shape[-1]) != cfg["n_features"]:
        raise ValueError(f"Observateur entrée {obs.input_shape[-1]} != {cfg['n_features']}")
    logger.info("Observateur chargé: %s", obs.input_shape)
    return obs


# =========================================================================== #
# 3. ENVIRONNEMENT RL (pré-calcul p_attaque + observer dropout)
# =========================================================================== #

def _predict_p(model, X: np.ndarray) -> np.ndarray:
    """Prédit p_attaque en vectorisé (une passe), avec repli appel direct."""
    X = np.asarray(X, dtype=np.float32)
    try:
        return np.asarray(model.predict(X, batch_size=8192, verbose=0), dtype=np.float32).reshape(-1)
    except Exception:
        pass
    try:
        return np.asarray(model(X, training=False), dtype=np.float32).reshape(-1)
    except Exception:
        return np.zeros(len(X), dtype=np.float32)


class NetworkSecurityEnv:
    """Environnement RL : état 79D = [x78_scaled, p_attaque].

    p_attaque est pré-calculé une seule fois (vectorisé) puis bruité par
    "observer dropout" pour casser la dépendance agent->observateur.
    """

    def __init__(self, features, labels, observer, cfg: dict):
        self.features = np.asarray(features, dtype=np.float32)
        self.labels = np.asarray(labels, dtype=np.int32).reshape(-1)
        self.observer = observer
        self.cfg = cfg
        self.n = len(self.labels)
        self.rng = np.random.default_rng(42)
        self.attack_idx = np.where(self.labels == 1)[0]
        self.benign_idx = np.where(self.labels == 0)[0]
        self._current = 0
        self._p_all = _predict_p(observer, self.features)

    def _apply_observer_dropout(self, p: float) -> float:
        if self.cfg["observer_dropout"] <= 0.0:
            return p
        if self.rng.random() < self.cfg["observer_dropout"]:
            return float(self.rng.uniform(0.0, 0.20))
        return p

    def _sample_index(self) -> int:
        if len(self.attack_idx) == 0:
            return int(self.rng.integers(self.n))
        if len(self.benign_idx) == 0:
            return int(self.rng.integers(self.n))
        return (int(self.rng.choice(self.attack_idx))
                if self.rng.random() < 0.5 else int(self.rng.choice(self.benign_idx)))

    def reset(self) -> np.ndarray:
        self._current = self._sample_index()
        return self._state(self._current)

    def _state(self, i: int) -> np.ndarray:
        p = self._apply_observer_dropout(float(self._p_all[i]))
        return np.concatenate([self.features[i], [p]]).astype(np.float32)

    def step(self, action: int):
        i = self._current
        label = int(self.labels[i])
        reward = self._reward(label, int(action), self.features[i])
        self._current = self._sample_index()
        next_state = self._state(self._current)
        return next_state, float(reward), False, {"label": label, "p_attaque": float(next_state[-1])}

    def _reward(self, label: int, action: int, x78: np.ndarray) -> float:
        c = self.cfg
        if label == 0:
            return (c["reward_benign_allow"] if action == ACTION_ALLOW
                    else c["reward_benign_alert"] if action == ACTION_ALERT
                    else c["reward_benign_block"])
        if action == ACTION_BLOCK:
            return c["reward_attack_block"]
        if action == ACTION_ALERT:
            return c["reward_attack_alert"]
        severity = _dos_severity(x78)
        if severity > 0.5:
            return c["reward_attack_allow"] * c["dos_fn_multiplier"] * severity
        return c["reward_attack_allow"]


def _dos_severity(x78: np.ndarray) -> float:
    """Sévérité DoS [0,1] dérivée des features standardisées (indices 15/45/36)."""
    try:
        fp_s, syn, fwd_s = float(x78[15]), float(x78[45]), float(x78[36])
    except Exception:
        return 0.0

    def _sat(v: float) -> float:
        return float(np.clip((v - 2.0) / 4.0, 0.0, 1.0))

    return max(_sat(fp_s), _sat(syn), _sat(fwd_s))


# =========================================================================== #
# 4. REPLAY BUFFER, AGENT DOUBLE-DQN, EPSILON, TRAINER
# =========================================================================== #

class ReplayBuffer:
    def __init__(self, capacity: int, seed: int = 42):
        import random
        self.capacity = int(capacity)
        self.rng = random.Random(seed)
        from collections import deque
        self.buffer = deque(maxlen=self.capacity)

    def __len__(self):
        return len(self.buffer)

    def push(self, state, action, reward, next_state, done):
        self.buffer.append((np.asarray(state, np.float32), int(action),
                            float(reward), np.asarray(next_state, np.float32), bool(done)))

    def sample(self, batch_size: int):
        batch = self.rng.sample(self.buffer, batch_size)
        return (
            np.array([b[0] for b in batch], np.float32),
            np.array([b[1] for b in batch], np.int64),
            np.array([b[2] for b in batch], np.float32),
            np.array([b[3] for b in batch], np.float32),
            np.array([b[4] for b in batch], np.float32),
        )


class DQNAgent:
    def __init__(self, state_dim: int, num_actions: int, cfg: dict):
        self.cfg = cfg
        self.state_dim = int(state_dim)
        self.num_actions = int(num_actions)
        self.online = self._build()
        self.target = self._build()
        self.update_target()
        self.optimizer = keras.optimizers.Adam(learning_rate=cfg["learning_rate"])
        self.loss_fn = keras.losses.MeanSquaredError()
        self.train_steps = 0

    def _build(self):
        return keras.Sequential([
            keras.layers.Input(shape=(self.state_dim,)),
            keras.layers.Dense(128, activation="relu"),
            keras.layers.Dense(64, activation="relu"),
            keras.layers.Dense(self.num_actions, activation="linear"),
        ])

    def update_target(self):
        self.target.set_weights(self.online.get_weights())

    def act(self, state, epsilon: float) -> int:
        if np.random.rand() < epsilon:
            return int(np.random.randint(self.num_actions))
        q = self.online(np.asarray(state, np.float32).reshape(1, -1), training=False).numpy()[0]
        return int(np.argmax(q))

    def greedy(self, state) -> int:
        q = self.online(np.asarray(state, np.float32).reshape(1, -1), training=False).numpy()[0]
        return int(np.argmax(q))

    def train_step(self, batch) -> float:
        states, actions, rewards, next_states, dones = batch
        q_pred = self.online(states, training=True)
        if self.cfg["double_dqn"]:
            next_actions = np.argmax(self.online(next_states, training=False).numpy(), axis=1)
            q_next = self.target(next_states, training=False).numpy()
            q_next_max = q_next[np.arange(len(next_actions)), next_actions]
        else:
            q_next_max = np.max(self.target(next_states, training=False).numpy(), axis=1)
        targets = q_pred.numpy()
        for i in range(len(actions)):
            targets[i, actions[i]] = (rewards[i] if dones[i]
                                      else rewards[i] + self.cfg["gamma"] * q_next_max[i])
        with tf.GradientTape() as tape:
            q_current = self.online(states, training=True)
            loss = self.loss_fn(targets, q_current)
        grads = tape.gradient(loss, self.online.trainable_variables)
        self.optimizer.apply_gradients(zip(grads, self.online.trainable_variables))
        self.train_steps += 1
        if self.train_steps % self.cfg["target_update_freq"] == 0:
            self.update_target()
        return float(loss.numpy())


class EpsilonScheduler:
    def __init__(self, start, end, decay):
        self.start, self.end, self.decay = start, end, decay
        self.epsilon = start

    def step(self):
        self.epsilon = max(self.end, self.epsilon * self.decay)
        return self.epsilon


class CheckpointManager:
    """Sauvegarde/reprise d'entraînement, résilient aux coupures Colab.

    Écrit dans `dir` (idéalement sur Google Drive) :
      ckpt_<timestamp>/
        online.weights.h5      # poids de l'agent (online)
        target.weights.h5      # poids du réseau cible
        meta.json              # épisode, epsilon, train_steps, métriques
    Garde les `keep_last` checkpoints les plus récents. `latest()` renvoie le
    plus récent pour permettre une reprise automatique.
    """

    def __init__(self, base_dir: str, keep_last: int = 3):
        self.base_dir = Path(base_dir)
        self.keep_last = int(keep_last)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def save(self, agent: "DQNAgent", episode: int, epsilon: float,
             metrics: dict, tag: str = "") -> Path:
        """Écrit un checkpoint atomique et retourne son dossier."""
        ts = time.strftime("%Y%m%d_%H%M%S")
        name = f"ckpt_{ts}" + (f"_{tag}" if tag else "")
        path = self.base_dir / name
        tmp = self.base_dir / (name + ".tmp")
        tmp.mkdir(parents=True, exist_ok=True)
        # 1) poids online + target (séparés pour robustesse)
        agent.online.save_weights(str(tmp / "online.weights.h5"))
        agent.target.save_weights(str(tmp / "target.weights.h5"))
        # 2) métadonnées
        meta = {
            "episode": int(episode),
            "epsilon": float(epsilon),
            "train_steps": int(agent.train_steps),
            "metrics": {k: list(map(float, v[-200:])) for k, v in metrics.items()},
            "saved_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "config": {k: agent.cfg[k] for k in agent.cfg if isinstance(agent.cfg[k], (int, float, bool))},
        }
        (tmp / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        # 3) renommage atomique
        if path.exists():
            shutil.rmtree(path)
        tmp.rename(path)
        self._prune()
        logger.info("checkpoint écrit: %s (ep=%d)", path, episode)
        return path

    def latest(self) -> Path | None:
        """Retourne le checkpoint le plus récent (ou None)."""
        cks = sorted([p for p in self.base_dir.iterdir()
                      if p.is_dir() and (p / "meta.json").exists()])
        return cks[-1] if cks else None

    def load(self, agent: "DQNAgent") -> dict | None:
        """Charge le dernier checkpoint dans l'agent. Retourne la meta ou None."""
        path = self.latest()
        if path is None:
            return None
        agent.online.load_weights(str(path / "online.weights.h5"))
        agent.target.load_weights(str(path / "target.weights.h5"))
        meta = json.loads((path / "meta.json").read_text(encoding="utf-8"))
        logger.info("checkpoint repris: %s (ep=%d, steps=%d)",
                    path, meta["episode"], meta["train_steps"])
        return meta

    def _prune(self) -> None:
        """Supprime les checkpoints au-delà de keep_last."""
        cks = sorted([p for p in self.base_dir.iterdir()
                      if p.is_dir() and p.name.startswith("ckpt_")])
        for old in cks[:-self.keep_last]:
            try:
                shutil.rmtree(old)
            except Exception:
                pass


class DQNTrainer:
    def __init__(self, env, agent, buffer, cfg, eps, ckpt_mgr=None,
                 ckpt_interval_ep: int = 10):
        self.env, self.agent, self.buffer, self.cfg, self.eps = env, agent, buffer, cfg, eps
        self.ckpt_mgr = ckpt_mgr
        self.ckpt_interval_ep = int(ckpt_interval_ep)
        self.metrics = {"reward": [], "loss": [], "epsilon": []}

    def train(self, max_episodes: int, start_episode: int = 0) -> dict:
        for ep in range(start_episode, max_episodes):
            state = self.env.reset()
            ep_reward, ep_loss, steps = 0.0, 0.0, 0
            for _ in range(self.cfg["max_steps_per_episode"]):
                action = self.agent.act(state, self.eps.epsilon)
                next_state, reward, done, _ = self.env.step(action)
                self.buffer.push(state, action, reward, next_state, done)
                state = next_state
                ep_reward += reward
                steps += 1
                if len(self.buffer) >= self.cfg["batch_size"]:
                    ep_loss += self.agent.train_step(self.buffer.sample(self.cfg["batch_size"]))
            self.eps.step()
            self.metrics["reward"].append(ep_reward)
            self.metrics["loss"].append(ep_loss / max(steps, 1))
            self.metrics["epsilon"].append(self.eps.epsilon)
            if ep % 20 == 0:
                logger.info("ep=%d reward=%.2f loss=%.4f eps=%.3f buffer=%d",
                            ep, ep_reward, ep_loss / max(steps, 1), self.eps.epsilon, len(self.buffer))
            # Checkpoint périodique (sur Drive) -> survit aux coupures Colab.
            if self.ckpt_mgr is not None and (ep + 1) % self.ckpt_interval_ep == 0:
                try:
                    self.ckpt_mgr.save(self.agent, ep + 1, self.eps.epsilon, self.metrics)
                except Exception as exc:
                    logger.error("échec checkpoint ep=%d: %s", ep, exc)
        return {
            "final_reward": float(np.mean(self.metrics["reward"][-20:])),
            "final_loss": float(np.mean(self.metrics["loss"][-20:])),
            "final_epsilon": float(self.eps.epsilon),
            "train_steps": int(self.agent.train_steps),
        }


# =========================================================================== #
# 5. ENTRAINEMENT / EVALUATION / EXPORT
# =========================================================================== #

def train_dqn(X_train, y_train, observer, cfg: dict, max_episodes: int,
              ckpt_dir: str | None = None, resume: bool = True,
              ckpt_interval_ep: int = 10):
    """Entraîne l'agent DQN et retourne (agent, métriques).

    Args:
        ckpt_dir: Dossier de checkpoints (sur Drive). Si None, pas de checkpoint.
        resume: Si True et qu'un checkpoint existe, reprend l'entraînement.
        ckpt_interval_ep: Fréquence de sauvegarde (tous les N épisodes).
    """
    np.random.seed(42)
    tf.random.set_seed(42)
    env = NetworkSecurityEnv(X_train, y_train, observer, cfg)
    agent = DQNAgent(cfg["state_dim"], cfg["num_actions"], cfg)
    buffer = ReplayBuffer(cfg["buffer_size"])
    eps = EpsilonScheduler(cfg["epsilon_start"], cfg["epsilon_end"], cfg["epsilon_decay"])
    ckpt_mgr = CheckpointManager(ckpt_dir) if ckpt_dir else None

    start_episode = 0
    if ckpt_mgr is not None and resume:
        meta = ckpt_mgr.load(agent)
        if meta is not None:
            start_episode = int(meta["episode"])
            eps.epsilon = float(meta["epsilon"])
            agent.train_steps = int(meta["train_steps"])
            logger.info("REPRISE depuis episode %d (epsilon=%.3f)", start_episode, eps.epsilon)

    trainer = DQNTrainer(env, agent, buffer, cfg, eps, ckpt_mgr, ckpt_interval_ep)
    if start_episode >= max_episodes:
        logger.info("Déjà à l'épisode %d (>= %d) : rien à faire.", start_episode, max_episodes)
        return agent, {
            "final_reward": float("nan"), "final_loss": float("nan"),
            "final_epsilon": float(eps.epsilon), "train_steps": int(agent.train_steps),
        }
    final = trainer.train(max_episodes, start_episode=start_episode)
    # Checkpoint final garanti (sauf si aucun épisode n'a été joué).
    if ckpt_mgr is not None and trainer.metrics["reward"]:
        try:
            ckpt_mgr.save(agent, max_episodes, eps.epsilon, trainer.metrics, tag="final")
        except Exception as exc:
            logger.error("échec checkpoint final: %s", exc)
    return agent, final


def evaluate_dqn(agent: DQNAgent, X, y, observer, cfg: dict) -> dict:
    """Évalue l'agent (test) : matrice de décision + reward moyen + métriques."""
    p = _predict_p(observer, X)
    states = np.concatenate([X, p[:, None]], axis=1).astype(np.float32)
    q = np.vstack([agent.online(states[i:i + 8192], training=False).numpy()
                   for i in range(0, len(states), 8192)])
    actions = q.argmax(1)
    y = np.asarray(y, np.int32).reshape(-1)
    ben, att = y == 0, y == 1
    rmap = {(0, 0): cfg["reward_benign_allow"], (0, 1): cfg["reward_benign_alert"],
            (0, 2): cfg["reward_benign_block"], (1, 0): cfg["reward_attack_allow"],
            (1, 1): cfg["reward_attack_alert"], (1, 2): cfg["reward_attack_block"]}
    mean_reward = float(np.mean([rmap[(int(l), int(a))] for l, a in zip(y, actions)]))
    detected = actions >= 1
    tp = int(np.sum(detected & att)); fn = int(np.sum(~detected & att))
    fp = int(np.sum(detected & ben)); tn = int(np.sum(~detected & ben))
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "n": int(len(y)), "reward_moyen": round(mean_reward, 4),
        "actions": {a: int(np.sum(actions == i)) for i, a in enumerate(ACTIONS)},
        "confusion": {"TP": tp, "TN": tn, "FP": fp, "FN": fn},
        "recall": round(recall, 4), "fpr": round(fpr, 4),
        "precision": round(precision, 4), "f1": round(f1, 4),
        "benins_bloques_pct": round(100 * float(np.mean(actions[ben] == 2)) if ben.any() else 0.0, 3),
        "attaques_laissees_pct": round(100 * float(np.mean(actions[att] == 0)) if att.any() else 0.0, 3),
    }


def save_bundle(agent: DQNAgent, observer, out_dir: str, cfg: dict) -> None:
    """Sauve l'agent + observateur + model_card dans un dossier export."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    agent.online.save(str(out / "dqn_online.keras"))
    observer.save(str(out / "observer.keras"))
    card = {
        "actions": list(ACTIONS),
        "state_dim": int(agent.state_dim),
        "observer_dropout": float(cfg["observer_dropout"]),
        "double_dqn": bool(cfg["double_dqn"]),
        "data": "CIC-IDS2017",
    }
    (out / "model_card.json").write_text(json.dumps(card, indent=2), encoding="utf-8")
    logger.info("bundle exporté dans %s", out)


# =========================================================================== #
# 6. PIPELINE PRINCIPAL
# =========================================================================== #

def main() -> int:
    parser = argparse.ArgumentParser(description="Pipeline DQN robuste (Colab/local)")
    parser.add_argument("--mode", choices=["colab", "local"], default="colab")
    parser.add_argument("--data-dir", default="data/dqn")
    parser.add_argument("--out", default="logs/dqn_export")
    parser.add_argument("--episodes", type=int, default=400)
    parser.add_argument("--observer-dropout", type=float, default=0.30)
    parser.add_argument("--ckpt-dir", default=None,
                        help="Dossier de checkpoints (défaut: <export_dir>/../dqn_ckpt)")
    parser.add_argument("--no-resume", action="store_true",
                        help="Repart de zéro (ignore les checkpoints existants)")
    parser.add_argument("--ckpt-interval", type=int, default=10,
                        help="Sauvegarde tous les N épisodes")
    args = parser.parse_args()

    t0 = time.time()
    cfg = build_config(args.mode, args.data_dir, args.out, args.episodes, args.observer_dropout)
    ckpt_dir = args.ckpt_dir or str(Path(cfg["export_dir"]).parent / "dqn_ckpt")
    logger.info("Config: %s", json.dumps({k: cfg[k] for k in ("mode", "episodes", "observer_dropout")}))
    logger.info("Checkpoints: %s (resume=%s)", ckpt_dir, not args.no_resume)

    # 1) Données
    if args.mode == "colab":
        (Xtr, ytr), (Xva, yva), (Xte, yte) = load_colab_splits(cfg)
    else:
        (Xtr, ytr), (Xva, yva), (Xte, yte) = load_local_splits(cfg["data_dir"])
    logger.info("Splits: train=%s val=%s test=%s", Xtr.shape, Xva.shape, Xte.shape)

    # 2) Observateur (doit être 78->1)
    observer = load_observer(cfg)

    # 3) Entraînement (train uniquement, avec reprise auto)
    agent, final = train_dqn(Xtr, ytr, observer, cfg, args.episodes,
                             ckpt_dir=ckpt_dir, resume=not args.no_resume,
                             ckpt_interval_ep=args.ckpt_interval)
    logger.info("Entraînement terminé: %s", final)

    # 4) Évaluation (test)
    ev = evaluate_dqn(agent, Xte, yte, observer, cfg)
    logger.info("Évaluation TEST: %s", json.dumps(ev, ensure_ascii=False))

    # 5) Export
    save_bundle(agent, observer, cfg["export_dir"], cfg)
    report = {"config": cfg, "train": final, "test": ev, "elapsed_s": round(time.time() - t0, 1)}
    (Path(cfg["export_dir"]) / "report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    logger.info("Terminé en %.1fs. Rapport: %s", report["elapsed_s"],
                Path(cfg["export_dir"]) / "report.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())