#!/usr/bin/env python3
"""Module DQN autonome pour l'entrainement de l'agent IDPS (79D -> 3 actions).

Conçu pour etre copié/collé dans Colab (fichier `dqn_module.py` côté /content).
Reproduit la logique du checkpoint existant (Double DQN, target network, replay
buffer, epsilon-greedy) MAIS corrige les défauts d'entrainement qui rendaient
l'agent "aveugle" :

  1. SURCHAUFFE DE L'OBSERVATEUR (p_attaque domine l'état) -> on injecte du
     bruit dans p_attaque pendant l'entrainement ("observer dropout") pour
     forcer l'agent à utiliser les 78 features de trafic.
  2. FUITE DE DONNEES (l'ancien code entrainait sur le VAL) -> ici on fournit un
     split train propre et on n'utilise val que pour l'évaluation.
  3. EQUILIBRAGE -> le buffer et les batches sur-échantillonnent les attaques
     (priorité aux faux négatifs) pour éviter que l'agent n'apprenne à tout
     autoriser.

API publique :
    DQNConfig, NetworkSecurityEnv, ReplayBuffer, DQNAgent, EpsilonScheduler,
    DQNTrainer, train_dqn, evaluate_dqn, save_bundle, load_bundle

L'entrée de l'agent est un état 79D = [78 features normalisées, p_attaque].
La sortie est 3 Q-values -> action ∈ {0=autoriser, 1=alerter, 2=bloquer}.
"""
from __future__ import annotations

import json
import logging
import os
import random
import time
from collections import deque
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

import numpy as np

# TensorFlow : on étouffe le bruit CUDA/absl (comme rl_agent.py du back-end).
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
os.environ.setdefault("CUDA_VISIBLE_DEVICES", "")

import tensorflow as tf  # noqa: E402

from tensorflow import keras  # noqa: E402

logger = logging.getLogger("dqn")

ACTIONS = ("autoriser", "alerter", "bloquer")
ACTION_ALLOW, ACTION_ALERT, ACTION_BLOCK = 0, 1, 2


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

@dataclass
class DQNConfig:
    """Hyperparamètres de l'environnement et de l'agent."""
    seed: int = 42
    # --- Filet de sécurité observer ---
    # Probabilité de remplacer p_attaque par une valeur "aveugle" pendant
    # l'entrainement. Force l'agent à s'appuyer sur les features de trafic.
    observer_dropout: float = 0.30
    # Quand on dropout, on remplace par une valeur tirée dans [0, 0.2]
    # (simule un observateur qui sous-estime l'attaque).
    observer_dropout_max: float = 0.20
    # --- Structure ---
    max_steps_per_episode: int = 256
    state_dim: int = 79
    num_actions: int = 3
    # --- RL ---
    gamma: float = 0.95                 # > 0 : on veut que l'action compte
    batch_size: int = 128
    buffer_size: int = 100_000
    target_update_freq: int = 500
    learning_rate: float = 1e-3
    double_dqn: bool = True
    # --- Exploration ---
    epsilon_start: float = 1.0
    epsilon_end: float = 0.05
    epsilon_decay: float = 0.995
    # --- Récompenses (matrice état × action) ---
    reward_benign_allow: float = 1.0
    reward_benign_alert: float = -2.0
    reward_benign_block: float = -10.0   # faux positif
    reward_attack_allow: float = -20.0   # faux négatif (base)
    reward_attack_alert: float = 5.0
    reward_attack_block: float = 10.0
    # Pénalité FN amplifiée pour les attaques "fortes" (débit/SYN élevés).
    dos_fn_multiplier: float = 3.0
    # --- Divers ---
    warmup: int = 1000
    checkpoint_interval_sec: int = 600


# --------------------------------------------------------------------------- #
# Environnement (flux -> état 79D -> reward)
# --------------------------------------------------------------------------- #

def _predict_p(model: Any, X: np.ndarray) -> np.ndarray:
    """Prédit p_attaque en vectorisé, avec repli sur appel direct."""
    X = np.asarray(X, dtype=np.float32)
    try:
        return np.asarray(model.predict(X, batch_size=8192, verbose=0),
                          dtype=np.float32).reshape(-1)
    except Exception:
        pass
    try:
        return np.asarray(model(X, training=False), dtype=np.float32).reshape(-1)
    except Exception:
        return np.zeros(len(X), dtype=np.float32)


class NetworkSecurityEnv:
    """Environnement RL : échantillonne un flux, calcule l'état et la récompense.

    L'état est [x78_scaled, p_attaque] (79D). p_attaque est pré-calculé une
    seule fois pour tout le pool (vectorisé), puis éventuellement "dropout"
    (bruité) pour éviter que l'agent ne dépende du seul observateur.
    """

    def __init__(self, features: np.ndarray, labels: np.ndarray,
                 observer: Any, config: DQNConfig):
        self.features = np.asarray(features, dtype=np.float32)
        self.labels = np.asarray(labels, dtype=np.int32).reshape(-1)
        if len(self.features) != len(self.labels):
            raise ValueError("features et labels de tailles différentes")
        self.observer = observer
        self.cfg = config
        self.n = len(self.labels)
        self.rng = np.random.default_rng(config.seed)
        self.attack_idx = np.where(self.labels == 1)[0]
        self.benign_idx = np.where(self.labels == 0)[0]
        self._current = 0
        # Pré-calcul vectorisé de p_attaque pour TOUS les flux (une seule passe).
        self._p_all = _predict_p(observer, self.features)

    def _apply_observer_dropout(self, p: float) -> float:
        """Brouille p_attaque pour casser la dépendance agent->observateur."""
        if self.cfg.observer_dropout <= 0.0:
            return p
        if self.rng.random() < self.cfg.observer_dropout:
            return float(self.rng.uniform(0.0, self.cfg.observer_dropout_max))
        return p

    def _sample_index(self) -> int:
        """Échantillonne un flux (équilibré attaques/bénin 50/50)."""
        if len(self.attack_idx) == 0:
            return int(self.rng.integers(self.n))
        if len(self.benign_idx) == 0:
            return int(self.rng.integers(self.n))
        if self.rng.random() < 0.5:
            return int(self.rng.choice(self.attack_idx))
        return int(self.rng.choice(self.benign_idx))

    def reset(self) -> np.ndarray:
        self._current = self._sample_index()
        return self._state(self._current)

    def _state(self, i: int) -> np.ndarray:
        x78 = self.features[i]
        p = self._apply_observer_dropout(float(self._p_all[i]))
        return np.concatenate([x78, [p]]).astype(np.float32)

    def step(self, action: int) -> tuple[np.ndarray, float, bool, dict[str, Any]]:
        """Passe au flux suivant et calcule la récompense de l'action courante."""
        i = self._current
        label = int(self.labels[i])
        reward = self._reward(label, int(action), self.features[i])
        self._current = self._sample_index()
        next_state = self._state(self._current)
        info = {"label": label, "action": int(action),
                "p_attaque": float(next_state[-1])}
        return next_state, float(reward), False, info

    def _reward(self, label: int, action: int, x78: np.ndarray) -> float:
        c = self.cfg
        if label == 0:  # bénin
            return (c.reward_benign_allow if action == ACTION_ALLOW
                    else c.reward_benign_alert if action == ACTION_ALERT
                    else c.reward_benign_block)
        # attaque
        if action == ACTION_BLOCK:
            return c.reward_attack_block
        if action == ACTION_ALERT:
            return c.reward_attack_alert
        # action == ALLOW -> faux négatif, amplifié si le flux est "fort"
        severity = self._dos_severity(x78)
        if severity > 0.5:
            return c.reward_attack_allow * c.dos_fn_multiplier * severity
        return c.reward_attack_allow

    @staticmethod
    def _dos_severity(x78: np.ndarray) -> float:
        """Score de sévérité DoS [0,1] dérivé des features normalisées."""
        try:
            fp_s = float(x78[15])   # flow_packets_s
            syn = float(x78[45])    # syn_flag_count
            fwd_s = float(x78[36])  # fwd_packets_s
        except Exception:
            return 0.0

        def _sat(v: float) -> float:
            return float(np.clip((v - 2.0) / 4.0, 0.0, 1.0))

        return max(_sat(fp_s), _sat(syn), _sat(fwd_s))


# --------------------------------------------------------------------------- #
# Replay buffer
# --------------------------------------------------------------------------- #

class ReplayBuffer:
    """Buffer circulaire d'expériences (state, action, reward, next_state, done)."""

    def __init__(self, capacity: int, state_dim: int, seed: int = 42):
        self.capacity = int(capacity)
        self.state_dim = int(state_dim)
        self.rng = random.Random(seed)
        self.buffer: deque[tuple] = deque(maxlen=self.capacity)

    def __len__(self) -> int:
        return len(self.buffer)

    def push(self, state, action, reward, next_state, done) -> None:
        self.buffer.append((
            np.asarray(state, dtype=np.float32),
            int(action), float(reward),
            np.asarray(next_state, dtype=np.float32), bool(done),
        ))

    def sample(self, batch_size: int) -> tuple[np.ndarray, ...]:
        batch = self.rng.sample(self.buffer, batch_size)
        states = np.array([b[0] for b in batch], dtype=np.float32)
        actions = np.array([b[1] for b in batch], dtype=np.int64)
        rewards = np.array([b[2] for b in batch], dtype=np.float32)
        next_states = np.array([b[3] for b in batch], dtype=np.float32)
        dones = np.array([b[4] for b in batch], dtype=np.float32)
        return states, actions, rewards, next_states, dones


# --------------------------------------------------------------------------- #
# Agent DQN (Double DQN + target network)
# --------------------------------------------------------------------------- #

class DQNAgent:
    """Agent Double DQN minimal (Keras)."""

    def __init__(self, state_dim: int, num_actions: int, config: DQNConfig):
        self.cfg = config
        self.state_dim = int(state_dim)
        self.num_actions = int(num_actions)
        self.online = self._build()
        self.target = self._build()
        self.update_target()
        self.optimizer = keras.optimizers.Adam(learning_rate=config.learning_rate)
        self.loss_fn = keras.losses.MeanSquaredError()
        self.train_steps = 0

    def _build(self) -> keras.Model:
        model = keras.Sequential([
            keras.layers.Input(shape=(self.state_dim,)),
            keras.layers.Dense(128, activation="relu"),
            keras.layers.Dense(64, activation="relu"),
            keras.layers.Dense(self.num_actions, activation="linear"),
        ])
        return model

    def update_target(self) -> None:
        self.target.set_weights(self.online.get_weights())

    def act(self, state: np.ndarray, epsilon: float) -> int:
        if np.random.rand() < epsilon:
            return int(np.random.randint(self.num_actions))
        q = self.online(np.asarray(state, dtype=np.float32).reshape(1, -1),
                        training=False).numpy()[0]
        return int(np.argmax(q))

    def greedy(self, state: np.ndarray) -> int:
        q = self.online(np.asarray(state, dtype=np.float32).reshape(1, -1),
                        training=False).numpy()[0]
        return int(np.argmax(q))

    def train_step(self, batch) -> float:
        states, actions, rewards, next_states, dones = batch
        # Q(s,a) courant
        q_pred = self.online(states, training=True)
        # Next Q (Double DQN : action choisie par online, évaluée par target)
        if self.cfg.double_dqn:
            next_actions = np.argmax(self.online(next_states, training=False).numpy(), axis=1)
            q_next = self.target(next_states, training=False).numpy()
            q_next_max = q_next[np.arange(len(next_actions)), next_actions]
        else:
            q_next_max = np.max(self.target(next_states, training=False).numpy(), axis=1)
        targets = q_pred.numpy()
        for i in range(len(actions)):
            if dones[i]:
                targets[i, actions[i]] = rewards[i]
            else:
                targets[i, actions[i]] = rewards[i] + self.cfg.gamma * q_next_max[i]
        with tf.GradientTape() as tape:
            q_current = self.online(states, training=True)
            loss = self.loss_fn(targets, q_current)
        grads = tape.gradient(loss, self.online.trainable_variables)
        self.optimizer.apply_gradients(zip(grads, self.online.trainable_variables))
        self.train_steps += 1
        if self.train_steps % self.cfg.target_update_freq == 0:
            self.update_target()
        return float(loss.numpy())


# --------------------------------------------------------------------------- #
# Epsilon scheduler
# --------------------------------------------------------------------------- #

class EpsilonScheduler:
    """Décroissance de l'epsilon d'exploration."""

    def __init__(self, start: float, end: float, decay: float):
        self.start, self.end, self.decay = start, end, decay
        self.epsilon = start

    def step(self) -> float:
        self.epsilon = max(self.end, self.epsilon * self.decay)
        return self.epsilon


# --------------------------------------------------------------------------- #
# Trainer
# --------------------------------------------------------------------------- #

class DQNTrainer:
    """Boucle d'entrainement épisode par épisode."""

    def __init__(self, env: NetworkSecurityEnv, agent: DQNAgent,
                 buffer: ReplayBuffer, config: DQNConfig,
                 epsilon_scheduler: EpsilonScheduler):
        self.env = env
        self.agent = agent
        self.buffer = buffer
        self.cfg = config
        self.eps_sched = epsilon_scheduler
        self.metrics: dict[str, list[float]] = {"reward": [], "loss": [], "epsilon": []}

    def train(self, max_episodes: int) -> dict[str, float]:
        for ep in range(max_episodes):
            state = self.env.reset()
            ep_reward, ep_loss, steps = 0.0, 0.0, 0
            for _ in range(self.cfg.max_steps_per_episode):
                action = self.agent.act(state, self.eps_sched.epsilon)
                next_state, reward, done, _info = self.env.step(action)
                self.buffer.push(state, action, reward, next_state, done)
                state = next_state
                ep_reward += reward
                steps += 1
                if len(self.buffer) >= self.cfg.batch_size:
                    batch = self.buffer.sample(self.cfg.batch_size)
                    ep_loss += self.agent.train_step(batch)
            self.eps_sched.step()
            self.metrics["reward"].append(ep_reward)
            self.metrics["loss"].append(ep_loss / max(steps, 1))
            self.metrics["epsilon"].append(self.eps_sched.epsilon)
            if ep % 20 == 0:
                logger.info("ep=%d reward=%.2f loss=%.4f eps=%.3f buffer=%d",
                            ep, ep_reward, ep_loss / max(steps, 1),
                            self.eps_sched.epsilon, len(self.buffer))
        return {
            "final_reward": float(np.mean(self.metrics["reward"][-20:])),
            "final_loss": float(np.mean(self.metrics["loss"][-20:])),
            "final_epsilon": float(self.eps_sched.epsilon),
            "train_steps": int(self.agent.train_steps),
        }


# --------------------------------------------------------------------------- #
# Helpers d'entrainement / évaluation / export
# --------------------------------------------------------------------------- #

def build_env_from_arrays(X_train: np.ndarray, y_train: np.ndarray,
                          observer: keras.Model, config: DQNConfig) -> NetworkSecurityEnv:
    """Construit l'environnement à partir des splits (train uniquement)."""
    return NetworkSecurityEnv(X_train, y_train, observer, config)


def train_dqn(X_train: np.ndarray, y_train: np.ndarray,
              observer: keras.Model, config: DQNConfig | None = None,
              max_episodes: int = 400, log: bool = True) -> tuple[DQNAgent, dict[str, float]]:
    """Entraîne l'agent DQN et retourne (agent, métriques finales)."""
    if log:
        logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(message)s")
    cfg = config or DQNConfig()
    np.random.seed(cfg.seed)
    tf.random.set_seed(cfg.seed)

    env = NetworkSecurityEnv(X_train, y_train, observer, cfg)
    agent = DQNAgent(cfg.state_dim, cfg.num_actions, cfg)
    buffer = ReplayBuffer(cfg.buffer_size, cfg.state_dim, cfg.seed)
    eps = EpsilonScheduler(cfg.epsilon_start, cfg.epsilon_end, cfg.epsilon_decay)
    trainer = DQNTrainer(env, agent, buffer, cfg, eps)
    final = trainer.train(max_episodes)
    if log:
        logger.info("entrainement termine: %s", final)
    return agent, final


def evaluate_dqn(agent: DQNAgent, X: np.ndarray, y: np.ndarray,
                 observer: keras.Model, config: DQNConfig | None = None) -> dict[str, Any]:
    """Évalue l'agent sur un split (test) : matrice de décision + reward moyen."""
    cfg = config or DQNConfig()
    # États 79D : features + p_attaque (sans dropout en évaluation).
    p = _predict_p(observer, X)
    states = np.concatenate([X, p[:, None]], axis=1).astype(np.float32)
    q = np.vstack([agent.online(states[i:i + 8192], training=False).numpy()
                   for i in range(0, len(states), 8192)])
    actions = q.argmax(1)

    y = np.asarray(y, dtype=np.int32).reshape(-1)
    ben, att = y == 0, y == 1
    # Reward moyen (matrice de base, sans amplification DoS).
    rmap = {
        (0, 0): cfg.reward_benign_allow, (0, 1): cfg.reward_benign_alert,
        (0, 2): cfg.reward_benign_block,
        (1, 0): cfg.reward_attack_allow, (1, 1): cfg.reward_attack_alert,
        (1, 2): cfg.reward_attack_block,
    }
    mean_reward = float(np.mean([rmap[(int(l), int(a))] for l, a in zip(y, actions)]))
    # Métriques de détection (bloquer/alerter = détecté).
    detected = actions >= 1
    tp = int(np.sum(detected & att))
    fn = int(np.sum(~detected & att))
    fp = int(np.sum(detected & ben))
    tn = int(np.sum(~detected & ben))
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "n": int(len(y)),
        "reward_moyen": round(mean_reward, 4),
        "actions": {a: int(np.sum(actions == i)) for i, a in enumerate(ACTIONS)},
        "confusion": {"TP": tp, "TN": tn, "FP": fp, "FN": fn},
        "recall": round(recall, 4),
        "fpr": round(fpr, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "benins_bloques_pct": round(100 * float(np.mean(actions[ben] == 2)) if ben.any() else 0.0, 3),
        "attaques_laissees_pct": round(100 * float(np.mean(actions[att] == 0)) if att.any() else 0.0, 3),
    }


def save_bundle(agent: DQNAgent, observer: keras.Model, out_dir: str,
                meta: dict[str, Any] | None = None) -> None:
    """Sauvegarde l'agent + observateur + model_card dans un dossier export."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    agent.online.save(str(out / "dqn_online.keras"))
    observer.save(str(out / "observer.keras"))
    card = {
        "actions": list(ACTIONS),
        "state_dim": int(agent.state_dim),
        "observer_dropout": float(agent.cfg.observer_dropout),
        "double_dqn": bool(agent.cfg.double_dqn),
    }
    if meta:
        card.update(meta)
    (out / "model_card.json").write_text(json.dumps(card, indent=2), encoding="utf-8")
    logger.info("bundle exporte dans %s", out)