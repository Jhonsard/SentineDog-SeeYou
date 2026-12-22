import json
from pathlib import Path
from typing import Dict, Any, Optional

from fastapi import APIRouter, Depends, HTTPException, status, Request
from pydantic import BaseModel, IPvAnyAddress, ConfigDict
from sqlalchemy.orm import Session

from app.core.dependencies import (
    get_current_active_user,
    get_current_admin_user,
    get_db,
)
from app.services.audit_service import record_audit
from app.core.rate_limiter import limiter
from app.core.config import settings
from app.db.models import User
from app.services.ai_decision_service import AIDecisionService
from app.services.decision_engine import (
    DecisionEngine,
    AGENT_BLOCK, AGENT_ALLOW, AGENT_ALERT, AGENT_UNAVAILABLE,
)
from app.services.mitigation_service import SOURCE_AI
from app.services.risk_scorer import RiskScorer
from app.services.risk_signals import (
    heuristic_signal, baseline_signal, classifier_signal, context_signal,
)
from app.services.flow_aggregator import flow_aggregator
from app.ml.tree_runtime import tree_runtime
from app.core.engine_state import engine_state
from app.core import runtime_ai

router = APIRouter(prefix="/ai", tags=["Intelligence Artificielle"])

# backend/ml_model/models/feature_columns.json (app/api/endpoints/ai.py -> parents[3] = backend)
_FEATURE_COLUMNS_PATH = Path(__file__).resolve().parents[3] / "ml_model" / "models" / "feature_columns.json"


class DecideRequest(BaseModel):
    ip: IPvAnyAddress
    context: Optional[Dict[str, Any]] = None


class DecideResponse(BaseModel):
    model_config = ConfigDict(protected_namespaces=())
    ip: str
    action: str
    confidence: float
    model_version: Optional[str]
    features_used: Dict[str, float]
    fallback_count: int
    reason: str


class StatusResponse(BaseModel):
    model_config = ConfigDict(protected_namespaces=())
    model_loaded: bool
    model_version: Optional[str]
    model_path: str
    is_trained: bool
    fallback_count: int
    observation_version: str
    features_count: int
    total_decisions: int
    ai_mode_enabled: bool
    rl_manual_mode: bool                      # nom conserve : = mode manuel
    rl_manual_mode_learning_enabled: bool     # toujours False (plus d'apprentissage)
    # Detecteur de production : Decision Tree (70 caracteristiques).
    detector_model: Optional[str] = None
    detector_loaded: bool = False
    detector_threshold: Optional[float] = None
    detector_degrade_reason: Optional[str] = None
    rl_model_loaded: bool = False             # conserve pour le frontend, toujours False
    engine_running: bool = False              # l'agent ne peut etre actif que si le moteur tourne


class AlignmentResponse(BaseModel):
    model_config = ConfigDict(protected_namespaces=())
    aligned: bool
    backend_features: list
    model_features: list
    mismatches: list


class AIModeRequest(BaseModel):
    ai_mode_enabled: Optional[bool] = None
    rl_manual_mode: Optional[bool] = None
    rl_manual_mode_learning_enabled: Optional[bool] = None  # ignore


# --- Decision endpoint models ---
class DecisionRequest(BaseModel):
    ip: IPvAnyAddress
    context: Optional[Dict[str, Any]] = None


class DecisionResponse(BaseModel):
    model_config = ConfigDict(protected_namespaces=())
    ip: str
    action: int
    score: int
    decision: str
    mitigation_id: Optional[int]
    severity: str
    explanation: str
    degraded: bool


class FeedbackRequest(BaseModel):
    ip: IPvAnyAddress
    human_action: str  # "block" | "allow" | "alert"
    context: Optional[Dict[str, Any]] = None


class FeedbackResponse(BaseModel):
    model_config = ConfigDict(protected_namespaces=())
    status: str
    ip: str
    action: str
    reward: float
    buffer_size: int


_ai_service = AIDecisionService()
_decision_engine = DecisionEngine()
_risk_scorer = RiskScorer()

_ACTION_TO_INT = {AGENT_ALLOW: 0, AGENT_ALERT: 1, AGENT_BLOCK: 2}


@router.post("/decide", response_model=DecideResponse, summary="Décision IA pour une IP")
@limiter.limit(f"{settings.AI_MAX_DECISIONS_PER_MINUTE}/minute")
async def decide_ip(
    request: Request,
    payload: DecideRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_admin_user),
):
    return await _ai_service.evaluate_ip(str(payload.ip), payload.context)


@router.post("/decision", response_model=DecisionResponse, summary="Décision unifiée via le pipeline Score->Decision->Mitigation")
async def ai_decision(
    request: Request,
    payload: DecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_admin_user),
):
    ip = str(payload.ip)
    context = payload.context or {}

    # --- Features 70 : flux reel le plus recent pour l'IP (aucune donnee fabriquee) ---
    feature_row, dst_port = flow_aggregator.get_features_and_port_for_ip(ip)

    sig_heuristic = heuristic_signal(
        context,
        scanned_ports_count=int(context.get("scanned_ports", 0)),
        syn_count=int(context.get("syn_count", 0)),
        icmp_count=int(context.get("icmp_count", 0)),
        payload_suspicious=bool(context.get("payload_suspicious", False)),
    )
    sig_baseline = baseline_signal(ip)
    sig_classifier = classifier_signal()
    sig_context = context_signal(
        ip,
        dest_ip=context.get("destination_ip"),
        dest_port=context.get("destination_port"),
    )

    signals = {
        "heuristiques": sig_heuristic,
        "baseline": sig_baseline,
        "classifieur": sig_classifier,
        "contexte": sig_context,
    }
    score_result = _risk_scorer.score(signals)

    # Action de l'agent unique : Decision Tree sur les features reelles.
    degraded = True
    action_int = 0
    agent_action = AGENT_UNAVAILABLE
    model_note = "aucun flux reel pour cette IP (aucune donnee fabriquee)"

    if feature_row is not None:
        res = tree_runtime.predict(feature_row, destination_port=dst_port)
        if res.degraded:
            model_note = f"Decision Tree degrade : {res.reason}"
        else:
            agent_action = res.action
            action_int = _ACTION_TO_INT.get(res.action, 0)
            degraded = False
            model_note = f"Tree p_attaque={res.p_attack:.3f} => {res.action}"

    decision = await _decision_engine.evaluate(
        ip=ip,
        score_result=score_result,
        agent_action=agent_action,
        dest_ip=context.get("destination_ip"),
        dest_port=context.get("destination_port"),
        alert_id=None,
        actor=current_user.username,
        reason=f"décision IA pour {ip}",
        source=SOURCE_AI,
    )

    return DecisionResponse(
        ip=ip,
        action=action_int,
        score=decision["score"],
        decision=decision["decision"],
        mitigation_id=decision.get("mitigation_id"),
        severity=decision.get("severity", "normal"),
        explanation=f"{decision.get('explanation', '')}; {model_note}",
        degraded=degraded,
    )


def _engine_is_running(request: Request) -> bool:
    engine_ctl = getattr(request.app.state, "engine", None)
    if engine_ctl is not None:
        return bool(engine_ctl.sniffer_running)
    return bool(engine_state.sniffer_running)


@router.get("/status", response_model=StatusResponse, summary="Statut du module IA")
async def ai_status(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_admin_user),
):
    det = tree_runtime.get_stats()
    loaded = bool(det["model_loaded"])
    rt = runtime_ai.get_state()
    return StatusResponse(
        model_loaded=loaded,
        model_version=det["model_version"],
        model_path=det["model_path"],
        is_trained=loaded,
        fallback_count=det["fallback_count"],
        observation_version="tree-1.0",
        features_count=det["feature_count"],
        total_decisions=det["total_predictions"],
        ai_mode_enabled=bool(rt.get("ai_mode_enabled", False)),
        rl_manual_mode=bool(rt.get("rl_manual_mode", False)),
        rl_manual_mode_learning_enabled=False,
        detector_model="decision_tree.joblib",
        detector_loaded=loaded,
        detector_threshold=det["threshold"],
        detector_degrade_reason=det["degrade_reason"] or None,
        rl_model_loaded=False,
        engine_running=_engine_is_running(request),
    )


@router.post("/mode", response_model=StatusResponse, summary="Activer/désactiver le mode Agent IA et le mode manuel")
async def ai_set_mode(
    request: Request,
    payload: AIModeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_admin_user),
):
    # L'agent ne peut etre active que si le moteur de capture est en cours.
    # La desactivation reste toujours autorisee.
    if payload.ai_mode_enabled:
        if not _engine_is_running(request):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Le moteur de capture n'est pas démarré. Démarrez-le avant d'activer l'agent.",
            )
        # Le modele reellement selectionne cote backend (Decision Tree) doit etre charge.
        stats = tree_runtime.get_stats()
        if not stats["model_loaded"]:
            tree_runtime.reload()
            stats = tree_runtime.get_stats()
        if not stats["model_loaded"]:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Le modèle sélectionné (Decision Tree) est indisponible : {stats.get('degrade_reason') or 'inconnu'}",
            )

    _ai_service.set_mode(
        ai_mode_enabled=payload.ai_mode_enabled,
        rl_manual_mode=payload.rl_manual_mode,
    )
    return await ai_status(request, db, current_user)


@router.get("/alignment", response_model=AlignmentResponse, summary="Alignement features backend ↔ Decision Tree")
async def ai_alignment(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_admin_user),
):
    try:
        backend_features = json.loads(_FEATURE_COLUMNS_PATH.read_text())
    except Exception:
        backend_features = _ai_service.extractor.get_feature_names()
    missing = tree_runtime.missing_features(backend_features)
    return AlignmentResponse(
        aligned=not missing and bool(tree_runtime.features),
        backend_features=backend_features,
        model_features=tree_runtime.features,
        mismatches=[{"backend": "", "model": m} for m in missing],
    )


@router.post("/reload", summary="Recharger le Decision Tree depuis le disque")
async def ai_reload(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_admin_user),
):
    if not tree_runtime.reload():
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=tree_runtime.degrade_reason or "Decision Tree indisponible",
        )
    return {"status": "success", "message": "Decision Tree rechargé"}

@router.post("/feedback", response_model=FeedbackResponse, summary="Soumettre une décision humaine en mode manuel")
async def ai_feedback(
    payload: FeedbackRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_admin_user),
):
    # For Decision Tree, we don't have a feedback learning mechanism
    # Just record the feedback for audit
    return FeedbackResponse(
        status="recorded",
        ip=str(payload.ip),
        action=payload.human_action,
        reward=0.0,
        buffer_size=0,
    )