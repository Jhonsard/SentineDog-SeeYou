# Fiche Transmission Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement all 25 features (F01-F25) from FICHE_DE_TRANSMISSION_F01-F25.md checklist, starting with P0 priorities, on a dedicated git branch.

**Architecture:** FastAPI backend with SQLAlchemy ORM, JWT authentication, bcrypt password hashing, Scapy for packet capture, asyncio-based architecture, iptables firewall rules management, Decision Tree ML model (48 features) vs CICFlowMeter 78 features, Risk scoring aggregation (5 signal types weighted), Mitigation service for block/cancel IP rules, WebSocket real-time alert broadcasting, Two main.py entry points (app/main.py vs root main.py) with divergent route sets.

**Tech Stack:** Python 3.11, FastAPI, SQLAlchemy 2.0, Pydantic v2, Scapy, iptables, joblib/scikit-learn, Alembic migrations, JWT, bcrypt, websockets, smtplib.

**Spec:** FICHE_DE_TRANSMISSION_F01-F25.md — 25 features to implement across network security monitoring, ML inference, and mitigation services.

**Review Focus:**
1. 78→48 feature alignment: FlowAggregator uses 78 features (CICFlowMeter), TreeRuntime/DecisionTree uses 48 features — must align
2. DQN model source files deleted (dqn_runtime.py, rl_inference.py) — need replacement with Tree model
3. Two main.py files (app/main.py and root main.py) with different route sets — need consolidation
4. F24 report CSV/PDF endpoints: models exist but HTTP routes missing
5. Feature column mismatches across extractor, aggregator, and runtime modules

---
## Task Breakdown by Priority

### P0: Critical — Must implement before anything else

### Task 1: Create git branch and set up environment
**Files:** 
- Create branch: `git checkout -b fiche-transmission-impl`
- Verify branch is clean

**Check:** `git branch` shows new branch, `git status` shows no uncommitted changes

### Task 2: Align FlowAggregator features 78→48 (F10)
**Files to modify:**
- `app/services/flow_aggregator.py` — adjust feature extraction to produce 48 features instead of 78
- `app/ml/tree_runtime.py` — verify it accepts 48 features
- `app/ml/features.json` — ensure column mapping is consistent

**Interfaces:**
- Consumes: raw network flow data from sniffer
- Produces: 48-feature vector for ML model

**Steps:**
- [ ] Step 1: Examine current FlowAggregator feature extraction (78 features)
- [ ] Step 2: Modify to output exactly 48 features matching TreeRuntime expectations
- [ ] Step 3: Update features.json column mappings if needed
- [ ] Step 4: Verify TreeRuntime accepts the 48 features
- [ ] Step 5: Run tests to confirm alignment

### Task 3: Replace DQN with Tree model (F13)
**Files to modify:**
- `app/ml/tree_runtime.py` — ensure DecisionTree model loads and works
- Remove/clean up deleted DQN runtime files references
- `app/ml/mlp_runtime.py` — if still referenced

**Interfaces:**
- Consumes: 48-feature vector from FlowAggregator
- Produces: ML prediction (intrusion type, risk score)

**Steps:**
- [ ] Step 1: Verify tree_runtime.py DecisionTree model loads correctly
- [ ] Step 2: Verify it accepts 48-feature input matching FlowAggregator output
- [ ] Step 3: Clean up any DQN/rl_inference references
- [ ] Step 4: Run ML inference tests

### Task 4: Consolidate main.py route sets (F?)
**Files to modify:**
- `app/main.py` — routes for /app entry point
- `main.py` (root) — routes for root entry point
- Need to understand divergence and consolidate or document

**Interfaces:**
- Both entry points must work without conflicts
- Route sets may serve different purposes

**Steps:**
- [ ] Step 1: Read both main.py files and identify divergent routes
- [ ] Step 2: Decide: consolidate into one, or document separate purposes
- [ ] Step 3: Implement the decision, ensuring no route conflicts
- [ ] Step 4: Test both entry points work

### Task 5: Implement F24 report CSV/PDF endpoints (F24)
**Files to modify:**
- `app/api/endpoints/ai.py` — add report generation endpoints
- May need new file or functions for CSV/PDF report generation

**Interfaces:**
- Consumes: alert data, flow data, risk signals
- Produces: CSV download, PDF report

**Steps:**
- [ ] Step 1: Examine existing report models (if any)
- [ ] Step 2: Add HTTP endpoints for CSV and PDF report generation
- [ ] Step 3: Implement report generation functions
- [ ] Step 4: Test endpoints return correct formats

---

### P1: Important — Should implement after P0

### Task 6: Feature column consistency across all modules
**Files to modify:**
- `app/services/risk_signals.py` — feature column definitions
- `app/services/mitigation_service.py` — risk signal usage
- `app/services/ai_decision_service.py` — decision logic

**Interfaces:**
- All modules must agree on feature column names and order

**Steps:**
- [ ] Step 1: Audit feature column definitions across all services
- [ ] Step 2: Ensure consistent ordering and naming
- [ ] Step 3: Fix any mismatches found
- [ ] Step 4: Run integration tests

### Task 7: WebSocket alert broadcasting
**Files to modify:**
- `app/websocket_manager.py` — if not already implemented
- `app/services/alert_manager.py` — alert broadcasting

**Interfaces:**
- Consumes: detected alerts, risk scores
- Produces: real-time WebSocket messages to connected clients

**Steps:**
- [ ] Step 1: Verify WebSocket manager is implemented
- [ ] Step 2: Implement alert broadcasting on new alerts
- [ ] Step 3: Test WebSocket alerts fire correctly

### Task 8: Email service with SMTP fallback
**Files to modify:**
- `app/services/email_service.py` — SMTP and fallback logic
- Verify configuration in config.py

**Interfaces:**
- Consumes: alert data, recipient addresses
- Produces: sent emails (or logged fallback)

**Steps:**
- [ ] Step 1: Examine email_service.py implementation
- [ ] Step 2: Test SMTP sending works
- [ ] Step 3: Test fallback when SMTP fails
- [ ] Step 4: Verify config has correct SMTP settings

---

### P2: Nice-to-have — Implement if time permits

### Task 9: Firewall rule management via iptables
**Files to modify:**
- `app/engine/firewall.py` — iptables rule management
- `app/services/mitigation_service.py` — integrate firewall rules

**Interfaces:**
- Consumes: IP addresses to block/cancel
- Produces: iptables rules applied/removed

**Steps:**
- [ ] Step 1: Examine firewall.py implementation
- [ ] Step 2: Test iptables rule application
- [ ] Step 3: Integrate with mitigation_service

### Task 10: Engine state management (sniffer/processor/agent modes)
**Files to modify:**
- `app/engine/engine_state.py` — state management
- `app/engine/sniffer.py` — packet capture state
- `app/engine/processor.py` — processing state

**Interfaces:**
- State machine managing: sniffer mode, processor mode, agent mode

**Steps:**
- [ ] Step 1: Verify engine_state.py state machine
- [ ] Step 2: Test mode transitions
- [ ] Step 3: Ensure sniffer/processor/agent coordination

### Task 11: MCP server implementation
**Files to modify:**
- `app/mcp/tools.py` — MCP tool endpoints
- Verify MCP protocol handling

**Interfaces:**
- Model Context Protocol server for external integrations

**Steps:**
- [ ] Step 1: Examine mcp/tools.py
- [ ] Step 2: Test MCP endpoints work
- [ ] Step 3: Ensure protocol compliance

---
## Execution Workflow

For each task:
1. **Write the failing test** (if test doesn't exist yet)
2. **Run test to verify it fails**
3. **Implement the minimal code to make the test pass**
4. **Run test to verify it passes**
5. **Commit changes**

**Branch strategy:**
- `git checkout -b fiche-transmission-impl main`
- Work on this branch only
- Do not merge until all P0 tasks complete
- Ask before deleting any files or arbitrating divergences

**Stop and ask before:**
- Deleting files/data
- Arbitrating divergences between main.py versions
- Retraining ML models
- Changing authentication flow

**If file missing:** Ask by path, do not invent.

---
## Checklist Summary (from verification)

**25 features F01-F25 analyzed:**
- 21 PRESENT — already implemented
- 3 PARTIAL — need work (feature alignment, DQN→Tree, report endpoints)
- 1 DIVERGENT — main.py route conflict
- 4 NON_VÉRIFIABLE — could not verify status
- 0 ABSENT — nothing completely missing

**P0 priorities identified:**
1. Feature alignment 78→48 (F10)
2. DQN→Tree replacement (F13)  
3. main.py consolidation (F?)
)
4. F24 report endpoints
5. Feature column consistency

---