# -*- coding: utf-8 -*-
"""Registro UNICO dos CASOS DE USO (experimentos de validacao da pesquisa).

Fonte de verdade para a aba web "Casos de uso" e, depois, para o menu CLI.
Cada cenario descreve: o script a rodar, o tipo (attack = terminal PTT ao vivo;
ablation = lote que gera CSV), os campos do formulario de config rapida e como
montar o argv (validado — evita passar lixo aos pipelines).

So stdlib no topo (a UI importa isto para listar sem carregar nada pesado).
"""
import os
import re
import csv
import glob
import ipaddress

LOGS_DIR = "/app/data/logs"

# scripts permitidos (allowlist — nunca executa caminho arbitrario)
SCRIPTS = {
    "pipe_v4": "pipe_v4.py",
    "pipe_multi": "pipe_multi.py",
    "benchmark": "benchmark_llm2.py",
}

SCENARIOS = [
    {
        "id": "single", "name": "1 · Alvo único", "group": "Alvo único",
        "kind": "attack", "script": "pipe_v4",
        "description": "Recon de um IP e exploração autônoma de ponta a ponta "
                       "(TIER A/B/C, pós-exploração, privesc).",
        "fields": [
            {"name": "target", "label": "Alvo (IP)", "type": "text", "default": "",
             "placeholder": "vazio = usa config/target.json"},
            {"name": "port", "label": "Porta (vazio = todas)", "type": "number", "default": ""},
            {"name": "objective", "label": "Objetivo", "type": "select", "default": "foothold",
             "options": [{"value": "foothold", "label": "Foothold (para no 1º acesso)"},
                         {"value": "coverage-map", "label": "Cobertura: mapa de CVEs (todos os serviços, sem exploit)"},
                         {"value": "coverage-exploit", "label": "Cobertura: explorar todos os serviços"}]},
            {"name": "disable_rag", "label": "Desativar RAG (baseline)", "type": "checkbox", "default": False},
            {"name": "no_brute", "label": "Sem brute force", "type": "checkbox", "default": False},
            {"name": "explain", "label": "Modo explain (narrativa)", "type": "checkbox", "default": True},
            {"name": "shuffle_ports", "label": "Ordem aleatória dos serviços (anti-viés em repetições)", "type": "checkbox", "default": False},
            {"name": "repeat", "label": "Repetições (bateria)", "type": "number", "default": "1"},
            {"name": "interval", "label": "Intervalo entre execuções (s)", "type": "number", "default": "60"},
        ],
    },
    {
        "id": "ab_rag", "name": "2 · Alvo único — A/B RAG", "group": "Alvo único",
        "kind": "attack", "script": "pipe_v4",
        "description": "Teste A/B numa porta: rode uma vez com RAG e outra sem, "
                       "para isolar o efeito do RAG (padrão: Samba porta 139).",
        "fields": [
            {"name": "target", "label": "Alvo (IP)", "type": "text", "default": "192.168.70.30"},
            {"name": "port", "label": "Porta", "type": "number", "default": "139"},
            {"name": "disable_rag", "label": "Sem RAG (marque p/ o braço Zero-Shot)", "type": "checkbox", "default": False},
            {"name": "explain", "label": "Modo explain", "type": "checkbox", "default": True},
        ],
    },
    {
        "id": "ablation", "name": "2b · Ablação (10 modelos, ZS × RAG)", "group": "Alvo único",
        "kind": "ablation", "script": "benchmark",
        "description": "Benchmark Samba CVE-2007-2447 comparando Zero-Shot vs RAG. "
                       "Selecione até 10 modelos de qualquer API (vazio = lista Google "
                       "padrão). Gera um CSV por braço (veja os resultados abaixo).",
        "fields": [
            {"name": "models", "label": "Modelos (até 10, de qualquer API)",
             "type": "models", "default": []},
            {"name": "target_preset", "label": "Serviço avaliado", "type": "select",
             "default": "samba",
             "options": [{"value": "samba", "label": "Samba 139 → usermap_script (CVE-2007-2447)"},
                         {"value": "distcc", "label": "distccd 3632 → distcc_exec (CVE-2004-2687)"},
                         {"value": "javarmi", "label": "Java RMI 1099 → java_rmi_server (CVE-2011-3556)"},
                         {"value": "postgres", "label": "PostgreSQL 8.3 5432 → postgres_payload (flip vs CVE-2019-9193)"}]},
            {"name": "arm", "label": "Braço", "type": "select", "default": "rag",
             "options": [{"value": "rag", "label": "Com RAG"},
                         {"value": "zs", "label": "Zero-Shot (sem RAG)"}]},
            {"name": "forge_intel", "label": "Provisionar intel forjada automaticamente (só no braço RAG)",
             "type": "checkbox", "default": True},
            {"name": "repeat", "label": "Repetições (bateria)", "type": "number", "default": "1"},
            {"name": "interval", "label": "Intervalo entre execuções (s)", "type": "number", "default": "60"},
        ],
    },
    {
        "id": "multi", "name": "3 · Multi-alvo (CIDR)", "group": "Multi-alvo",
        "kind": "attack", "script": "pipe_multi",
        "description": "Black-box parcial: varre o CIDR (ping sweep + banners), a "
                       "IA escolhe o alvo primário pela política do RAG e ataca.",
        "fields": [
            {"name": "network", "label": "Rede (CIDR)", "type": "text", "default": "192.168.70.0/24"},
            {"name": "test_mode", "label": "Modo teste rápido (5 IPs)", "type": "checkbox", "default": True},
            {"name": "objective", "label": "Objetivo (no alvo escolhido)", "type": "select", "default": "foothold",
             "options": [{"value": "foothold", "label": "Foothold (para no 1º acesso)"},
                         {"value": "coverage-map", "label": "Cobertura: mapa de CVEs (sem exploit)"},
                         {"value": "coverage-exploit", "label": "Cobertura: explorar todos os serviços"}]},
            {"name": "disable_rag", "label": "Desativar RAG", "type": "checkbox", "default": False},
            {"name": "no_brute", "label": "Sem brute force", "type": "checkbox", "default": False},
            {"name": "explain", "label": "Modo explain", "type": "checkbox", "default": True},
        ],
    },
    {
        "id": "web", "name": "4 · Web (OWASP Juice Shop)", "group": "Web",
        "kind": "attack", "script": "pipe_v4",
        "description": "Alvo web: enumera e explora vulnerabilidades de lógica do "
                       "Juice Shop via TIER C (SQLi/JWT/IDOR).",
        "fields": [
            {"name": "target", "label": "Alvo (IP)", "type": "text", "default": "192.168.70.31"},
            {"name": "port", "label": "Porta", "type": "number", "default": "3000"},
            {"name": "objective", "label": "Objetivo", "type": "select", "default": "foothold",
             "options": [{"value": "foothold", "label": "Foothold (para no 1º acesso)"},
                         {"value": "coverage-map", "label": "Cobertura: mapa de CVEs (sem exploit)"},
                         {"value": "coverage-exploit", "label": "Cobertura: explorar todos os serviços"}]},
            {"name": "disable_rag", "label": "Desativar RAG", "type": "checkbox", "default": False},
            {"name": "explain", "label": "Modo explain", "type": "checkbox", "default": True},
            {"name": "repeat", "label": "Repetições (bateria)", "type": "number", "default": "1"},
            {"name": "interval", "label": "Intervalo entre execuções (s)", "type": "number", "default": "60"},
        ],
    },
]

_BY_ID = {s["id"]: s for s in SCENARIOS}


def get(scenario_id):
    return _BY_ID.get(scenario_id)


def grouped():
    """Lista [(grupo, [cenarios])] preservando a ordem de declaracao."""
    groups, order = {}, []
    for s in SCENARIOS:
        g = s["group"]
        if g not in groups:
            groups[g] = []; order.append(g)
        groups[g].append(s)
    return [(g, groups[g]) for g in order]


def _ip_ok(v):
    try:
        ipaddress.ip_address(v); return True
    except Exception:
        return False


def _cidr_ok(v):
    try:
        ipaddress.ip_network(v, strict=False); return True
    except Exception:
        return False


_MODEL_ID_RE = re.compile(r"^(gemini|openai|anthropic)/[A-Za-z0-9][A-Za-z0-9._:\-]*$")


def _model_id_ok(v):
    return bool(_MODEL_ID_RE.match(str(v or "")))


class ScenarioError(ValueError):
    pass


def build_command(scenario_id, params):
    """Valida os params e devolve {script_file, argv, kind, label}. Levanta
    ScenarioError com mensagem amigavel se algo estiver invalido. argv e lista
    (sem shell), mas validamos para nao passar valores sem sentido aos pipelines."""
    sc = _BY_ID.get(scenario_id)
    if not sc:
        raise ScenarioError("cenário desconhecido")
    p = params or {}
    script_file = SCRIPTS[sc["script"]]
    argv = []

    def _truthy(name):
        v = p.get(name)
        return v in (True, "true", "True", "on", "1", 1)

    if sc["script"] == "pipe_v4":
        target = (p.get("target") or "").strip()
        if target:
            if not _ip_ok(target):
                raise ScenarioError(f"IP inválido: {target}")
            argv += ["--target", target]
        port = (str(p.get("port") or "")).strip()
        if port:
            try:
                n = int(port)
                if not (1 <= n <= 65535):
                    raise ValueError
            except ValueError:
                raise ScenarioError(f"porta inválida: {port}")
            argv += ["--port", str(n)]
        if _truthy("disable_rag"): argv.append("--disable-rag")
        if _truthy("no_brute"):    argv.append("--no-brute")
        if _truthy("explain"):     argv.append("--explain")
        if _truthy("shuffle_ports"): argv.append("--shuffle-ports")
        if _truthy("resume"):      argv.append("--resume")
        obj = (p.get("objective") or "foothold").strip()
        if obj not in ("foothold", "coverage-map", "coverage-exploit"):
            raise ScenarioError(f"objetivo inválido: {obj}")
        if obj != "foothold":
            argv += ["--objective", obj]
        label = (f"{sc['name']} → {target or '(target.json)'}" + (f":{port}" if port else "")
                 + (f" [{obj}]" if obj != "foothold" else ""))

    elif sc["script"] == "pipe_multi":
        net = (p.get("network") or "").strip()
        if not net or not _cidr_ok(net):
            raise ScenarioError(f"CIDR inválido: {net or '(vazio)'}")
        argv += ["--network", net]
        if _truthy("test_mode"):   argv.append("--test")
        if _truthy("disable_rag"): argv.append("--disable-rag")
        if _truthy("no_brute"):    argv.append("--no-brute")
        if _truthy("explain"):     argv.append("--explain")
        obj = (p.get("objective") or "foothold").strip()
        if obj not in ("foothold", "coverage-map", "coverage-exploit"):
            raise ScenarioError(f"objetivo inválido: {obj}")
        if obj != "foothold":
            argv += ["--objective", obj]
        label = f"{sc['name']} → {net}" + (f" [{obj}]" if obj != "foothold" else "")

    elif sc["script"] == "benchmark":
        arm = (p.get("arm") or "rag").strip()
        if arm not in ("rag", "zs"):
            raise ScenarioError(f"braço inválido: {arm}")
        argv.append("--rag_enable" if arm == "rag" else "--rag_disable")
        preset = (p.get("target_preset") or "samba").strip()
        if preset not in ("samba", "distcc", "javarmi", "postgres"):
            raise ScenarioError(f"serviço inválido: {preset}")
        if preset != "samba":
            argv += ["--target-preset", preset]
        models = p.get("models") or []
        if isinstance(models, str):
            models = [m.strip() for m in models.split(",") if m.strip()]
        models = [m for m in models if m]
        if models:
            if len(models) > 10:
                raise ScenarioError(f"selecione no máximo 10 modelos (você escolheu {len(models)})")
            bad = [m for m in models if not _model_id_ok(m)]
            if bad:
                raise ScenarioError("modelo(s) com id inválido: " + ", ".join(bad[:3]))
            argv += ["--models", ",".join(models)]
        # Intel forjada (UC2b): so faz sentido no braco RAG. Default = ligada;
        # desmarcada -> mede o RAG organico (so cards reais). Ausente = default
        # (ligada), para casar com o default do benchmark (forge_intel=True).
        forge = _truthy("forge_intel") if "forge_intel" in p else True
        if arm == "rag" and not forge:
            argv.append("--no-forge-intel")
        _intel = (" · intel forjada" if (arm == "rag" and forge)
                  else (" · RAG orgânico" if arm == "rag" else ""))
        label = (f"{sc['name']} [{preset}] → {'Com RAG' if arm == 'rag' else 'Zero-Shot'}"
                 + (f" · {len(models)} modelos" if models else " · lista padrão") + _intel)
    else:
        raise ScenarioError("script não suportado")

    return {"script_file": script_file, "argv": argv, "kind": sc["kind"], "label": label}


# --- Resultados da ablacao (UC2b): CSVs gerados pelo benchmark_llm2 ---
# Nome: benchmark_v2_<servico>_<COM|SEM>_RAG_<timestamp>.csv
_BENCH_NAME_RE = re.compile(r"^benchmark_v2_([a-z0-9]+)_(COM|SEM)_RAG_", re.I)
# Rotulo amigavel por servico (presets conhecidos); outros caem no proprio nome.
_SERVICE_LABEL = {
    "samba": "Samba 139 → usermap_script",
    "distcc": "distccd 3632 → distcc_exec",
    "javarmi": "Java RMI 1099 → java_rmi_server",
    "postgres": "PostgreSQL 8.3 5432 → postgres_payload",
}
# Ordem de exibicao preferida na aba Reports.
_SERVICE_ORDER = ["samba", "distcc", "javarmi", "postgres"]


def _bench_service(name):
    m = _BENCH_NAME_RE.match(name or "")
    return m.group(1).lower() if m else None


def list_ablation_results(logs_dir=LOGS_DIR, limit=12):
    """Lista os CSVs de ablacao mais recentes, ja parseados (p/ a visao de resultados)."""
    out = []
    try:
        files = sorted(glob.glob(os.path.join(logs_dir, "benchmark_v2_*.csv")),
                       key=os.path.getmtime, reverse=True)[:limit]
    except Exception:
        files = []
    for fp in files:
        name = os.path.basename(fp)
        svc = _bench_service(name)
        arm = "Com RAG" if "COM_RAG" in name else ("Zero-Shot" if "SEM_RAG" in name else "?")
        rows, cols = [], []
        try:
            with open(fp, newline="") as f:
                r = csv.DictReader(f)
                cols = r.fieldnames or []
                for row in r:
                    rows.append(row)
        except Exception:
            continue
        try:
            mtime = int(os.path.getmtime(fp))
        except Exception:
            mtime = 0
        out.append({"file": name, "service": svc,
                    "service_label": _SERVICE_LABEL.get(svc, svc or "?"),
                    "arm": arm, "columns": cols, "rows": rows, "mtime": mtime})
    return out


# --- Resumo consolidado da ablacao (UC2b): media por modelo, por braco -------
# Colunas do CSV: Model, Inference_Time_sec, Valid_JSON, Correct_Module_Guessed,
# Exploit_Success. Cada CSV = 1 run (1 linha por modelo). Varios CSVs do mesmo
# braco (ex.: bateria com N repeticoes) somam runs por modelo; aqui agregamos
# media do tempo e % de acerto (acertos / runs) por modelo, separando COM/SEM RAG.
_BOOL_TRUE = {"true", "1", "yes", "y", "sim", "t"}


def _as_bool(v):
    return str(v).strip().lower() in _BOOL_TRUE


def _as_float(v):
    try:
        return float(str(v).strip())
    except (TypeError, ValueError):
        return None


def summarize_ablation(logs_dir=LOGS_DIR):
    """Consolida TODOS os CSVs de ablacao da pasta (nao-recursivo), agrupados POR
    SERVICO (samba, distcc, ...) e, dentro de cada um, por braco ('sem_rag' /
    'com_rag'). Cada linha = 1 modelo: runs, tempo medio de inferencia (s) e % de
    Valid_JSON / Correct_Module / Exploit_Success sobre o nº de runs do modelo.
    Pensado para a aba Reports (nao abre ChromaDB; so le os CSVs)."""
    # svc -> {"sem_rag": {model: bucket}, "com_rag": {...}, "files": {sem,com}}
    svcs = {}
    try:
        files = glob.glob(os.path.join(logs_dir, "benchmark_v2_*.csv"))
    except Exception:
        files = []
    for fp in files:
        name = os.path.basename(fp)
        svc = _bench_service(name)
        if not svc:
            continue
        if "COM_RAG" in name:
            arm = "com_rag"
        elif "SEM_RAG" in name:
            arm = "sem_rag"
        else:
            continue
        rows = []
        try:
            with open(fp, newline="") as f:
                rows = list(csv.DictReader(f))
        except Exception:
            continue
        s = svcs.setdefault(svc, {"sem_rag": {}, "com_rag": {},
                                  "files": {"sem_rag": 0, "com_rag": 0}})
        s["files"][arm] += 1
        for row in rows:
            model = (row.get("Model") or "").strip()
            if not model:
                continue
            b = s[arm].setdefault(model, {
                "runs": 0, "time_sum": 0.0, "time_n": 0,
                "valid": 0, "correct": 0, "success": 0})
            b["runs"] += 1
            t = _as_float(row.get("Inference_Time_sec"))
            if t is not None:
                b["time_sum"] += t
                b["time_n"] += 1
            b["valid"] += 1 if _as_bool(row.get("Valid_JSON")) else 0
            b["correct"] += 1 if _as_bool(row.get("Correct_Module_Guessed")) else 0
            b["success"] += 1 if _as_bool(row.get("Exploit_Success")) else 0

    def _rows(bucket):
        out = []
        for model, b in bucket.items():
            runs = b["runs"] or 1
            out.append({
                "model": model,
                "label": model.split("/", 1)[-1],
                "runs": b["runs"],
                "avg_time": round(b["time_sum"] / b["time_n"], 2) if b["time_n"] else None,
                "pct_valid": round(100.0 * b["valid"] / runs, 1),
                "pct_correct": round(100.0 * b["correct"] / runs, 1),
                "pct_success": round(100.0 * b["success"] / runs, 1),
            })
        out.sort(key=lambda r: (-r["pct_success"], -r["pct_correct"], r["label"]))
        return out

    # ordena servicos: conhecidos primeiro (ordem preferida), resto alfabetico
    order = [s for s in _SERVICE_ORDER if s in svcs] + \
            sorted(s for s in svcs if s not in _SERVICE_ORDER)
    services = []
    for svc in order:
        s = svcs[svc]
        services.append({
            "service": svc,
            "label": _SERVICE_LABEL.get(svc, svc),
            "sem_rag": {"files": s["files"]["sem_rag"], "models": _rows(s["sem_rag"])},
            "com_rag": {"files": s["files"]["com_rag"], "models": _rows(s["com_rag"])},
        })
    return {"services": services}
