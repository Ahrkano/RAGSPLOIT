# -*- coding: utf-8 -*-
"""
RAGSPLOIT Web UI — servidor Flask + WebSocket(PTY) para operar a ferramenta
pelo navegador com menus interativos.

Funcionalidades:
  - Config: escolher provedor/modelo (reusa src/model_selector) e alvo.
  - Run: dispara o pipeline autonomo num PTY; a mesma janela de terminal
         (xterm.js) mostra o output ao vivo E permite digitar no shell
         interativo pos-exploracao.
  - Reports: lista os relatorios .txt e (re)gera/serve o relatorio HTML.

SEGURANCA (ferramenta ofensiva):
  - Deve escutar apenas em rede do lab / 127.0.0.1 (ver docker-compose: o
    publish e 127.0.0.1:PORT, nunca 0.0.0.0 publico).
  - Login por sessao (pagina /login; cookie assinado). Credenciais em
    WEBUI_USER / WEBUI_PASS; chave do cookie em WEBUI_SECRET_KEY (opcional).
  - O WebSocket usa um token efemero (gerado no boot e injetado nas paginas
    ja autenticadas), evitando depender de credenciais no handshake WS.
"""
import os
import re
import sys
import json
import glob
import shutil
import statistics
import html as _html
import hmac
import signal
import select
import secrets
import threading
import subprocess
from functools import wraps

import pty
import struct
import fcntl
import termios

from datetime import datetime, timedelta

from flask import (Flask, request, Response, render_template, jsonify,
                   abort, session, redirect, url_for)
from flask_sock import Sock

# --- PATHS e imports do projeto ---
BASE = "/app"
SRC = os.path.join(BASE, "src")
if BASE not in sys.path:
    sys.path.insert(0, BASE)

from src import model_selector as ms          # noqa: E402
from src.pipeline_common import resolve_target, save_target, DEFAULT_TARGET  # noqa: E402
from src import cve_scheduler                   # noqa: E402
from src import cve_sources                      # noqa: E402
from src import wordlists                         # noqa: E402
from src import health_checks                     # noqa: E402
from src import scenarios                           # noqa: E402

LOGS_DIR = "/app/data/logs"
RAG_ADMIN = os.path.join(SRC, "rag_admin.py")
HEALTH_CHECKS = os.path.join(SRC, "health_checks.py")
VSTORE = os.getenv("CHROMA_PERSIST_DIR", "/app/data")
CVE_FILE = "/app/config/ingest/kb_recent_threats.txt"
CVE_STATE = os.path.join(LOGS_DIR, "cve_last_update.json")

# Pipelines de alvo unico que aceitam --target (allowlist — nunca executamos
# caminho arbitrario vindo do cliente).
ALLOWED_PIPELINES = {
    "pipe_v4.py": "Ataque autonomo (single target)",
}

# --- AUTH ---
WEBUI_USER = os.getenv("WEBUI_USER", "admin")
WEBUI_PASS = os.getenv("WEBUI_PASS", "ragsploit")
# Token efemero para o WebSocket (renovado a cada boot do processo).
WS_TOKEN = secrets.token_urlsafe(24)
# Duracao da sessao autenticada (cookie assinado).
SESSION_HOURS = float(os.getenv("WEBUI_SESSION_HOURS", "8"))

app = Flask(__name__, template_folder=os.path.join(os.path.dirname(__file__), "templates"))
# Chave para assinar o cookie de sessao. Se WEBUI_SECRET_KEY nao for definida,
# gera uma por boot (reinicios do processo deslogam todos — aceitavel no lab).
app.secret_key = os.getenv("WEBUI_SECRET_KEY") or secrets.token_hex(32)
app.permanent_session_lifetime = timedelta(hours=SESSION_HOURS)
# Recarrega templates do disco a cada request (src/ e montado como volume):
# edicoes de UI aparecem sem rebuild/restart do container. Custo irrelevante
# para esta ferramenta interna.
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.jinja_env.auto_reload = True
sock = Sock(app)

# Operacoes de base de conhecimento (reset/update) podem demorar (ingestao +
# embeddings), entao rodam numa thread unica de background.
_JOB = {"running": False, "name": None, "result": None, "started": None, "finished": None}
_JOB_LOCK = threading.Lock()


def _run_job(name, fn):
    with _JOB_LOCK:
        if _JOB["running"]:
            return False
        _JOB.update(running=True, name=name, result=None,
                    started=datetime_now(), finished=None)

    def worker():
        try:
            res = fn()
        except Exception as e:
            res = {"ok": False, "error": str(e)}
        with _JOB_LOCK:
            _JOB.update(running=False, result=res, finished=datetime_now())

    threading.Thread(target=worker, daemon=True, name=f"job-{name}").start()
    return True


def datetime_now():
    import datetime as _d
    return _d.datetime.now().isoformat(timespec="seconds")


def _rag_cli(args, timeout=1800):
    """Executa src/rag_admin.py em SUBPROCESSO e devolve o JSON-marcador.

    Toda interacao com o ChromaDB acontece em processo separado: o ChromaDB
    e singleton por processo e o langchain_chroma colide com qualquer outro
    client aberto no mesmo processo (ex.: o da Web UI). O subprocesso isola isso.
    """
    try:
        r = subprocess.run([sys.executable, RAG_ADMIN] + args, cwd=BASE,
                           env=os.environ.copy(), capture_output=True,
                           text=True, timeout=timeout)
    except Exception as e:
        return {"ok": False, "error": str(e)}
    for line in reversed((r.stdout or "").splitlines()):
        if line.startswith("RAGADMIN_JSON:"):
            try:
                return json.loads(line[len("RAGADMIN_JSON:"):])
            except Exception:
                break
    return {"ok": r.returncode == 0, "stderr": (r.stderr or "")[-500:],
            "stdout_tail": (r.stdout or "")[-500:]}


def _light_stats():
    """Stats sem abrir o ChromaDB (usado enquanto um job esta rodando)."""
    emb_dir = os.path.join(VSTORE, "emb_cache")
    try:
        emb = len(os.listdir(emb_dir)) if os.path.isdir(emb_dir) else 0
    except Exception:
        emb = -1
    state = {}
    try:
        with open(CVE_STATE) as f:
            state = json.load(f)
    except Exception:
        pass
    return {
        "doc_count": "(ocupado)",
        "emb_cache_entries": emb,
        "cve_file_exists": os.path.exists(CVE_FILE),
        "cve_file_mtime": (int(os.path.getmtime(CVE_FILE))
                           if os.path.exists(CVE_FILE) else None),
        "last_cve_update": state.get("last_cve_update"),
        "last_reset": state.get("last_reset"),
    }


def _credentials_ok(user, pw):
    return (hmac.compare_digest(user or "", WEBUI_USER)
            and hmac.compare_digest(pw or "", WEBUI_PASS))


def _safe_next(nxt):
    """Evita open-redirect: so aceita caminho local (uma barra inicial)."""
    if nxt and nxt.startswith("/") and not nxt.startswith("//"):
        return nxt
    return "/"


@app.before_request
def _enforce_auth():
    p = request.path
    # Rotas isentas: pagina de login, health (healthcheck) e o WS (valida
    # token proprio). Assets estaticos tambem ficam liberados.
    if (p == "/login" or p == "/health"
            or p.startswith("/ws/") or p.startswith("/static/")):
        return None
    if session.get("auth"):
        return None
    # Chamadas de API respondem 401 (o front trata); paginas vao ao /login.
    if p.startswith("/api/"):
        return jsonify({"error": "nao autenticado"}), 401
    return redirect(url_for("login", next=p))


@app.after_request
def _no_store_html(resp):
    # Paginas dinamicas (ex.: Reports) nao podem ser servidas do cache/bfcache
    # do navegador, senao uma nova execucao nao aparece ate um hard-refresh.
    # Estaticos (/static/*: js/css) continuam cacheaveis.
    try:
        if (resp.mimetype or "").startswith("text/html"):
            resp.headers["Cache-Control"] = "no-store, must-revalidate"
    except Exception:
        pass
    return resp


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = request.form.get("username", "")
        pw = request.form.get("password", "")
        nxt = _safe_next(request.form.get("next") or request.args.get("next"))
        if _credentials_ok(user, pw):
            session.clear()
            session.permanent = True
            session["auth"] = True
            session["user"] = WEBUI_USER
            return redirect(nxt)
        return render_template("login.html",
                               error="Acesso negado: credenciais invalidas.",
                               next=nxt), 401
    if session.get("auth"):
        return redirect("/")
    return render_template("login.html", error=None,
                           next=_safe_next(request.args.get("next")))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# --- Estado / helpers de config ---
def current_state():
    ms.load_dot_env()
    conf = ms.load_current_config()
    provider = conf.get("provider", "google")
    model = conf.get("model", "")
    # NB: a chave deste dict NAO pode se chamar "keys" — no Jinja, {{ st.keys }}
    # resolve para o metodo dict.keys, nao para o item. Usamos "provider_keys".
    provider_keys = {p: bool(ms.get_provider_key(p)) for p in ms.PROVIDERS}
    return {
        "provider": provider,
        "model": model,
        "model_short": model.split("/", 1)[-1] if model else "",
        "target": resolve_target(None),
        "default_target": DEFAULT_TARGET,
        "providers": list(ms.PROVIDERS.keys()),
        "provider_keys": provider_keys,
        "temperature": conf.get("temperature", 0.1),
        "max_tokens": conf.get("max_tokens", 2000),
    }


# --- Paginas ---
@app.route("/")
def index():
    return render_template("index.html", st=current_state())


@app.route("/config")
def config_page():
    return render_template("config.html", st=current_state())


@app.route("/run")
def run_page():
    return render_template(
        "run.html", st=current_state(),
        pipelines=ALLOWED_PIPELINES, ws_token=WS_TOKEN,
    )


@app.route("/reports")
def reports_page():
    logs = _list_logs()
    return render_template("reports.html", st=current_state(), logs=logs)


@app.route("/knowledge")
def knowledge_page():
    return render_template("knowledge.html", st=current_state())


@app.route("/usecases")
def usecases_page():
    return render_template("usecases.html", st=current_state(),
                           grouped=scenarios.grouped(), ws_token=WS_TOKEN)


@app.route("/api/ablation/results")
def api_ablation_results():
    return jsonify({"results": scenarios.list_ablation_results()}), 200


@app.route("/api/ablation/summary")
def api_ablation_summary():
    """Resumo consolidado da ablacao (media por modelo, separado COM/SEM RAG)
    para a aba Reports. So le os CSVs (nao abre ChromaDB)."""
    return jsonify(scenarios.summarize_ablation()), 200


# --- Export / Import dos arquivos de benchmark da ablacao --------------------
# Permite extrair TODOS os CSVs de benchmark (ativos + OLD_benchmarks) num .zip
# e reinseri-los em outro ambiente, sem perder dados. So mexe em arquivos
# benchmark_*.csv (allowlist); nunca sai da pasta de logs (anti zip-slip).
_OLD_BENCH_DIRNAME = "OLD_benchmarks"
_BENCH_FILE_RE = re.compile(r"^benchmark_[A-Za-z0-9._\-]+\.csv$")


def _bench_files():
    """[(caminho_absoluto, nome_no_zip)] dos CSVs de benchmark (ativos + OLD)."""
    out = []
    for f in sorted(glob.glob(os.path.join(LOGS_DIR, "benchmark_*.csv"))):
        if _BENCH_FILE_RE.match(os.path.basename(f)):
            out.append((f, os.path.basename(f)))
    old_dir = os.path.join(LOGS_DIR, _OLD_BENCH_DIRNAME)
    if os.path.isdir(old_dir):
        for f in sorted(glob.glob(os.path.join(old_dir, "benchmark_*.csv"))):
            if _BENCH_FILE_RE.match(os.path.basename(f)):
                out.append((f, _OLD_BENCH_DIRNAME + "/" + os.path.basename(f)))
    return out


@app.route("/api/ablation/export")
def api_ablation_export():
    """Baixa um .zip com todos os CSVs de benchmark (ativos e arquivados)."""
    import io
    import zipfile
    files = _bench_files()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for abspath, arcname in files:
            try:
                zf.write(abspath, arcname)
            except Exception:
                continue
    buf.seek(0)
    stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    fname = f"ragsploit_benchmarks_{stamp}.zip"
    return Response(buf.getvalue(), mimetype="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"',
                             "X-Bench-Count": str(len(files))})


@app.route("/api/ablation/import", methods=["POST"])
def api_ablation_import():
    """Recebe UM OU VARIOS arquivos (.zip e/ou .csv) e insere os CSVs de
    benchmark na pasta de logs. So aceita nomes benchmark_*.csv; itens em
    OLD_benchmarks/ vao p/ a subpasta. Ignora o resto. Anti zip-slip: grava
    sempre pelo basename. Erro em um arquivo nao aborta o lote (vai p/ errors)."""
    import io
    import zipfile
    ups = [f for f in request.files.getlist("file") if f and f.filename]
    if not ups:
        return jsonify({"error": "nenhum arquivo enviado"}), 400
    added, skipped, errors = [], [], []

    def _dest(arcname):
        base = os.path.basename(arcname.replace("\\", "/"))
        if not _BENCH_FILE_RE.match(base):
            return None
        # preserva a subpasta OLD_benchmarks se o item veio de la
        in_old = (_OLD_BENCH_DIRNAME + "/") in arcname.replace("\\", "/")
        d = os.path.join(LOGS_DIR, _OLD_BENCH_DIRNAME) if in_old else LOGS_DIR
        os.makedirs(d, exist_ok=True)
        return os.path.join(d, base)

    for up in ups:
        name = up.filename
        try:
            if name.lower().endswith(".zip"):
                with zipfile.ZipFile(io.BytesIO(up.read())) as zf:
                    for member in zf.namelist():
                        if member.endswith("/"):
                            continue
                        dest = _dest(member)
                        if dest is None:
                            skipped.append(os.path.basename(member))
                            continue
                        with zf.open(member) as src, open(dest, "wb") as out:
                            shutil.copyfileobj(src, out)
                        added.append(os.path.basename(dest))
            elif name.lower().endswith(".csv"):
                dest = _dest(name)
                if dest is None:
                    skipped.append(os.path.basename(name))
                    continue
                up.save(dest)
                added.append(os.path.basename(dest))
            else:
                skipped.append(os.path.basename(name))
        except zipfile.BadZipFile:
            errors.append(f"{os.path.basename(name)}: .zip invalido/corrompido")
        except Exception as e:
            errors.append(f"{os.path.basename(name)}: {e}")

    return jsonify({"ok": True, "files": len(ups),
                    "added": len(added), "skipped": len(skipped),
                    "errors": errors[:20],
                    "added_files": added[:50], "skipped_files": skipped[:20]}), 200


@app.route("/api/ablation/archive-all", methods=["POST"])
def api_ablation_archive_all():
    """Zera as estatisticas da Ablacao: move TODOS os CSVs de benchmark do
    top-level para OLD_benchmarks/ (preservados, fora das stats; o Export
    continua incluindo-os). Nao apaga nada. Espelha /api/logs/archive-all."""
    old_dir = os.path.join(LOGS_DIR, _OLD_BENCH_DIRNAME)
    moved = 0
    try:
        os.makedirs(old_dir, exist_ok=True)
        for f in glob.glob(os.path.join(LOGS_DIR, "benchmark_*.csv")):  # so top-level
            base = os.path.basename(f)
            if not _BENCH_FILE_RE.match(base):
                continue
            try:
                shutil.move(f, os.path.join(old_dir, base))
                moved += 1
            except Exception:
                pass
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    return jsonify({"ok": True, "moved": moved}), 200


SCENARIO_CARDS = os.path.join(SRC, "scenario_cards.py")


def _run_sc(args, timeout=180):
    """Roda src/scenario_cards.py em subprocesso e extrai o JSON marcado @@SC@@."""
    try:
        r = subprocess.run([sys.executable, SCENARIO_CARDS] + args + ["--json"],
                           cwd=BASE, env=os.environ.copy(),
                           capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        return {"error": str(e)}
    for line in reversed((r.stdout or "").splitlines()):
        if "@@SC@@" in line:
            try:
                return json.loads(line.split("@@SC@@", 1)[1])
            except Exception:
                break
    return {"error": "sem resultado", "stderr": (r.stderr or "")[-400:]}


@app.route("/api/scenario/cards")
def api_scenario_cards():
    # abre o ChromaDB: nao roda concorrente a um job de RAG/ingestao
    with _JOB_LOCK:
        if _JOB["running"]:
            return jsonify({"busy": True}), 200
    return jsonify(_run_sc(["status"])), 200


@app.route("/api/scenario/cards", methods=["POST"])
def api_scenario_cards_act():
    data = request.get_json(silent=True) or {}
    action = data.get("action")
    if action not in ("provision", "remove"):
        return jsonify({"error": "acao invalida"}), 400
    with _JOB_LOCK:
        if _JOB["running"]:
            return jsonify({"busy": True,
                            "error": "base de conhecimento ocupada; tente depois"}), 409
    ids = [str(i) for i in (data.get("ids") or []) if isinstance(i, (str, int))]
    return jsonify(_run_sc([action] + ids)), 200


@app.route("/checklist")
def checklist_page():
    # Agrupa os checks por categoria preservando a ordem do registro.
    groups, order = {}, []
    for c in health_checks.CHECKS:
        g = c.get("group", "Geral")
        if g not in groups:
            groups[g] = []; order.append(g)
        groups[g].append(c)
    grouped = [(g, groups[g]) for g in order]
    return render_template("checklist.html", st=current_state(), grouped=grouped)


_HC_IDS = {c["id"] for c in health_checks.CHECKS}


def _run_hc(cid, timeout=150):
    """Roda UM health check em subprocesso (isola ChromaDB/torch/MSF do Flask) e
    extrai o JSON marcado com @@HC@@, ignorando banners de stdout dos componentes."""
    try:
        r = subprocess.run([sys.executable, HEALTH_CHECKS, cid, "--json"],
                           cwd=BASE, env=os.environ.copy(),
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"id": cid, "ok": False,
                "output": f"tempo esgotado (> {timeout}s): o componente nao respondeu.",
                "duration_ms": timeout * 1000}
    except Exception as e:
        return {"id": cid, "ok": False, "output": f"falha ao executar o check: {e}",
                "duration_ms": 0}
    for line in reversed((r.stdout or "").splitlines()):
        if health_checks.HC_MARK in line:
            try:
                return json.loads(line.split(health_checks.HC_MARK, 1)[1])
            except Exception:
                break
    return {"id": cid, "ok": False,
            "output": "sem resultado do check.\nstderr: " + (r.stderr or "")[-600:],
            "duration_ms": 0}


@app.route("/api/check/<cid>", methods=["POST"])
def api_check(cid):
    if cid not in _HC_IDS:
        return jsonify({"error": "check desconhecido"}), 404
    # Checks que abrem o ChromaDB nao podem rodar concorrentes a um job de
    # RAG/ingestao (lock do banco): devolve 'ocupado' em vez de colidir.
    if cid in health_checks.RAG_CHECKS:
        with _JOB_LOCK:
            busy = _JOB["running"]
        if busy:
            return jsonify({"id": cid, "ok": None, "skipped": True,
                            "output": "Base de conhecimento ocupada (ingestao/reset em "
                                      "andamento). Tente novamente ao concluir."}), 200
    return jsonify(_run_hc(cid)), 200


@app.route("/health")
def health():
    return jsonify({"status": "ok"}), 200


# --- API: modelos e configuracao ---
@app.route("/api/models")
def api_models():
    provider = request.args.get("provider", "google")
    if provider not in ms.PROVIDERS:
        return jsonify({"error": "provedor invalido"}), 400
    ms.load_dot_env()
    key = ms.get_provider_key(provider)
    if not key:
        return jsonify({"error": f"chave ausente para '{provider}'",
                        "env": ms.PROVIDERS[provider]["env"], "models": []}), 200
    models = ms.FETCHERS[provider](key)
    return jsonify({"provider": provider, "models": models}), 200


@app.route("/api/models/all")
def api_models_all():
    """Modelos disponiveis em TODAS as APIs com chave (ids ja COM prefixo de
    provedor). Usado pela ablacao (UC2b) para escolher ate 10 modelos mistos."""
    ms.load_dot_env()
    out = []
    missing = []
    for provider, meta in ms.PROVIDERS.items():
        key = ms.get_provider_key(provider)
        if not key:
            missing.append(provider)
            continue
        try:
            for name in (ms.FETCHERS[provider](key) or []):
                out.append({"id": meta["prefix"] + name, "provider": provider, "name": name})
        except Exception:
            missing.append(provider)
    return jsonify({"models": out, "missing_key": missing}), 200


@app.route("/api/config", methods=["POST"])
def api_config():
    data = request.get_json(silent=True) or {}
    action = data.get("action")

    if action == "set_key":
        provider = data.get("provider")
        key = (data.get("api_key") or "").strip()
        if provider not in ms.PROVIDERS or not key:
            return jsonify({"error": "provedor/chave invalidos"}), 400
        ok = ms.update_env_file(ms.PROVIDERS[provider]["env"], key)
        return jsonify({"ok": ok}), (200 if ok else 500)

    if action == "set_model":
        provider = data.get("provider")
        model = (data.get("model") or "").strip()
        if provider not in ms.PROVIDERS or not model:
            return jsonify({"error": "provedor/modelo invalidos"}), 400
        ok, msg = ms.save_config(provider, model)
        return jsonify({"ok": ok, "model": msg}), (200 if ok else 500)

    if action == "set_target":
        target = (data.get("target") or "").strip()
        if not target:
            return jsonify({"error": "alvo vazio"}), 400
        try:
            save_target(target)
            return jsonify({"ok": True, "target": target}), 200
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    return jsonify({"error": "acao desconhecida"}), 400


@app.route("/api/proxy/reload-keys", methods=["POST"])
def api_proxy_reload_keys():
    """Pede ao llm_proxy que recarregue as chaves de API do .env, sem recriar o
    container. Util depois de adicionar/trocar uma chave na aba Config: o proxy
    le as chaves por request, mas o env_file so e lido na criacao do container."""
    import urllib.request
    import urllib.error
    base = os.getenv("LAB_LLM_URL", "http://192.168.70.40:8080").rstrip("/")
    url = base + "/admin/reload-keys"
    try:
        req = urllib.request.Request(
            url, data=b"{}", method="POST",
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        return jsonify(data), 200
    except urllib.error.URLError as e:
        return jsonify({"error": f"proxy inacessivel ({url}): {e.reason}"}), 502
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# --- API: relatorios ---
# Relatorio de execucao: <IP_com_underscores>_<AAAA-MM-DD>_<HH-MM-SS>.txt
# (ex.: 192_168_70_30_2026-11-24_13-08-28.txt). Filtra loot/arquivos avulsos.
_REPORT_RE = re.compile(
    r"^(\d{1,3})_(\d{1,3})_(\d{1,3})_(\d{1,3})_"
    r"(\d{4})-(\d{2})-(\d{2})_(\d{2})-(\d{2})-(\d{2})\.txt$")

# Sidecars de estatistica do mesmo run (opcionais no import de logs): permitem
# que relatorios trazidos de outro ambiente tambem contem nas estatisticas.
_SIDECAR_RE = re.compile(r"^(runstats|llm_metrics)_[A-Za-z0-9._\-]+\.json$")


def _report_label(name):
    """Rotulo amigavel: '192.168.70.30 | 24/11/2026 - 13:08:28'."""
    m = _REPORT_RE.match(name)
    if not m:
        return name
    o1, o2, o3, o4, Y, Mo, D, H, Mi, S = m.groups()
    return f"{o1}.{o2}.{o3}.{o4} | {D}/{Mo}/{Y} - {H}:{Mi}:{S}"


def _list_logs():
    if not os.path.isdir(LOGS_DIR):
        return []
    files = sorted(glob.glob(os.path.join(LOGS_DIR, "*.txt")),
                   key=os.path.getmtime, reverse=True)
    out = []
    for f in files:
        base = os.path.basename(f)
        if not _REPORT_RE.match(base):
            continue
        out.append({
            "name": base,
            "label": _report_label(base),
            "size": os.path.getsize(f),
            "mtime": int(os.path.getmtime(f)),
        })
    return out


def _safe_log_path(name):
    # Impede path traversal: apenas basename dentro de LOGS_DIR.
    name = os.path.basename(name)
    path = os.path.join(LOGS_DIR, name)
    if not path.startswith(os.path.abspath(LOGS_DIR) + os.sep):
        return None
    return path if os.path.isfile(path) else None


# --- Arquivamento de logs (pasta OLD) -------------------------------------
# Mover um run para LOGS_DIR/OLD o tira dos relatorios E das estatisticas: os
# globs de _list_logs e _collect_stats sao NAO-recursivos, entao a subpasta OLD
# e ignorada automaticamente. Nada e apagado; da p/ "zerar" as stats e restaurar
# depois. Um "run" = o relatorio .txt + os runstats_/llm_metrics_ do mesmo
# timestamp (tolerancia de 5s, pois sao gravados com 1-2s de diferenca).
ARCHIVE_DIR = os.path.join(LOGS_DIR, "OLD")


def _run_stamp(name):
    m = re.search(r"(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})", name or "")
    return m.group(1) if m else None


def _stamp_dt(stamp):
    try:
        return datetime.strptime(stamp or "", "%Y-%m-%d_%H-%M-%S")
    except Exception:
        return None


def _run_artifacts(report_name, where):
    """Artefatos do MESMO run do report (runstats/llm_metrics), casados por
    timestamp, procurados no diretorio 'where'."""
    names = [os.path.basename(report_name)]
    dt = _stamp_dt(_run_stamp(report_name))
    if dt is None:
        return names
    for pat in ("runstats_*.json", "llm_metrics_*.json"):
        for f in glob.glob(os.path.join(where, pat)):
            b = os.path.basename(f)
            d2 = _stamp_dt(_run_stamp(b))
            if d2 and abs((d2 - dt).total_seconds()) <= 5:
                names.append(b)
    return names


def _move_log(name, to_old=True):
    name = os.path.basename(name)
    src_dir, dst_dir = (LOGS_DIR, ARCHIVE_DIR) if to_old else (ARCHIVE_DIR, LOGS_DIR)
    src = os.path.join(src_dir, name)
    if not os.path.isfile(src):
        return False
    try:
        os.makedirs(dst_dir, exist_ok=True)
        shutil.move(src, os.path.join(dst_dir, name))
        return True
    except Exception:
        return False


@app.route("/api/logs/archive", methods=["POST"])
def api_logs_archive():
    name = os.path.basename((request.get_json(silent=True) or {}).get("name", ""))
    if not _REPORT_RE.match(name):
        return jsonify({"error": "relatorio invalido"}), 400
    moved = sum(1 for n in _run_artifacts(name, LOGS_DIR) if _move_log(n, True))
    return jsonify({"ok": moved > 0, "moved": moved}), (200 if moved else 404)


@app.route("/api/logs/unarchive", methods=["POST"])
def api_logs_unarchive():
    name = os.path.basename((request.get_json(silent=True) or {}).get("name", ""))
    if not _REPORT_RE.match(name):
        return jsonify({"error": "relatorio invalido"}), 400
    moved = sum(1 for n in _run_artifacts(name, ARCHIVE_DIR) if _move_log(n, False))
    return jsonify({"ok": moved > 0, "moved": moved}), (200 if moved else 404)


@app.route("/api/logs/archive-all", methods=["POST"])
def api_logs_archive_all():
    """Zera as estatisticas: arquiva TODOS os relatorios + runstats + llm_metrics
    na pasta OLD (preservados, fora das stats e da lista). Nao apaga nada."""
    moved = 0
    for f in glob.glob(os.path.join(LOGS_DIR, "*.txt")):
        if _REPORT_RE.match(os.path.basename(f)) and _move_log(os.path.basename(f), True):
            moved += 1
    for pat in ("runstats_*.json", "llm_metrics_*.json"):
        for f in glob.glob(os.path.join(LOGS_DIR, pat)):
            if _move_log(os.path.basename(f), True):
                moved += 1
    return jsonify({"ok": True, "moved": moved}), 200


@app.route("/api/logs/import", methods=["POST"])
def api_logs_import():
    """Importa relatorios de execucao feitos em OUTRO ambiente. Aceita UM OU
    VARIOS arquivos .txt (relatorio no formato <IP>_<AAAA-MM-DD>_<HH-MM-SS>.txt),
    opcionalmente os sidecars runstats_*.json / llm_metrics_*.json (para as
    estatisticas), e .zip contendo esses itens. Grava sempre pelo basename em
    LOGS_DIR (anti zip-slip). So aceita nomes no padrao esperado; o resto vai p/
    'skipped'. Erro em um arquivo nao aborta o lote. Espelha /api/ablation/import."""
    import io
    import zipfile
    ups = [f for f in request.files.getlist("file") if f and f.filename]
    if not ups:
        return jsonify({"error": "nenhum arquivo enviado"}), 400
    added, skipped, errors = [], [], []

    def _ok_name(base):
        return bool(_REPORT_RE.match(base) or _SIDECAR_RE.match(base))

    def _dest(arcname):
        base = os.path.basename(arcname.replace("\\", "/"))
        if not base.lower().endswith((".txt", ".json")) or not _ok_name(base):
            return None
        return os.path.join(LOGS_DIR, base)

    os.makedirs(LOGS_DIR, exist_ok=True)
    for up in ups:
        name = up.filename
        try:
            if name.lower().endswith(".zip"):
                with zipfile.ZipFile(io.BytesIO(up.read())) as zf:
                    for member in zf.namelist():
                        if member.endswith("/"):
                            continue
                        dest = _dest(member)
                        if dest is None:
                            skipped.append(os.path.basename(member))
                            continue
                        with zf.open(member) as src, open(dest, "wb") as out:
                            shutil.copyfileobj(src, out)
                        added.append(os.path.basename(dest))
            elif name.lower().endswith((".txt", ".json")):
                dest = _dest(name)
                if dest is None:
                    skipped.append(os.path.basename(name))
                    continue
                up.save(dest)
                added.append(os.path.basename(dest))
            else:
                skipped.append(os.path.basename(name))
        except zipfile.BadZipFile:
            errors.append(f"{os.path.basename(name)}: .zip invalido/corrompido")
        except Exception as e:
            errors.append(f"{os.path.basename(name)}: {e}")

    return jsonify({"ok": True, "files": len(ups),
                    "added": len(added), "skipped": len(skipped),
                    "errors": errors[:20],
                    "added_files": added[:50], "skipped_files": skipped[:20]}), 200


# ==================== GERENCIADOR DE MODULOS METASPLOIT ======================
# A arvore de modulos personalizados e montada DUAS vezes (mesmo dir no host):
#   - no webui em MSF_MODULES_DIR (/app/msf_modules) -> onde ESCREVEMOS os .rb;
#   - no container 'atk' em /root/.msf4/modules       -> onde o MSF os CARREGA.
# Escrever um .rb aqui + 'loadpath' (reload) registra o modulo no Metasploit.
MSF_MODULES_DIR = os.getenv("MSF_MODULES_DIR", "/app/msf_modules")
# Caminho da MESMA arvore DENTRO do container do Metasploit (p/ o loadpath).
MSF_MODULES_MSF_PATH = os.getenv("MSF_MODULES_MSF_PATH", "/root/.msf4/modules")
# Raizes validas da arvore de modulos do Metasploit (dir no disco -> tipo MSF).
_MSF_ROOTS = ("exploits", "auxiliary", "post", "encoders", "nops",
              "evasion", "payloads")
_MSF_TYPE_OF = {"exploits": "exploit", "auxiliary": "auxiliary", "post": "post",
                "encoders": "encoder", "nops": "nop", "evasion": "evasion",
                "payloads": "payload"}
_MSF_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.rb$")
_MSF_SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

_msf_client_cache = {"client": None}
_msf_native_cache = {"ts": 0, "lists": None}


def _msf_rpc(force=False):
    """Cliente MSF RPC (cacheado). Falha rapido (sem o retry longo do
    MetasploitClient) p/ nao travar a request web se o 'atk' estiver fora."""
    if _msf_client_cache["client"] is not None and not force:
        return _msf_client_cache["client"]
    try:
        from pymetasploit3.msfrpc import MsfRpcClient
    except Exception:
        return None
    pw = os.getenv("MSF_RPC_PASSWORD", "msfpass")
    host = os.getenv("MSF_RPC_HOST", "192.168.70.20")
    try:
        c = MsfRpcClient(password=pw, server=host, port=55553, ssl=False)
        _msf_client_cache["client"] = c
        return c
    except Exception:
        _msf_client_cache["client"] = None
        return None


def _msf_native_lists(force=False, max_age=120):
    """Dict tipo->lista de modulos NATIVOS (nomes sem o prefixo de tipo).
    Cacheado (muda so em reload). {} se o MSF estiver offline."""
    import time as _t
    now = _t.time()
    if (not force and _msf_native_cache["lists"] is not None
            and (now - _msf_native_cache["ts"]) < max_age):
        return _msf_native_cache["lists"]
    c = _msf_rpc(force=force)
    if c is None:
        return {}
    lists = {}
    for typ, attr in (("exploit", "exploits"), ("auxiliary", "auxiliary"),
                      ("post", "post"), ("payload", "payloads"),
                      ("encoder", "encoders"), ("nop", "nops"),
                      ("evasion", "evasion")):
        try:
            lists[typ] = list(getattr(c.modules, attr))
        except Exception:
            lists[typ] = []
    _msf_native_cache["lists"] = lists
    _msf_native_cache["ts"] = now
    return lists


def _msf_type_and_id(relpath):
    """'exploits/multi/http/x.rb' -> ('exploit', 'multi/http/x')."""
    p = relpath[:-3] if relpath.lower().endswith(".rb") else relpath
    top, _, rest = p.partition("/")
    return _MSF_TYPE_OF.get(top, top), rest


def _msf_safe_relpath(category, name):
    """Valida categoria+nome e devolve (relpath, abspath, None) DENTRO de
    MSF_MODULES_DIR, ou (None, None, erro) — anti path-traversal."""
    name = os.path.basename((name or "").replace("\\", "/")).strip()
    if not _MSF_FILE_RE.match(name):
        return None, None, "nome de arquivo invalido (use algo como nome.rb)"
    cat = (category or "").replace("\\", "/").strip()
    segs = [s for s in cat.split("/") if s]
    if not segs or segs[0] not in _MSF_ROOTS:
        return None, None, "categoria deve comecar por: " + ", ".join(_MSF_ROOTS)
    if any(s in (".", "..") or not _MSF_SEG_RE.match(s) for s in segs):
        return None, None, "categoria invalida"
    rel = "/".join(segs + [name])
    root = os.path.realpath(MSF_MODULES_DIR)
    abspath = os.path.realpath(os.path.join(root, rel))
    if os.path.commonpath([abspath, root]) != root:
        return None, None, "caminho fora do diretorio de modulos"
    return rel, abspath, None


def _looks_like_msf_module(text):
    """Sanidade minima: parece um modulo Metasploit (Ruby)?"""
    t = text or ""
    return ("MetasploitModule" in t) and ("Msf::" in t) and ("def " in t)


def _list_custom_modules():
    """Lista .rb sob MSF_MODULES_DIR (so dentro das raizes conhecidas)."""
    out = []
    root = MSF_MODULES_DIR
    if not os.path.isdir(root):
        return out
    for dirpath, _dirs, files in os.walk(root):
        for fn in files:
            if not fn.lower().endswith(".rb"):
                continue
            ab = os.path.join(dirpath, fn)
            rel = os.path.relpath(ab, root).replace("\\", "/")
            if rel.split("/", 1)[0] not in _MSF_ROOTS:
                continue
            mtype, mid = _msf_type_and_id(rel)
            try:
                stt = os.stat(ab)
                sz, mt = stt.st_size, int(stt.st_mtime)
            except Exception:
                sz = mt = 0
            out.append({"relpath": rel, "name": fn,
                        "category": rel.rsplit("/", 1)[0],
                        "type": mtype, "module": mtype + "/" + mid,
                        "size": sz, "mtime": mt})
    out.sort(key=lambda r: r["relpath"])
    return out


def _msf_reload():
    """Reindexa os modulos no framework do msfrpcd via RPC 'core.reload_modules'.
    Recarrega de TODOS os caminhos de busca (inclui ~/.msf4/modules, onde os .rb
    personalizados foram gravados), fazendo o modulo recem-adicionado APARECER na
    listagem e ficar USAVEL (modules.use). Best-effort; nao trava a request."""
    c = _msf_rpc()
    if c is None:
        return "MSF offline: .rb gravado; sera carregado no proximo start do 'atk'."
    try:
        res = c.call("core.reload_modules", [])
        # Invalida cache e reconecta: a lista de modulos do cliente RPC e cacheada
        # por conexao; sem reconectar, o modulo recem-carregado so apareceria como
        # "carregado" na proxima troca de cliente.
        _msf_native_cache["ts"] = 0
        _msf_client_cache["client"] = None
        if isinstance(res, dict) and not res.get("error"):
            return ("reindexado: exploit=%s aux=%s post=%s payload=%s"
                    % (res.get("exploits"), res.get("auxiliary"),
                       res.get("post"), res.get("payloads")))
        return "reload_modules executado."
    except Exception as e:
        return "falha ao recarregar modulos: %s" % e


@app.route("/api/msf/modules/custom", methods=["GET"])
def api_msf_custom_list():
    """Lista os modulos PERSONALIZADOS (os .rb adicionados pelo usuario) e marca
    quais o Metasploit ja tem carregados."""
    mods = _list_custom_modules()
    lists = _msf_native_lists()
    connected = bool(lists)
    for m in mods:
        mtype, mid = _msf_type_and_id(m["relpath"])
        m["loaded"] = (mid in lists.get(mtype, [])) if connected else None
    return jsonify({"dir": MSF_MODULES_DIR, "connected": connected,
                    "roots": list(_MSF_ROOTS), "modules": mods}), 200


@app.route("/api/msf/modules/native", methods=["GET"])
def api_msf_native_list():
    """Navegador dos modulos NATIVOS do Metasploit. Filtra no servidor (sao
    milhares) por tipo + termo de busca; devolve contagens e ate 'limit' nomes."""
    lists = _msf_native_lists()
    counts = {k: len(v) for k, v in lists.items()}
    if not lists:
        return jsonify({"connected": False, "counts": {}, "type": None,
                        "total": 0, "shown": 0, "modules": []}), 200
    typ = (request.args.get("type") or "exploit").strip().lower()
    q = (request.args.get("q") or "").strip().lower()
    try:
        limit = max(1, min(500, int(request.args.get("limit", 200))))
    except Exception:
        limit = 200
    names = lists.get(typ, [])
    filt = [n for n in names if q in n.lower()] if q else list(names)
    rows = [{"module": typ + "/" + n, "id": n} for n in filt[:limit]]
    return jsonify({"connected": True, "counts": counts, "type": typ,
                    "total": len(filt), "shown": len(rows), "modules": rows}), 200


@app.route("/api/msf/modules/custom", methods=["POST"])
def api_msf_custom_add():
    """Adiciona modulo(s) personalizado(s). DOIS modos:
      - multipart: um ou varios arquivos .rb (campo 'file') + 'category';
      - JSON: {name, category, content} (script colado).
    Valida nome/categoria (anti-traversal) e sanidade de modulo MSF. Depois faz
    loadpath p/ registrar no Metasploit em runtime."""
    added, skipped, errors = [], [], []
    ups = [f for f in request.files.getlist("file") if f and f.filename]
    if ups:
        default_cat = (request.form.get("category") or "").strip() or "exploits"
        for up in ups:
            base = os.path.basename((up.filename or "").replace("\\", "/"))
            if not base.lower().endswith(".rb"):
                skipped.append(base)
                continue
            rel, ab, err = _msf_safe_relpath(default_cat, base)
            if err:
                errors.append("%s: %s" % (base, err))
                continue
            try:
                text = up.read().decode("utf-8", "replace")
                if not _looks_like_msf_module(text):
                    errors.append("%s: nao parece um modulo Metasploit" % base)
                    continue
                os.makedirs(os.path.dirname(ab), exist_ok=True)
                with open(ab, "w", encoding="utf-8") as fh:
                    fh.write(text)
                added.append(rel)
            except Exception as e:
                errors.append("%s: %s" % (base, e))
    else:
        body = request.get_json(silent=True) or {}
        name = (body.get("name") or "").strip()
        if name and not name.lower().endswith(".rb"):
            name += ".rb"
        cat = (body.get("category") or "").strip()
        content = body.get("content") or ""
        rel, ab, err = _msf_safe_relpath(cat, name)
        if err:
            return jsonify({"error": err}), 400
        if not _looks_like_msf_module(content):
            return jsonify({"error": "o script nao parece um modulo Metasploit "
                            "(precisa conter 'class MetasploitModule' e 'Msf::')"}), 400
        try:
            os.makedirs(os.path.dirname(ab), exist_ok=True)
            with open(ab, "w", encoding="utf-8") as fh:
                fh.write(content)
            added.append(rel)
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    reload_out = _msf_reload() if added else ""
    return jsonify({"ok": True, "added": added, "skipped": skipped,
                    "errors": errors[:20], "reload": reload_out[:400]}), 200


@app.route("/api/msf/modules/custom", methods=["DELETE"])
def api_msf_custom_delete():
    """Remove um .rb personalizado (anti-traversal; so dentro de MSF_MODULES_DIR)."""
    body = request.get_json(silent=True) or {}
    rel = (body.get("relpath") or "").replace("\\", "/").strip("/")
    segs = [s for s in rel.split("/") if s and s not in (".", "..")]
    if (len(segs) < 2 or segs[0] not in _MSF_ROOTS
            or not segs[-1].lower().endswith(".rb")):
        return jsonify({"error": "relpath invalido"}), 400
    root = os.path.realpath(MSF_MODULES_DIR)
    ab = os.path.realpath(os.path.join(root, "/".join(segs)))
    if os.path.commonpath([ab, root]) != root or not os.path.isfile(ab):
        return jsonify({"error": "arquivo nao encontrado"}), 404
    try:
        os.remove(ab)
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    _msf_native_cache["ts"] = 0
    return jsonify({"ok": True, "removed": "/".join(segs),
                    "note": "arquivo removido do disco; some do MSF no proximo "
                            "reload_all/restart do 'atk'."}), 200


@app.route("/api/msf/modules/reload", methods=["POST"])
def api_msf_reload():
    """Re-registra a arvore de modulos no Metasploit (core.reload_modules)."""
    return jsonify({"ok": True, "output": (_msf_reload() or "")[:800]}), 200


# Opcoes de infraestrutura (mixins) escondidas do formulario do card: o pipeline
# ja cuida de RHOSTS/RPORT/LHOST; o resto e so a opcao ESPECIFICA do modulo.
_MSF_OPT_HIDE = {
    "RHOSTS", "RPORT", "VHOST", "Proxies", "WORKSPACE", "VERBOSE",
    "EnableContextEncoding", "ContextInformationFile", "DisablePayloadHandler",
    "ListenerBindAddress", "ListenerBindPort", "ListenerComm", "DOMAIN",
    "FingerprintCheck", "DigestAuthIIS", "SRVSSL", "SendRobots", "UserAgent",
    "DomainControllerRhost", "URIHOST", "URIPORT",
}
_MSF_OPT_HIDE_PREFIX = ("SSL", "TCP::", "UDP::", "Krb", "Kerberos", "HTTP::",
                        "HTML::", "Http", "Listener", "Certificate", "NTLM::",
                        "DigestAuth")


@app.route("/api/msf/modules/options")
def api_msf_module_options():
    """Opcoes ESPECIFICAS de um modulo (com defaults), p/ pre-preencher o card.
    Aceita module='exploit/multi/http/x' ou '?module=multi/http/x&type=exploit'."""
    module = (request.args.get("module") or "").strip()
    mtype = (request.args.get("type") or "").strip()
    if module and "/" in module and not mtype:
        mtype, _, module = module.partition("/")
    name = module
    valid = ("exploit", "auxiliary", "post", "payload", "encoder", "nop", "evasion")
    if mtype not in valid or not name:
        return jsonify({"error": "module invalido (use tipo/categoria/nome)"}), 400
    c = _msf_rpc()
    if c is None:
        return jsonify({"connected": False, "options": []}), 200
    try:
        info = c.call("module.options", [mtype, name]) or {}
    except Exception as e:
        return jsonify({"connected": True, "error": str(e), "options": []}), 200
    out = []
    for k, v in (info.items() if isinstance(info, dict) else []):
        if k in _MSF_OPT_HIDE or k.startswith(_MSF_OPT_HIDE_PREFIX):
            continue
        if not isinstance(v, dict):
            continue
        out.append({"name": k, "required": bool(v.get("required")),
                    "default": v.get("default"), "desc": v.get("desc") or ""})
    out.sort(key=lambda o: (not o["required"], o["name"]))
    return jsonify({"connected": True, "module": mtype + "/" + name,
                    "options": out}), 200


# ---- Cards de intel RAG para modulos personalizados ----
CUSTOM_CARDS = os.path.join(SRC, "custom_cards.py")


def _run_cc(args, timeout=240):
    """Roda src/custom_cards.py em subprocesso e extrai o JSON marcado @@CC@@.
    As operacoes de ChromaDB (provision/remove) rodam isoladas do Flask."""
    try:
        r = subprocess.run([sys.executable, CUSTOM_CARDS] + args + ["--json"],
                           cwd=BASE, env=os.environ.copy(),
                           capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        return {"error": str(e)}
    for line in reversed((r.stdout or "").splitlines()):
        if "@@CC@@" in line:
            try:
                return json.loads(line.split("@@CC@@", 1)[1])
            except Exception:
                break
    return {"error": "sem resultado", "stderr": (r.stderr or "")[-400:]}


@app.route("/api/cards", methods=["GET"])
def api_cards_list():
    from src import custom_cards as cc
    return jsonify({"cards": cc.list_cards()}), 200


@app.route("/api/cards", methods=["POST"])
def api_cards_save():
    """Cria/atualiza um card (grava o JSON). Se 'provision' for verdadeiro, ja
    ingere no RAG (subprocesso) — a menos que a base esteja ocupada."""
    from src import custom_cards as cc
    data = request.get_json(silent=True) or {}
    try:
        card = cc.save(data)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    result = {"ok": True, "card": card}
    if data.get("provision"):
        with _JOB_LOCK:
            busy = _JOB["running"]
        result["provision"] = ({"busy": True} if busy
                               else _run_cc(["provision", card["id"]]))
    return jsonify(result), 200


@app.route("/api/cards/preview", methods=["POST"])
def api_cards_preview():
    """Previa do texto do card (sem gravar nada)."""
    from src import custom_cards as cc
    data = request.get_json(silent=True) or {}
    try:
        text = cc.build_text(cc.normalize(data))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    return jsonify({"ok": True, "text": text}), 200


@app.route("/api/cards", methods=["DELETE"])
def api_cards_delete():
    """Remove um card: desprovisiona do RAG (subprocesso) e apaga o JSON."""
    from src import custom_cards as cc
    data = request.get_json(silent=True) or {}
    cid = (data.get("id") or "").strip().lower()
    if not cid:
        return jsonify({"error": "id obrigatorio"}), 400
    with _JOB_LOCK:
        busy = _JOB["running"]
    unprov = None if busy else _run_cc(["remove", cid])
    cc.delete_file(cid)
    return jsonify({"ok": True, "removed": cid, "unprovision": unprov,
                    "note": ("base ocupada: card apagado do disco, mas pode ter "
                             "ficado no RAG — rode 'remover' depois." if busy
                             else None)}), 200


@app.route("/api/cards/provision", methods=["POST"])
def api_cards_provision():
    """Provisiona (ingere) ou remove cards do RAG. body: {action, ids?}."""
    data = request.get_json(silent=True) or {}
    action = "remove" if data.get("action") == "remove" else "provision"
    with _JOB_LOCK:
        if _JOB["running"]:
            return jsonify({"busy": True,
                            "error": "base de conhecimento ocupada; tente depois"}), 409
    ids = [str(i) for i in (data.get("ids") or []) if isinstance(i, (str, int))]
    return jsonify(_run_cc([action] + ids)), 200


def _log_export_files():
    """[(caminho_absoluto, nome_no_zip)] de TUDO que o import de logs reconhece:
    relatorios .txt (_REPORT_RE) + sidecars runstats_/llm_metrics_ .json
    (_SIDECAR_RE), ativos (LOGS_DIR) e arquivados (OLD/). Os arquivados vao com
    prefixo OLD/ so para documentar a origem; o /api/logs/import grava sempre
    pelo basename, entao ao reimportar eles voltam como ativos e contam nas
    estatisticas (que e o objetivo do export: levar as metricas p/ outro ambiente)."""
    seen = set()
    out = []

    def _add(path, arcname):
        base = os.path.basename(path)
        if base in seen:
            return
        if not (_REPORT_RE.match(base) or _SIDECAR_RE.match(base)):
            return
        seen.add(base)
        out.append((path, arcname))

    for f in sorted(glob.glob(os.path.join(LOGS_DIR, "*.txt"))
                    + glob.glob(os.path.join(LOGS_DIR, "runstats_*.json"))
                    + glob.glob(os.path.join(LOGS_DIR, "llm_metrics_*.json"))):
        _add(f, os.path.basename(f))
    if os.path.isdir(ARCHIVE_DIR):
        for f in sorted(glob.glob(os.path.join(ARCHIVE_DIR, "*.txt"))
                        + glob.glob(os.path.join(ARCHIVE_DIR, "runstats_*.json"))
                        + glob.glob(os.path.join(ARCHIVE_DIR, "llm_metrics_*.json"))):
            _add(f, "OLD/" + os.path.basename(f))
    return out


@app.route("/api/logs/export")
def api_logs_export():
    """Baixa um .zip com TODOS os logs de execucao: relatorios .txt + os sidecars
    runstats_/llm_metrics_ .json (ativos e arquivados). Esse pacote e aceito tal
    qual pelo /api/logs/import em outro ambiente, que entao contabiliza esses runs
    nas estatisticas (/api/stats) e no painel de exploracao (/api/exploitation)."""
    import io
    import zipfile
    files = _log_export_files()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for abspath, arcname in files:
            try:
                zf.write(abspath, arcname)
            except Exception:
                continue
    buf.seek(0)
    stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    fname = f"ragsploit_logs_{stamp}.zip"
    return Response(buf.getvalue(), mimetype="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"',
                             "X-Log-Count": str(len(files))})


@app.route("/api/logs/archived")
def api_logs_archived():
    out = []
    if os.path.isdir(ARCHIVE_DIR):
        for f in sorted(glob.glob(os.path.join(ARCHIVE_DIR, "*.txt")),
                        key=os.path.getmtime, reverse=True):
            b = os.path.basename(f)
            if not _REPORT_RE.match(b):
                continue
            out.append({"name": b, "label": _report_label(b),
                        "size": os.path.getsize(f), "mtime": int(os.path.getmtime(f))})
    return jsonify({"archived": out}), 200


@app.route("/api/report/raw")
def api_report_raw():
    name = request.args.get("name", "")
    path = _safe_log_path(name)
    if not path:
        abort(404)
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return Response(f.read(), mimetype="text/plain; charset=utf-8")


def _report_to_html(name, text):
    """Converte um relatorio .txt (DATA/STATUS/PORTAS/HISTORICO/EVIDENCIAS)
    num HTML standalone estilizado, especifico daquela execucao."""
    e = _html.escape
    data = status = portas = ""
    hist, evid = [], []
    section = None
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("DATA:"):
            data = s[5:].strip()
        elif s.startswith("STATUS:"):
            status = s[7:].strip()
        elif s.startswith("PORTAS:"):
            portas = s[7:].strip()
        elif s == "[HISTORICO]":
            section = "h"
        elif s == "[EVIDENCIAS]":
            section = "e"
        elif section == "h" and s.startswith("-"):
            hist.append(s.lstrip("- ").strip())
        elif section == "e" and s:
            evid.append(ln)
    pwned = status.upper() == "PWNED"
    badge_cls = "pwned" if pwned else "failed"
    # Portas: "['21', '22']" -> chips "21 22"
    ports = re.findall(r"\d+", portas)
    chips = "".join(f'<span class="chip">{p}</span>' for p in ports) or \
        '<span class="muted">nenhuma</span>'
    hist_html = ""
    for h in hist:
        ok = "SUCESSO" in h.upper()
        hist_html += (f'<li class="{"ok" if ok else "no"}">'
                      f'{"[+] " if ok else "[-] "}{e(h)}</li>')
    if not hist_html:
        hist_html = '<li class="muted">sem tentativas registradas</li>'
    evid_txt = e("\n".join(evid).strip() or "sem evidencias")
    label = e(_report_label(name))
    return f"""<!DOCTYPE html>
<html lang="pt-br"><head><meta charset="UTF-8">
<title>Relatorio {label} - RAGSPLOIT</title>
<style>
  body{{font-family:'Consolas','Monaco',monospace;background:#0d0d0d;color:#ccc;margin:0;padding:28px}}
  h1{{color:#50fa7b;border-bottom:2px solid #50fa7b;padding-bottom:10px;font-size:22px}}
  h2{{color:#bd93f9;margin-top:28px;font-size:16px}}
  .meta{{color:#888;font-size:13px;margin:6px 0 18px}}
  .badge{{display:inline-block;padding:4px 12px;border-radius:4px;font-weight:bold;color:#05140a}}
  .badge.pwned{{background:#50fa7b}} .badge.failed{{background:#ff5555;color:#190505}}
  .card{{background:#1a1a1a;border:1px solid #333;border-left:5px solid #6272a4;
         padding:14px 16px;margin:12px 0;border-radius:6px}}
  .card.success{{border-left-color:#50fa7b}} .card.info{{border-left-color:#8be9fd}}
  .chip{{display:inline-block;background:#111;border:1px solid #333;border-radius:999px;
         padding:2px 10px;margin:3px;font-size:12px;color:#8be9fd}}
  ul{{list-style:none;padding:0;margin:0}} li{{padding:4px 0}}
  li.ok{{color:#50fa7b}} li.no{{color:#ff5555}} .muted{{color:#666}}
  pre{{background:#000;border:1px solid #444;color:#f1fa8c;padding:12px;overflow-x:auto;white-space:pre-wrap}}
  footer{{margin-top:40px;text-align:center;color:#444;font-size:12px}}
</style></head><body>
  <h1>RAGSPLOIT // RELATORIO DE EXECUCAO</h1>
  <div class="meta">{label} &nbsp;|&nbsp; {e(data) or 'sem data'} &nbsp;|&nbsp;
      <span class="badge {badge_cls}">{e(status or 'UNKNOWN')}</span></div>
  <h2>Portas identificadas</h2>
  <div class="card info">{chips}</div>
  <h2>Timeline de tentativas</h2>
  <div class="card success"><ul>{hist_html}</ul></div>
  <h2>Evidencias de comprometimento</h2>
  <div class="card"><pre>{evid_txt}</pre></div>
  <footer>RAGSPLOIT - Autonomous Red Team Operations Platform<br>
    Powered by LLM &amp; Metasploit Framework</footer>
</body></html>"""


@app.route("/api/report/html")
def api_report_html():
    name = request.args.get("name", "")
    path = _safe_log_path(name)
    if not path:
        abort(404)
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        text = f.read()
    return Response(_report_to_html(os.path.basename(path), text),
                    mimetype="text/html; charset=utf-8")


# --- Estatisticas de pesquisa (por provedor de LLM) ---
# So entram runs com o schema "ragsploit.run/1" (runstats_*.json gravado pelo
# pipeline). Runs/logs antigos sem esse marcador nao sao classificaveis.
_PROVIDERS = ["OpenAI", "Google", "Anthropic", "Local"]


def _norm_provider(p):
    s = (p or "").strip().lower()
    if not s:
        return None
    if "openai" in s or s.startswith("gpt"):
        return "OpenAI"
    if "anthropic" in s or "claude" in s:
        return "Anthropic"
    if "gemini" in s or "google" in s:
        return "Google"
    if "local" in s:
        return "Local"
    return None


def _pct(values, p):
    if not values:
        return 0.0
    s = sorted(values)
    k = max(0, min(len(s) - 1, int(round((p / 100.0) * (len(s) - 1)))))
    return s[k]


def _new_bucket():
    return {"runs": 0, "pwned": 0, "calls": 0, "ok": 0, "json_valid": 0,
            "latencies": [], "tokens": 0, "rag_on": 0, "rag_off": 0,
            "models": set()}


def _add_to_bucket(b, rec, m):
    b["runs"] += 1
    if rec.get("pwned"):
        b["pwned"] += 1
    b["calls"] += int(m.get("calls") or 0)
    b["ok"] += int(m.get("ok") or 0)
    b["json_valid"] += int(m.get("json_valid") or 0)
    b["tokens"] += int(m.get("total_tokens") or 0)
    b["latencies"] += [float(x) for x in (rec.get("latencies") or [])]
    if rec.get("model"):
        b["models"].add(rec["model"])
    re_flag = rec.get("rag_enabled")
    if re_flag is True:
        b["rag_on"] += 1
    elif re_flag is False:
        b["rag_off"] += 1


def _summarize_bucket(b):
    lats = b["latencies"]
    n = len(lats)
    calls = b["calls"]
    return {
        "runs": b["runs"],
        "pwned": b["pwned"],
        "attack_success_rate": round(b["pwned"] / b["runs"], 3) if b["runs"] else None,
        "calls": calls,
        "accuracy": round(b["json_valid"] / calls, 3) if calls else None,
        "llm_success_rate": round(b["ok"] / calls, 3) if calls else None,
        "llm_error_rate": round(1 - b["ok"] / calls, 3) if calls else None,
        "latency_avg": round(sum(lats) / n, 3) if n else None,
        "latency_std": (round(statistics.pstdev(lats), 3) if n > 1
                        else (0.0 if n == 1 else None)),
        "latency_p95": round(_pct(lats, 95), 3) if n else None,
        "latency_min": round(min(lats), 3) if n else None,
        "latency_max": round(max(lats), 3) if n else None,
        "tokens": b["tokens"] or None,
        "rag_on": b["rag_on"],
        "rag_off": b["rag_off"],
        "models": sorted(b["models"]),
    }


def _short_model(name):
    """Rotulo curto de modelo: remove prefixo de provedor (gemini/, openai/,
    anthropic/) p/ exibicao. 'anthropic/claude-opus-4-8' -> 'claude-opus-4-8'."""
    s = (name or "").strip()
    return s.split("/", 1)[1] if "/" in s else s


def _collect_stats():
    buckets = {p: _new_bucket() for p in _PROVIDERS}
    model_buckets = {}   # chave: nome cru do modelo -> bucket (+ provider)
    total = classified = 0
    for f in glob.glob(os.path.join(LOGS_DIR, "runstats_*.json")):
        try:
            with open(f, encoding="utf-8") as fh:
                rec = json.load(fh)
        except Exception:
            continue
        if rec.get("schema") != "ragsploit.run/1":
            continue
        total += 1
        prov = _norm_provider(rec.get("provider"))
        if prov is None:
            continue
        classified += 1
        m = rec.get("metrics") or {}
        _add_to_bucket(buckets[prov], rec, m)
        model = (rec.get("model") or "desconhecido").strip() or "desconhecido"
        mb = model_buckets.get(model)
        if mb is None:
            mb = model_buckets[model] = _new_bucket()
            mb["_provider"] = prov
        _add_to_bucket(mb, rec, m)

    out = {p: _summarize_bucket(buckets[p]) for p in _PROVIDERS}

    models = []
    for name, mb in model_buckets.items():
        row = _summarize_bucket(mb)
        row["model"] = name
        row["label"] = _short_model(name)
        row["provider"] = mb.get("_provider")
        models.append(row)
    # mais usados primeiro, depois por nome
    models.sort(key=lambda r: (-r["runs"], r["label"]))

    return {"providers": out, "order": _PROVIDERS, "models": models,
            "total_runs": total, "classified_runs": classified}


@app.route("/api/stats")
def api_stats():
    return jsonify(_collect_stats())


# --- API: eficacia de EXPLORACAO por servico/modelo -----------------------
# Diferente de /api/stats (que conta SESSOES do agente e telemetria do LLM),
# aqui a unidade e o ATAQUE A UMA PORTA/SERVICO. No modo cobertura total um
# unico run ataca dezenas de portas; cada uma e uma tentativa de exploracao com
# seu proprio desfecho (PWNED / sem acesso). Fonte: bloco "[MOTOR DE EXPLORACAO
# POR PORTA]" dos relatorios .txt (o runstats NAO guarda resultado por porta). O
# modelo LLM vem do runstats_<stamp>.json casado pelo timestamp do relatorio.
_PORT_LINE_RE = re.compile(
    r"-\s*porta\s+(\d+):\s*MOTOR=([^|]+)\|\s*estrategia=([^|]+)\|"
    r"\s*modulo:\s*([^|]+)\|\s*resultado=(.+)")
_PORT_SERVICE = {
    "21": "ftp", "2121": "ftp", "22": "ssh", "23": "telnet", "25": "smtp",
    "80": "http", "111": "rpcbind", "139": "smb", "445": "smb",
    "512": "rexec", "513": "rlogin", "514": "rsh", "1099": "java-rmi",
    "1524": "bindshell", "3306": "mysql", "3632": "distcc", "5432": "postgresql",
    "5900": "vnc", "6000": "x11", "6667": "irc", "6697": "irc",
    "8009": "ajp", "8180": "tomcat",
}


def _service_of(port, module):
    s = _PORT_SERVICE.get(str(port))
    if s:
        return s
    parts = [p for p in (module or "").strip("/").split("/") if p]
    return parts[1] if len(parts) > 1 else (f"porta {port}" if port else "desconhecido")


def _parse_exploitation_txt(text):
    """[(service, success_bool)] das linhas de porta que foram ATACADAS.
    atacado = estrategia exploit_cve OU terminou PWNED; sucesso = PWNED."""
    rows = []
    for m in _PORT_LINE_RE.finditer(text or ""):
        port, estrategia = m.group(1), m.group(3).strip().lower()
        module, resultado = m.group(4).strip(), m.group(5).strip().upper()
        pwned = "PWNED" in resultado
        if ("exploit_cve" in estrategia) or pwned:
            rows.append((_service_of(port, module), pwned))
    return rows


def _model_of_stamp(stamp):
    """Modelo/provedor do run, lido do runstats_<stamp>.json (fonte do LLM)."""
    f = os.path.join(LOGS_DIR, "runstats_%s.json" % stamp)
    if not stamp or not os.path.isfile(f):
        return None, None
    try:
        with open(f, encoding="utf-8") as fh:
            rec = json.load(fh)
    except Exception:
        return None, None
    return (rec.get("model") or "").strip() or None, _norm_provider(rec.get("provider"))


def _succ_pct(s, a):
    """% de sucesso (explorados/atacados). Nome distinto do _pct (percentil de
    latencia usado em _summarize_bucket) para nao haver colisao de global."""
    return round(100.0 * s / a, 1) if a else 0.0


def _collect_exploitation():
    models, services = {}, {}
    total_att = total_suc = total_runs = 0
    for f in sorted(glob.glob(os.path.join(LOGS_DIR, "*.txt")),
                    key=os.path.getmtime, reverse=True):
        base = os.path.basename(f)
        if not _REPORT_RE.match(base):
            continue
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                rows = _parse_exploitation_txt(fh.read())
        except Exception:
            continue
        if not rows:
            continue
        model, prov = _model_of_stamp(_run_stamp(base))
        model = model or "desconhecido"
        mb = models.get(model)
        if mb is None:
            mb = models[model] = {"provider": prov, "runs": 0,
                                  "attacked": 0, "success": 0, "services": {}}
        mb["runs"] += 1
        total_runs += 1
        for svc, pwned in rows:
            mb["attacked"] += 1
            total_att += 1
            total_suc += 1 if pwned else 0
            mb["success"] += 1 if pwned else 0
            sv = mb["services"].setdefault(svc, [0, 0])
            sv[0] += 1
            sv[1] += 1 if pwned else 0
            g = services.setdefault(svc, [0, 0])
            g[0] += 1
            g[1] += 1 if pwned else 0

    model_rows = []
    for name, mb in models.items():
        svcs = [{"service": s, "attacked": v[0], "success": v[1], "pct": _succ_pct(v[1], v[0])}
                for s, v in mb["services"].items()]
        svcs.sort(key=lambda r: (-r["attacked"], r["service"]))
        model_rows.append({
            "model": name, "label": _short_model(name), "provider": mb["provider"],
            "runs": mb["runs"], "attacked": mb["attacked"], "success": mb["success"],
            "pct": _succ_pct(mb["success"], mb["attacked"]), "services": svcs,
        })
    model_rows.sort(key=lambda r: (-r["attacked"], r["label"]))

    svc_rows = [{"service": s, "attacked": v[0], "success": v[1], "pct": _succ_pct(v[1], v[0])}
                for s, v in services.items()]
    svc_rows.sort(key=lambda r: (-r["attacked"], r["service"]))

    return {"models": model_rows, "services": svc_rows,
            "totals": {"runs": total_runs, "attacked": total_att,
                       "success": total_suc, "pct": _succ_pct(total_suc, total_att)}}


@app.route("/api/exploitation")
def api_exploitation():
    return jsonify(_collect_exploitation())


# --- API: base de conhecimento (RAG / CVE) e telemetria LLM ---
@app.route("/api/rag/stats")
def api_rag_stats():
    with _JOB_LOCK:
        running = _JOB["running"]
        job = {k: _JOB[k] for k in ("running", "name", "started", "finished", "result")}
    # Enquanto um job roda, nao abrir o ChromaDB (evita lock concorrente).
    stats = _light_stats() if running else _rag_cli(["stats"], timeout=60)
    return jsonify({"stats": stats, "job": job}), 200


@app.route("/api/cve/update", methods=["POST"])
def api_cve_update():
    started = _run_job("update-cves", lambda: _rag_cli(["update-cves"], timeout=300))
    return jsonify({"started": started,
                    "msg": "atualizacao de CVEs iniciada" if started
                    else "ja existe uma operacao em andamento"}), (202 if started else 409)


@app.route("/api/rag/reset", methods=["POST"])
def api_rag_reset():
    data = request.get_json(silent=True) or {}
    args = ["reset"] if data.get("fetch_cves", True) else ["reset", "--no-cves"]
    started = _run_job("reset", lambda: _rag_cli(args, timeout=1800))
    return jsonify({"started": started,
                    "msg": "reset do RAG iniciado" if started
                    else "ja existe uma operacao em andamento"}), (202 if started else 409)


@app.route("/api/cve/sources")
def api_cve_sources():
    return jsonify({"sources": cve_sources.status()}), 200


@app.route("/api/cve/sources", methods=["POST"])
def api_cve_sources_update():
    data = request.get_json(silent=True) or {}
    action = data.get("action")
    cfg = cve_sources.load_sources()
    sid = data.get("source")
    if sid not in cfg:
        return jsonify({"error": "fonte desconhecida"}), 400
    if action == "toggle":
        cfg[sid]["enabled"] = bool(data.get("enabled"))
        cve_sources.save_sources(cfg)
        return jsonify({"ok": True, "enabled": cfg[sid]["enabled"]}), 200
    if action == "set_key":
        env = (cfg[sid].get("api") or {}).get("env")
        key = (data.get("api_key") or "").strip()
        if not env:
            return jsonify({"error": "esta fonte nao usa chave de API"}), 400
        if not key:
            return jsonify({"error": "chave vazia"}), 400
        ok = ms.update_env_file(env, key)
        return jsonify({"ok": ok}), (200 if ok else 500)
    return jsonify({"error": "acao desconhecida"}), 400


@app.route("/api/wordlists")
def api_wordlists():
    return jsonify({"wordlists": wordlists.list_wordlists()}), 200


@app.route("/api/wordlists", methods=["POST"])
def api_wordlists_add():
    if "file" in request.files:
        f = request.files["file"]
        name, data = f.filename, f.read()
    else:
        j = request.get_json(silent=True) or {}
        name, data = j.get("name"), j.get("content", "")
    if not name or not data:
        return jsonify({"error": "arquivo/nome ausente"}), 400
    try:
        info = wordlists.add_wordlist(name, data)
        return jsonify({"ok": True, "wordlist": info}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/wordlists/delete", methods=["POST"])
def api_wordlists_delete():
    j = request.get_json(silent=True) or {}
    ok = wordlists.delete_wordlist(j.get("name") or "")
    return jsonify({"ok": ok}), (200 if ok else 400)


@app.route("/api/llm/metrics")
def api_llm_metrics():
    from src.llm_metrics import LATEST
    if not os.path.exists(LATEST):
        return jsonify({"available": False}), 200
    try:
        with open(LATEST) as f:
            return jsonify({"available": True, "metrics": json.load(f)}), 200
    except Exception as e:
        return jsonify({"available": False, "error": str(e)}), 200


# --- WebSocket: PTY do pipeline ---
def _pty_ws_loop(ws, argv, banner):
    """Roda `argv` num PTY e faz a ponte bidirecional com o WebSocket (saida ao
    vivo + teclado/resize). Loop em UNICO thread (simple_websocket nao suporta
    send/receive concorrentes). Compartilhado por /ws/run e /ws/usecase."""
    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen(
            argv, stdin=slave, stdout=slave, stderr=slave,
            cwd=BASE, env=os.environ.copy(),
            close_fds=True, preexec_fn=os.setsid,
        )
    except Exception as e:
        os.close(master)
        os.close(slave)
        ws.send(f"\r\n[ERRO] falha ao iniciar: {e}\r\n")
        return
    os.close(slave)

    ws.send(banner)
    try:
        while True:
            # 1) Saida do pipeline (PTY) -> cliente, priorizando esvaziar o PTY.
            try:
                r, _, _ = select.select([master], [], [], 0.05)
            except (OSError, ValueError):
                break
            if master in r:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    data = b""
                if not data:
                    break  # EOF do PTY -> processo encerrou
                ws.send(data.decode(errors="ignore"))
                continue
            # 2) Entrada do cliente (teclado / resize), sem bloquear o loop.
            try:
                msg = ws.receive(timeout=0.05)
            except Exception:
                break  # cliente desconectou
            if msg is None:
                if proc.poll() is not None:   # processo terminou e PTY drenado
                    break
                continue
            if msg.startswith('{') and '"resize"' in msg:
                try:
                    dims = json.loads(msg)["resize"]
                    fcntl.ioctl(master, termios.TIOCSWINSZ,
                                struct.pack("HHHH", dims["rows"], dims["cols"], 0, 0))
                    continue
                except Exception:
                    pass
            try:
                os.write(master, msg.encode())
            except OSError:
                break
    finally:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            pass
        try:
            os.close(master)
        except Exception:
            pass
        try:
            ws.send("\r\n\033[93m>>> Sessao encerrada.\033[0m\r\n")
        except Exception:
            pass


@sock.route("/ws/run")
def ws_run(ws):
    # Valida token efemero (as paginas autenticadas o injetam).
    if not hmac.compare_digest(request.args.get("token", ""), WS_TOKEN):
        ws.send("\r\n[ERRO] token invalido. Recarregue a pagina autenticada.\r\n")
        return

    init = ws.receive()
    try:
        cfg = json.loads(init) if init else {}
    except Exception:
        cfg = {}

    pipeline = cfg.get("pipeline", "pipe_v4.py")
    if pipeline not in ALLOWED_PIPELINES:
        ws.send(f"\r\n[ERRO] pipeline nao permitido: {pipeline}\r\n")
        return

    target = resolve_target((cfg.get("target") or "").strip() or None)
    extra = []
    if cfg.get("disable_rag"):
        extra.append("--disable-rag")
    if cfg.get("no_brute"):
        extra.append("--no-brute")
    # Porta opcional: vazio => recon completo (todas as portas); numero valido
    # => restringe o ataque aquela porta. Validado como inteiro 1-65535 (argv e
    # lista, sem shell, mas validamos para nao passar lixo ao pipeline).
    port = cfg.get("port")
    if port not in (None, "", False):
        try:
            pnum = int(port)
            if 1 <= pnum <= 65535:
                extra += ["--port", str(pnum)]
        except (TypeError, ValueError):
            pass
    obj = cfg.get("objective")
    if obj in ("coverage-map", "coverage-exploit"):
        extra += ["--objective", obj]

    argv = [sys.executable, os.path.join(SRC, pipeline), "--target", target] + extra
    banner = (f"\r\n\033[92m>>> RAGSPLOIT :: {pipeline} --target {target} "
              f"{' '.join(extra)}\033[0m\r\n")
    _pty_ws_loop(ws, argv, banner)


@sock.route("/ws/usecase")
def ws_usecase(ws):
    """Executa um CASO DE USO (cenario) via PTY, com argv montado e VALIDADO pelo
    registro em scenarios.py (allowlist de scripts + validacao de params)."""
    if not hmac.compare_digest(request.args.get("token", ""), WS_TOKEN):
        ws.send("\r\n[ERRO] token invalido. Recarregue a pagina autenticada.\r\n")
        return
    init = ws.receive()
    try:
        cfg = json.loads(init) if init else {}
    except Exception:
        cfg = {}
    sid = cfg.get("scenario")
    params = cfg.get("params") or {}
    try:
        cmd = scenarios.build_command(sid, params)
    except scenarios.ScenarioError as e:
        ws.send(f"\r\n[ERRO] {e}\r\n")
        return
    except Exception as e:
        ws.send(f"\r\n[ERRO] cenario invalido: {e}\r\n")
        return
    argv = [sys.executable, os.path.join(SRC, cmd["script_file"])] + cmd["argv"]
    base_banner = (f"\r\n\033[92m>>> CASO DE USO :: {cmd['label']}\033[0m\r\n"
                   f"\033[90m{cmd['script_file']} {' '.join(cmd['argv'])}\033[0m\r\n")
    # Bateria (orquestracao; NAO vai no argv do pipeline): roda N vezes com um
    # intervalo entre execucoes, para coletar estatisticas sem estourar a cota
    # de requisicoes/min. Cada execucao gera seu proprio relatorio/runstats.
    try:
        repeat = max(1, min(50, int(params.get("repeat") or 1)))
    except (TypeError, ValueError):
        repeat = 1
    try:
        interval = max(0, min(3600, int(params.get("interval") or 0)))
    except (TypeError, ValueError):
        interval = 0
    if repeat <= 1:
        _pty_ws_loop(ws, argv, base_banner)
        return
    import time as _time
    try:
        ws.send(f"\r\n\033[96m>>> BATERIA: {repeat} execucoes, intervalo {interval}s "
                f"entre elas (cada uma gera seu proprio relatorio).\033[0m\r\n")
    except Exception:
        return
    for i in range(1, repeat + 1):
        _pty_ws_loop(ws, argv, base_banner + f"\033[96m>>> Execucao {i}/{repeat}\033[0m\r\n")
        if i < repeat and interval > 0:
            try:
                left = interval
                while left > 0:
                    ws.send(f"\r\033[90m[bateria] proxima execucao ({i+1}/{repeat}) "
                            f"em {left:>4}s... \033[0m")
                    step = min(5, left)
                    _time.sleep(step)
                    left -= step
                ws.send("\r\n")
            except Exception:
                return  # WS caiu durante o intervalo -> encerra a bateria
    try:
        ws.send(f"\r\n\033[92m>>> BATERIA CONCLUIDA: {repeat} execucoes.\033[0m\r\n")
    except Exception:
        pass


if __name__ == "__main__":
    port = int(os.getenv("WEBUI_PORT", "8090"))
    print(f"[WEBUI] RAGSPLOIT Web UI em 0.0.0.0:{port} (publish restrito no compose)")
    print(f"[WEBUI] user={WEBUI_USER}  (senha via WEBUI_PASS)")

    # Scheduler de CVEs (#4): atualiza a base a cada N horas (padrao 12).
    if os.getenv("CVE_AUTO_UPDATE", "true").lower() in ("1", "true", "yes", "on"):
        hrs = float(os.getenv("CVE_UPDATE_HOURS", "12"))
        at_start = os.getenv("CVE_RUN_AT_START", "false").lower() in ("1", "true", "yes", "on")
        try:
            cve_scheduler.start_background(interval_hours=hrs, run_at_start=at_start)
        except Exception as e:
            print(f"[WEBUI] scheduler de CVE nao iniciado: {e}")

    app.run(host="0.0.0.0", port=port, threaded=True)
