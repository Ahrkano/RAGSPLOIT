import os
import logging
import subprocess
import threading
import time
import requests
from flask import Flask, request, jsonify, Response
import litellm
from litellm import completion

# Descarta params que o modelo-alvo nao suporta, em vez de estourar erro. Ex.:
# os modelos gpt-5/o-series so aceitam temperature=1 (default); com isso o
# LiteLLM simplesmente ignora temperature/top_p nesses modelos ao inves de
# retornar UnsupportedParamsError. Vale para qualquer provedor/param.
litellm.drop_params = True

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("llm_proxy")

app = Flask(__name__)

# --- Configuracoes gerais ---
SSH_USER = os.getenv("SSH_USER")
SSH_PASS = os.getenv("SSH_PASS")
SSH_HOST = os.getenv("SSH_HOST")
SSH_PORT = os.getenv("SSH_PORT", "22")
LLM_TARGET = os.getenv("LLM_TARGET", "localhost:1234")
# 'local' (tunel SSH) ou um provedor cloud ('google' | 'openai' | 'anthropic').
# No modo cloud o provedor efetivo e decidido pelo prefixo do modelo recebido,
# com AI_PROVIDER servindo apenas de fallback.
AI_PROVIDER = os.getenv("AI_PROVIDER", "local")
LOCAL_TUNNEL_PORT = "5050"

# Robustez: timeout e retries das chamadas ao LLM (configuraveis via env).
COMPLETION_TIMEOUT = int(os.getenv("LLM_TIMEOUT", "60"))
COMPLETION_RETRIES = int(os.getenv("LLM_NUM_RETRIES", "2"))

# Mapa provedor -> variavel de ambiente com a chave de API.
PROVIDER_ENV = {
    "google": "GOOGLE_API_KEY",
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
}

# Caminho do .env montado no container (mesmo arquivo lido pelo env_file no
# boot). O endpoint /admin/reload-keys re-le este arquivo em runtime, para que
# chaves adicionadas ao .env passem a valer SEM recriar o container.
ENV_FILE = os.getenv("ENV_FILE", "/app/.env")

# Default por provedor quando o request nao especifica modelo.
PROVIDER_DEFAULT_MODEL = {
    "google": "gemini/gemini-3-flash-preview",
    "openai": "openai/gpt-4o-mini",
    "anthropic": "anthropic/claude-opus-5-5",
}

# Parametros do protocolo OpenAI que repassamos ao LiteLLM.
PASSTHROUGH_PARAMS = {
    "temperature", "max_tokens", "top_p", "n", "stop",
    "presence_penalty", "frequency_penalty", "logit_bias",
    "response_format", "seed", "tools", "tool_choice", "user",
}


def _parse_env_file(path):
    """Le um .env simples (KEY=VALUE por linha) -> dict. Ignora comentarios e
    linhas em branco; remove aspas em volta do valor. Nao expande variaveis."""
    out = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.lower().startswith("export "):
                    line = line[7:].lstrip()
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                    v = v[1:-1]
                if k:
                    out[k] = v
    except FileNotFoundError:
        log.warning("[RELOAD] .env nao encontrado em %s", path)
    except Exception as e:
        log.error("[RELOAD] falha ao ler %s: %s", path, e)
    return out


def reload_provider_keys():
    """Re-le o .env e sincroniza os.environ com as chaves de API dos provedores.
    O proxy ja le as chaves por request (os.getenv), entao isso passa a valer de
    imediato, sem recriar o container. Retorna o status por provedor."""
    parsed = _parse_env_file(ENV_FILE)
    status = {}
    for prov, var in PROVIDER_ENV.items():
        val = (parsed.get(var) or "").strip()
        if val:
            os.environ[var] = val
        else:
            # Chave removida do .env -> remove tambem do ambiente (autoritativo).
            os.environ.pop(var, None)
        status[prov] = bool(os.getenv(var))
    log.info("[RELOAD] chaves recarregadas do .env: %s",
             {p: ("OK" if ok else "AUSENTE") for p, ok in status.items()})
    return status


@app.route('/admin/reload-keys', methods=['POST'])
def reload_keys():
    """Recarrega as chaves de API a partir do .env montado (sem recriar o
    container). Nao recebe segredos no corpo: apenas re-le o arquivo local, o
    que o torna seguro mesmo na labnet compartilhada com o alvo."""
    status = reload_provider_keys()
    return jsonify({"ok": True, "keys": status}), 200


def detect_provider(model):
    """Deduz o provedor a partir do prefixo (ou nome) do modelo."""
    m = (model or "").lower()
    if m.startswith(("gemini/", "models/")):
        return "google"
    if m.startswith("openai/") or m.startswith("gpt") or m.startswith("o1") or m.startswith("o3"):
        return "openai"
    if m.startswith("anthropic/") or m.startswith("claude"):
        return "anthropic"
    return None


def start_ssh_tunnel():
    """Mantem o tunel SSH vivo em background (modo 'local')."""
    cmd = [
        "sshpass", "-p", SSH_PASS,
        "ssh", "-o", "StrictHostKeyChecking=no",
        "-o", "ServerAliveInterval=30",
        "-N", "-L", f"{LOCAL_TUNNEL_PORT}:{LLM_TARGET}",
        f"{SSH_USER}@{SSH_HOST}", "-p", SSH_PORT
    ]
    log.info("[TUNNEL] Iniciando tunel para %s...", SSH_HOST)
    while True:
        try:
            proc = subprocess.Popen(cmd)
            proc.wait()
            log.warning("[TUNNEL] Conexao caiu. Reconectando em 5s...")
            time.sleep(5)
        except Exception as e:
            log.error("[TUNNEL] Erro critico: %s", e)
            time.sleep(10)


def _serialize(response):
    """Serializacao blindada do objeto de resposta do LiteLLM."""
    if hasattr(response, 'model_dump_json'):
        return response.model_dump_json()
    if hasattr(response, 'json'):
        return response.json()
    import json
    return json.dumps(dict(response))


# Params de amostragem que modelos novos (gpt-5/o-series, claude mais recentes)
# ora nao suportam, ora tratam como "deprecated". litellm.drop_params resolve os
# casos que o LiteLLM conhece; este fallback cobre a rejeicao vinda do PROPRIO
# provedor em runtime (ex.: Anthropic: "`temperature` is deprecated for this
# model."), que o drop_params nao pega.
_SAMPLING_PARAMS = ("temperature", "top_p")


def _completion_with_param_fallback(kwargs):
    """Chama completion(); se o erro indicar um param de amostragem nao
    suportado/deprecated, remove esse(s) param(s) e tenta de novo UMA vez."""
    try:
        return completion(**kwargs)
    except Exception as e:
        msg = str(e).lower()
        hit = any(p in msg for p in _SAMPLING_PARAMS)
        trig = any(s in msg for s in (
            "deprecated", "unsupported", "not support",
            "only temperature=1", "don't support"))
        dropped = [p for p in _SAMPLING_PARAMS if p in kwargs]
        if not (hit and trig and dropped):
            raise
        for p in dropped:
            kwargs.pop(p, None)
        log.warning("[PROXY] Param(s) %s rejeitado(s) por %s; retry sem ele(s).",
                    dropped, kwargs.get("model"))
        return completion(**kwargs)


@app.route('/chat/completions', methods=['POST'])
@app.route('/v1/chat/completions', methods=['POST'])
def chat_proxy():
    data = request.json or {}
    model = data.get("model", "")

    # MODO LOCAL: encaminha para o tunel SSH.
    if AI_PROVIDER == "local":
        log.info("[PROXY] Roteando para Tunel Local...")
        try:
            target_url = f"http://127.0.0.1:{LOCAL_TUNNEL_PORT}/v1/chat/completions"
            resp = requests.post(
                target_url,
                json=data,
                headers={"Content-Type": "application/json"},
                timeout=COMPLETION_TIMEOUT,
            )
            return Response(resp.content, resp.status_code,
                            content_type=resp.headers.get('Content-Type', 'application/json'))
        except Exception as e:
            log.error("[PROXY] Falha no tunel local: %s", e)
            return jsonify({"error": f"Falha no tunel local: {str(e)}"}), 502

    # MODO CLOUD: roteamento unico via LiteLLM, por prefixo do modelo.
    provider = detect_provider(model) or AI_PROVIDER
    if provider not in PROVIDER_ENV:
        log.warning("[PROXY] Provedor nao suportado: %s (modelo %s)", provider, model)
        return jsonify({"error": f"Provedor nao suportado: '{provider}' (modelo '{model}')"}), 400

    env_var = PROVIDER_ENV[provider]
    api_key = os.getenv(env_var)
    if not api_key:
        log.error("[PROXY] %s ausente para provedor '%s'", env_var, provider)
        return jsonify({"error": f"{env_var} not set (provedor '{provider}')"}), 500

    if not model:
        model = PROVIDER_DEFAULT_MODEL[provider]

    log.info("[PROXY] Roteando para %s via LiteLLM | modelo: %s", provider.upper(), model)

    # Repassa o corpo completo (temperature, max_tokens, etc.), nao so model+messages.
    kwargs = {k: v for k, v in data.items() if k in PASSTHROUGH_PARAMS}
    kwargs["model"] = model
    kwargs["messages"] = data.get("messages", [])
    kwargs["api_key"] = api_key
    kwargs["timeout"] = COMPLETION_TIMEOUT
    kwargs["num_retries"] = COMPLETION_RETRIES

    try:
        response = _completion_with_param_fallback(kwargs)
        return Response(_serialize(response), mimetype='application/json')
    except Exception as e:
        log.error("[PROXY] Erro na completion (%s): %s", model, e)
        return jsonify({"error": str(e)}), 500


@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok", "mode": AI_PROVIDER}), 200


def log_startup_state():
    log.info("=== LLM Proxy | modo: %s | timeout=%ss retries=%s ===",
             AI_PROVIDER.upper(), COMPLETION_TIMEOUT, COMPLETION_RETRIES)
    if AI_PROVIDER != "local":
        for prov, var in PROVIDER_ENV.items():
            status = "OK" if os.getenv(var) else "AUSENTE"
            log.info("[KEYS] %-9s (%s): %s", prov, var, status)


# No modo local iniciamos o tunel; nos modos cloud ele e desnecessario.
if AI_PROVIDER == "local":
    threading.Thread(target=start_ssh_tunnel, daemon=True).start()

log_startup_state()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)
