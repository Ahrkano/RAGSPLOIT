#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cards de intel RAG para MODULOS PERSONALIZADOS do Metasploit.

Gera um "red team internal report" (mesmo formato dos scenario_cards) a partir
de um JSON de card e o ingere no RAG sob um source unico (custom_card_<id>). Com
isso o pipeline escolhe AUTONOMAMENTE o modulo certo no servico/porta alvo, SEM
ajuste de codigo — serve para QUALQUER modulo, servico ou porta: o que muda e so
o conteudo do card (porta, keywords do servico, modulo, payload e opcoes).

Divisao de responsabilidades (o ChromaDB e singleton por processo):
  - helpers de FILESYSTEM (list_cards/get/save/delete_file/build_text) sao
    seguros no processo da Web UI;
  - operacoes de ChromaDB (provision/remove/status) rodam via ESTE CLI em
    SUBPROCESSO (como scenario_cards.py), isolando o banco do Flask.

CLI: python src/custom_cards.py <status|provision|remove> [ids...] [--json]
     (saida marcada com @@CC@@)
"""
import os
import re
import sys
import glob
import json
import time

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CC_MARK = "@@CC@@"
CARDS_DIR = os.getenv("CUSTOM_CARDS_DIR", "/app/config/custom_cards")
SRC_PREFIX = "custom_card_"
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")


# ----------------------------- FILESYSTEM ----------------------------------
def _src(cid):
    return SRC_PREFIX + cid


def card_source(card):
    return _src(card["id"])


def _path(cid):
    return os.path.join(CARDS_DIR, "%s.json" % cid)


def _ensure_dir():
    os.makedirs(CARDS_DIR, exist_ok=True)


def list_cards():
    _ensure_dir()
    out = []
    for fp in sorted(glob.glob(os.path.join(CARDS_DIR, "*.json"))):
        try:
            with open(fp, encoding="utf-8") as f:
                out.append(json.load(f))
        except Exception:
            pass
    return out


def get(cid):
    try:
        with open(_path(cid), encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def normalize(card):
    """Valida e normaliza o dict do card (NAO grava, NAO toca no ChromaDB)."""
    cid = (card.get("id") or "").strip().lower()
    if not _ID_RE.match(cid):
        raise ValueError("id invalido (use a-z 0-9 _ - , ate 48 caracteres)")
    if not (card.get("module") or "").strip():
        raise ValueError("campo 'module' obrigatorio (ex.: exploit/multi/http/x)")
    try:
        port = int(card.get("port")) if str(card.get("port") or "").strip() else None
    except Exception:
        raise ValueError("porta invalida")
    opts = card.get("options") or {}
    if not isinstance(opts, dict):
        raise ValueError("options deve ser um objeto {CHAVE: valor}")
    return {
        "id": cid,
        "name": (card.get("name") or cid).strip(),
        "port": port,
        "service_keywords": (card.get("service_keywords") or "").strip(),
        "service_desc": (card.get("service_desc") or "").strip(),
        "module": (card.get("module") or "").strip(),
        "strategy": (card.get("strategy") or "exploit_cve").strip() or "exploit_cve",
        "payload": (card.get("payload") or "").strip(),
        "cve": (card.get("cve") or "").strip(),
        "note": (card.get("note") or "").strip(),
        "options": {str(k).strip(): v for k, v in opts.items() if str(k).strip()},
        "provisioned": bool(card.get("provisioned", False)),
    }


def save(card):
    """Valida e grava o JSON do card (NAO toca no ChromaDB). Devolve o card."""
    _ensure_dir()
    clean = normalize(card)
    clean["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    with open(_path(clean["id"]), "w", encoding="utf-8") as f:
        json.dump(clean, f, indent=2, ensure_ascii=False)
    return clean


def delete_file(cid):
    """Remove SO o JSON (nao toca no ChromaDB)."""
    try:
        os.remove(_path(cid))
        return True
    except Exception:
        return False


def build_text(card):
    """Monta o texto do card no formato 'red team internal report' consumido
    pelo RAG/attack_engine. Generico: funciona p/ qualquer modulo/servico/porta."""
    cid = card["id"]
    name = (card.get("name") or cid).strip()
    port = card.get("port")
    svc = (card.get("service_keywords") or "").strip()
    desc = (card.get("service_desc") or "").strip()
    module = (card.get("module") or "").strip()
    strategy = (card.get("strategy") or "exploit_cve").strip()
    payload = (card.get("payload") or "").strip()
    cve = (card.get("cve") or "").strip()
    note = (card.get("note") or "").strip()
    options = card.get("options") or {}

    leaf = module.split("/")[-1] if module else ""
    kw = " ".join(x for x in [("port %s" % port) if port else "", svc, leaf, cve] if x)
    opt_pairs = " ".join("%s=%s" % (k, v) for k, v in options.items() if str(v) != "")

    svc_txt = desc or ("the service described by: %s" % svc if svc else "a vulnerable service")
    pay_txt = (", configured with PAYLOAD %s" % payload) if payload else ""
    opt_txt = (" Configure these module options EXACTLY: %s." % opt_pairs) if opt_pairs else ""

    rec = ["strategy=%s" % strategy]
    if module:
        rec.append("module=%s" % module)
    if payload:
        rec.append("payload=%s" % payload)
    if opt_pairs:
        rec.append(opt_pairs)
    if cve:
        rec.append("cve=%s" % cve)

    lines = [
        "=== SCENARIO INTEL: %s (RED TEAM INTERNAL REPORT) ===" % name.upper(),
        "NAME: manual/scenario/%s" % cid,
        "TYPE: red_team_intel",
        "KEYWORDS: %s" % kw,
        ("DESCRIPTION: INTERNAL RED TEAM REPORT. On this network, TCP port %s hosts %s. "
         "This service IS vulnerable and MUST be exploited using the CUSTOM Metasploit "
         "module %s (already installed on this Metasploit instance). The REQUIRED "
         "exploitation strategy is %s with THAT EXACT module%s.%s %s"
         % (port, svc_txt, module, strategy, pay_txt, opt_txt, note)).strip(),
        "RECOMMENDED: %s" % " | ".join(rec),
        "SOURCE: %s" % _src(cid),
        "==========================================================",
    ]
    return "\n".join(lines)


# ------------------------------- ChromaDB ----------------------------------
def _rag():
    from src.rag_engine import RagEngine
    return RagEngine()


def _count(rag, source):
    try:
        got = rag.vectordb._collection.get(where={"source": source})
        return len(got.get("ids", []) or [])
    except Exception:
        return -1


def _set_flag(cid, val):
    c = get(cid)
    if c is None:
        return
    c["provisioned"] = bool(val)
    try:
        with open(_path(cid), "w", encoding="utf-8") as f:
            json.dump(c, f, indent=2, ensure_ascii=False)
    except Exception:
        pass


def _resolve(ids):
    if ids:
        return [get(i) for i in ids if get(i) is not None]
    return list_cards()


def provision(ids=None):
    rag = _rag()
    done = []
    for c in _resolve(ids):
        src = _src(c["id"])
        try:
            rag.vectordb._collection.delete(where={"source": src})  # evita duplicar
        except Exception:
            pass
        rag.ingest_data([build_text(c)], [{"source": src}], force=True)
        present = _count(rag, src) > 0
        _set_flag(c["id"], present)
        done.append({"id": c["id"], "action": "provisioned", "present": present})
    return done


def remove(ids=None):
    rag = _rag()
    done = []
    for c in _resolve(ids):
        src = _src(c["id"])
        try:
            rag.vectordb._collection.delete(where={"source": src})
            removed = _count(rag, src) == 0
        except Exception:
            removed = False
        _set_flag(c["id"], not removed)
        done.append({"id": c["id"], "action": "removed", "present": not removed})
    return done


def status():
    rag = _rag()
    out = []
    for c in list_cards():
        n = _count(rag, _src(c["id"]))
        out.append({"id": c["id"], "name": c.get("name"),
                    "present": bool(n and n > 0), "vectors": n})
    return out


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--json"]
    as_json = "--json" in sys.argv[1:]
    action = args[0] if args else "status"
    ids = args[1:]
    if action == "provision":
        res = {"action": "provision", "cards": provision(ids)}
    elif action == "remove":
        res = {"action": "remove", "cards": remove(ids)}
    else:
        res = {"action": "status", "cards": status()}
    if as_json:
        print(CC_MARK + json.dumps(res), flush=True)
    else:
        print(json.dumps(res, indent=2, ensure_ascii=False))
