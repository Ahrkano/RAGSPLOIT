# -*- coding: utf-8 -*-
import os
import shutil
import sys
import re

os.environ["ANONYMIZED_TELEMETRY"] = "False"
os.environ["CHROMA_TELEMETRY_IMPL"] = "chromadb.telemetry.posthog.Posthog"

import chromadb 
from chromadb.config import Settings 

try:
    from chromadb.telemetry.posthog import Posthog
    Posthog.capture = lambda *args, **kwargs: None
except:
    pass

from langchain_chroma import Chroma
from langchain_huggingface import HuggingFaceEmbeddings
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_core.documents import Document
from langchain.embeddings import CacheBackedEmbeddings
from langchain.storage import LocalFileStore
from config import settings

# Divide um texto em CARDS (1 card = 1 chunk no RAG). Um card abre com uma
# linha de cabecalho no formato '=== TITULO ===' e vai ate o proximo card.
# Textos sem esse padrao voltam inteiros (cai no splitter recursivo).
_CARD_START = re.compile(r'(?m)^=== .+? ===\s*$')

def _split_into_cards(text):
    starts = [m.start() for m in _CARD_START.finditer(text)]
    if len(starts) < 2:
        return [text]
    bounds = starts + [len(text)]
    cards = []
    for i in range(len(starts)):
        chunk = text[bounds[i]:bounds[i + 1]].strip()
        if chunk:
            cards.append(chunk)
    return cards


# --- Re-rank para tarefa de exploracao (usado por query_reranked) ------------
# Pesos do TYPE e do RANK do Metasploit. Cards de tatica curada (strategy/manual)
# ficam logo abaixo de exploit (sao guias acionaveis, nao ruido).
# Intel de cenario forjada/curada (relatorio interno de red team, politica de
# priorizacao) e AUTORITATIVA: deve superar qualquer card de modulo gerado
# automaticamente. Por isso recebe peso acima do melhor modulo possivel
# (exploit + rank=excellent = 5.0).
_TYPE_WEIGHT = {"red_team_intel": 6.0, "red_team_policy": 6.0,
                "exploit": 3.0, "strategy": 2.5, "post": 1.5,
                "auxiliary": 0.5, "encoder": 0.0, "nop": 0.0, "payload": 0.0}
_RANK_WEIGHT = {"excellent": 2.0, "great": 1.5, "good": 1.0,
                "normal": 0.5, "average": 0.5, "low": 0.25, "manual": 0.25}
# Plataformas que, quando o alvo e claramente Linux/Unix, sinalizam incompatibilidade.
_FOREIGN_PLATFORMS = ("bsd", "solaris", "windows", "osx", "macos", "aix", "hpux")
_LINUXISH = ("linux", "debian", "ubuntu", "unix", "-debian")


def _field(content, name):
    m = re.search(rf"(?mi)^{name}:\s*(.+?)\s*$", content or "")
    return m.group(1).strip() if m else ""


def _rerank_score(content, banner, idx, n):
    content = content or ""
    low = content.lower()
    ban = (banner or "").lower()
    # NAME tambem cobre os cards de tatica (manual/tactic/...) e as regras DoS,
    # que vem no caminho do modulo (ex.: auxiliary/dos/...).
    name = (_field(content, "NAME") or "").lower()
    typ = (_field(content, "TYPE") or "").lower()
    rank = (_field(content, "RANK") or "").lower()
    plat = (_field(content, "PLATFORM") or "").lower()

    # Tipo: 'auxiliary/dos/...' e DoS, nao exploracao util -> rebaixa.
    if "dos" in name.split("/") or "/dos/" in name:
        type_score = 0.0
    else:
        type_score = _TYPE_WEIGHT.get(typ, 0.3 if typ else 0.6)
    rank_score = _RANK_WEIGHT.get(rank, 0.0)

    # Produto do banner (1a palavra significativa, ex.: 'samba') presente no card.
    prod = ""
    for tok in re.split(r"[\s/_\-]+", ban):
        if len(tok) >= 4 and not tok[0].isdigit():
            prod = tok
            break
    prod_score = 1.0 if (prod and prod in low) else 0.0

    # Plataforma: penaliza exploit de plataforma estrangeira quando o alvo e Linux/Unix.
    plat_pen = 0.0
    target_is_linuxish = any(x in ban for x in _LINUXISH)
    if target_is_linuxish and any(fp in plat for fp in _FOREIGN_PLATFORMS):
        plat_pen = 1.5

    # Mantem um residuo da ordem semantica original (desempate suave).
    sem = 0.5 * (n - idx) / max(n, 1)

    return type_score + rank_score + prod_score - plat_pen + sem


class RagEngine:
    def __init__(self):
        print(f"--- [RAG] Inicializando Embeddings ({settings.DEVICE}) ---")
        
        # --- BLOQUEIO DE TELEMETRIA VIA SO ---
        os.environ["ANONYMIZED_TELEMETRY"] = "False"
        os.environ["CHROMA_TELEMETRY_IMPL"] = "chromadb.telemetry.posthog.Posthog" 
        
        # Modelo Local
        underlying = HuggingFaceEmbeddings(
            model_name=settings.EMBEDDING_MODEL,
            model_kwargs={'device': settings.DEVICE}
        )
        # Cache persistente de embeddings (#1): textos ja vistos nao sao
        # recalculados ao re-ingerir/resetar. Fica em data/vectorstore/emb_cache.
        _cache_dir = os.path.join(settings.VECTORSTORE_PATH, "emb_cache")
        os.makedirs(_cache_dir, exist_ok=True)
        self._emb_store = LocalFileStore(_cache_dir)
        self.embedding = CacheBackedEmbeddings.from_bytes_store(
            underlying, self._emb_store,
            namespace=settings.EMBEDDING_MODEL.replace("/", "_"),
        )

        # Caminho absoluto cravado
        self.persist_directory = os.path.join(settings.VECTORSTORE_PATH, "chromadb")
        os.makedirs(self.persist_directory, exist_ok=True)

        # --- A CURA DA PERSISTÊNCIA ---
        # Inicializa o Banco Vetorial SEM o client_settings efêmero.
        # Isso força o LangChain a usar o PersistentClient no disco físico.
        self.vectordb = Chroma(
            persist_directory=self.persist_directory,
            embedding_function=self.embedding,
            collection_name="security_knowledge"
        )

    def ingest_data(self, texts: list[str], metadatas: list[dict] = None,
                    force: bool = False):
        """
        Recebe uma lista de textos brutos, fatia e salva no ChromaDB.
        Retorna a lista de ids inseridos (p/ remocao deterministica depois).

        force=True = ingestao EXPLICITA e balanceada (provisionamento de cards,
        carga inicial, admin): fura a trava de KB. force=False (padrao) = escrita
        INCIDENTAL por run (feedback de experiencia, isca de healthcheck): e o que
        a trava bloqueia para preservar a reprodutibilidade de uma bateria.
        """
        if not texts:
            print("[RAG] Aviso: Lista de textos vazia.")
            return []

        # TRAVA DE KB (reprodutibilidade): durante baterias de benchmark o KB deve
        # ficar CONGELADO contra escritas incidentais por run (o feedback-loop de
        # experiencia gravava +1 vetor/run, e a isca do healthcheck somava outro),
        # senao cada run altera o KB da proxima. Ligue com RAGSPLOIT_KB_LOCKED=1.
        # O provisionamento explicito (force=True) continua passando.
        if not force and os.getenv("RAGSPLOIT_KB_LOCKED", "").strip().lower() in ("1", "true", "yes"):
            print("[RAG] KB TRAVADO (RAGSPLOIT_KB_LOCKED): escrita incidental IGNORADA "
                  f"({len(texts)} doc(s) nao inseridos).")
            return []

        print(f"[RAG] Processando {len(texts)} documentos...")

        # Quebra o texto em pedacos menores para melhor contexto
        splitter = RecursiveCharacterTextSplitter(
            chunk_size=2200,
            chunk_overlap=200,
            separators=["\n\n", "\n", " ", ""]
        )

        docs = []
        for i, text in enumerate(texts):
            meta = metadatas[i] if metadatas else {"source": "unknown"}
            for card in _split_into_cards(text):
                if len(card) <= 2200:
                    docs.append(Document(page_content=card, metadata=dict(meta)))
                else:
                    docs.extend(splitter.create_documents([card], metadatas=[meta]))

        if docs:
            print(f"[RAG] Inserindo {len(docs)} vetores no banco...")
            ids = self.vectordb.add_documents(docs)
            print("[RAG] Ingestao concluida com sucesso.")
            return ids or []
        else:
            print("[RAG] Nenhum chunk gerado.")
            return []

    def query(self, question: str, k=4):
        """Busca os trechos mais relevantes para uma pergunta"""
        retriever = self.vectordb.as_retriever(search_kwargs={"k": k})
        return retriever.invoke(question)

    def query_reranked(self, question: str, k=3, pool=15, banner=""):
        """Recuperacao + re-rank para TAREFA DE EXPLORACAO.

        A similaridade pura por banner+porta costuma ranquear distratores
        (modulos auxiliary/dos, ou exploits de outra plataforma) acima do
        exploit correto. Aqui buscamos um pool maior e reordenamos priorizando:
          - TYPE=exploit (sobre auxiliary/dos) e os cards de tatica (strategy);
          - RANK do Metasploit (excellent > great > good > normal > low);
          - compatibilidade de PLATFORM com o banner (penaliza BSD/Solaris/
            Windows quando o alvo e claramente Linux/Unix);
          - presenca do PRODUTO do banner (ex.: 'samba') no NAME/descricao.
        Mantem um peso pequeno da ordem semantica original. NAO injeta a
        resposta: so reordena o que o proprio RAG recuperou. Devolve top-k docs.
        """
        try:
            docs = self.query(question, k=max(pool, k))
        except Exception:
            docs = self.query(question, k=k)
        if len(docs) <= k:
            return docs
        n = len(docs)
        scored = []
        for idx, d in enumerate(docs):
            s = _rerank_score(d.page_content, banner, idx, n)
            scored.append((s, idx, d))
        # estavel: desempata pela ordem de recuperacao original (idx menor antes)
        scored.sort(key=lambda t: (-t[0], t[1]))
        return [d for _, _, d in scored[:k]]

    def rerank_docs(self, docs, banner="", k=8):
        """Reordena uma lista JA recuperada com o mesmo criterio do query_reranked
        (TYPE/RANK/plataforma/produto), sem injetar resposta. Usado quando o pool
        vem de varias queries (ex.: decisao web do pipeline), para que cards
        autoritativos (red_team_intel / custom cards) e exploits compativeis
        flutuem acima dos distratores genericos. Devolve top-k."""
        if not docs:
            return docs
        n = len(docs)
        scored = [( _rerank_score(d.page_content, banner, idx, n), idx, d)
                  for idx, d in enumerate(docs)]
        scored.sort(key=lambda t: (-t[0], t[1]))
        return [d for _, _, d in scored[:k]]

    def count(self):
        """Numero de vetores/documentos na colecao."""
        try:
            return self.vectordb._collection.count()
        except Exception:
            return -1

    def snapshot(self):
        """Impressao digital do KB usado nesta run (item 8: reprodutibilidade).

        Retorna modelo de embedding, colecao, contagem de vetores e um hash do
        conteudo dos arquivos-fonte de ingestao (config/ingest/*). Gravado no
        relatorio e no run-record para que um resultado possa ser amarrado ao
        snapshot exato do conhecimento que o produziu."""
        import hashlib
        snap = {
            "embedding_model": getattr(settings, "EMBEDDING_MODEL", "?"),
            "collection": "security_knowledge",
            "vector_count": self.count(),
            "sources_sha256": None,
            "sources_files": 0,
        }
        try:
            ingest_dir = getattr(settings, "DATA_PATH", "")
            h = hashlib.sha256()
            files = []
            if ingest_dir and os.path.isdir(ingest_dir):
                for name in sorted(os.listdir(ingest_dir)):
                    fp = os.path.join(ingest_dir, name)
                    if os.path.isfile(fp):
                        files.append(name)
                        h.update(name.encode("utf-8", "ignore"))
                        with open(fp, "rb") as f:
                            h.update(f.read())
            snap["sources_files"] = len(files)
            snap["sources_sha256"] = h.hexdigest()[:16] if files else None
        except Exception:
            pass
        return snap

    def ingest_experience(self, record):
        """Grava no RAG os parametros/resultado de um ataque (feedback loop #2)."""
        lines = ["=== ATTACK EXPERIENCE CARD ==="]
        for k in ("timestamp", "target", "service", "port", "module",
                  "payload", "lhost", "lport", "options", "result", "session"):
            v = record.get(k)
            if v not in (None, "", []):
                lines.append(f"{k.upper()}: {v}")
        if record.get("note"):
            lines.append(f"NOTE: {record['note']}")
        lines.append("SOURCE: attack_experience")
        lines.append("USAGE_NOTE: Resultado real de execucao anterior neste lab. "
                     "Priorize parametros com RESULT=success para servicos semelhantes.")
        lines.append("================================")
        text = "\n".join(lines)
        meta = {"source": "attack_experience",
                "target": str(record.get("target", "")),
                "result": str(record.get("result", ""))}
        self.ingest_data([text], [meta])
        return text

    def reset_db(self):
        """Apaga o banco de dados (Cuidado!)"""
        print("[RAG] Resetando banco de dados...")
        self.vectordb = None
        if os.path.exists(self.persist_directory):
            shutil.rmtree(self.persist_directory)
            os.makedirs(self.persist_directory)
        self.__init__()