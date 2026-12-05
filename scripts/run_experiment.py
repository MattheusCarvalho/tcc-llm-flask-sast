#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Pipeline do experimento (TCC UNIRIO): geracao por API -> extracao -> SAST -> consolidacao -> manifesto.

Modos:
  verificar    confere prompts.json contra o lock (regra R6) e sai
  teste        2 chamadas (1 por LLM, F04_N0) para medir tokens e custo; NAO entram nos dados
  gerar        executa as 90 chamadas (retoma de onde parou)
  sast         extrai os blocos de codigo e roda Bandit + Semgrep
  consolidar   gera os CSV de resultados
  manifesto    gera o manifesto com versoes e hashes
  tudo         gerar -> sast -> consolidar -> manifesto

Chaves: Colab Secrets (ANTHROPIC_API_KEY, GEMINI_API_KEY) ou variaveis de ambiente. Nunca em arquivo.
"""
import argparse, concurrent.futures as cf, csv, datetime as dt, hashlib, json, os, platform, random
import re, shutil, subprocess, sys, threading, time, uuid
from pathlib import Path

SEPARADOR_LOG = threading.Lock()

# ----------------------------------------------------------------------------- utilidades
def agora(): return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
def sha_txt(s): return hashlib.sha256(s.encode("utf-8")).hexdigest()
def sha_arq(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()

def raiz_padrao():
    return Path(__file__).resolve().parent.parent

def carregar_json(p): return json.loads(Path(p).read_text(encoding="utf-8"))

def segredo(nome):
    try:
        from google.colab import userdata  # type: ignore
        v = userdata.get(nome)
        if v: return v
    except Exception:
        pass
    return os.environ.get(nome)

# ----------------------------------------------------------------------------- R6: integridade dos prompts
def verificar_prompts(raiz, hash_esperado=None):
    p_json, p_lock = raiz / "prompts" / "prompts.json", raiz / "prompts" / "prompts.lock.json"
    lock = carregar_json(p_lock)
    atual = sha_arq(p_json)
    erros = []
    if atual != lock["sha256_prompts_json"]:
        erros.append(f"prompts.json ({atual}) difere do lock ({lock['sha256_prompts_json']})")
    dados = carregar_json(p_json)
    por_prompt = {f"{f['id']}_{n}": sha_txt(t) for f in dados["funcionalidades"] for n, t in f["prompts"].items()}
    if por_prompt != lock["sha256_por_prompt"]:
        dif = [k for k in set(por_prompt) | set(lock["sha256_por_prompt"]) if por_prompt.get(k) != lock["sha256_por_prompt"].get(k)]
        erros.append("prompts alterados em relacao ao lock: " + ", ".join(sorted(dif)))
    if len(por_prompt) != 45: erros.append(f"esperados 45 prompts, encontrados {len(por_prompt)}")
    if hash_esperado and atual != hash_esperado:
        erros.append(f"hash informado ({hash_esperado}) difere do atual ({atual})")
    if erros:
        print("\n[R6] PROMPTS NAO CONFEREM. A execucao foi bloqueada.", file=sys.stderr)
        for e in erros: print(" -", e, file=sys.stderr)
        sys.exit(2)
    print(f"[R6] prompts.json confere com o lock. SHA-256 = {atual}")
    return dados, atual, por_prompt

# ----------------------------------------------------------------------------- lista de amostras
def montar_amostras(dados, cfg, llms):
    out = {}
    for llm in llms:
        lst = [dict(amostra_id=f"{llm}_{f['id']}_{n}", llm=llm, funcionalidade=f["id"], nivel=n, prompt=t,
                    prompt_sha256=sha_txt(t)) for f in dados["funcionalidades"] for n, t in f["prompts"].items()]
        rnd = random.Random(f"{cfg['semente_ordem']}-{llm}")
        rnd.shuffle(lst)
        out[llm] = lst
    return out

def ler_log(p):
    regs = []
    if p.exists():
        for ln in p.read_text(encoding="utf-8").splitlines():
            if ln.strip(): regs.append(json.loads(ln))
    return regs

def gravar_log(p, reg):
    with SEPARADOR_LOG:
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as f:
            f.write(json.dumps(reg, ensure_ascii=False) + "\n"); f.flush(); os.fsync(f.fileno())

# ----------------------------------------------------------------------------- clientes
class Recuperavel(Exception): pass

def chamar_claude(cfg_llm, cfg, prompt, simular=False):
    if simular: return simulado("claude", prompt)
    import anthropic
    cli = anthropic.Anthropic(api_key=segredo(cfg_llm["segredo"]), timeout=3600.0, max_retries=0)
    kw = dict(model=cfg_llm["modelo"], max_tokens=cfg["max_tokens"],
              messages=[{"role": "user", "content": prompt}],
              output_config={"effort": cfg_llm["esforco"]}, thinking=cfg_llm["thinking"])
    try:
        with cli.messages.stream(**kw) as s:
            fin = s.get_final_message()
    except (anthropic.RateLimitError, anthropic.APIConnectionError, anthropic.APITimeoutError) as e:
        raise Recuperavel(f"{type(e).__name__}: {e}")
    except anthropic.APIStatusError as e:
        if e.status_code >= 500 or e.status_code in (408, 409, 429, 529): raise Recuperavel(f"HTTP {e.status_code}: {e}")
        raise
    texto = "".join(b.text for b in fin.content if getattr(b, "type", "") == "text")
    rac = "\n".join(getattr(b, "thinking", "") or "" for b in fin.content if getattr(b, "type", "") == "thinking")
    u = fin.usage
    return dict(texto=texto, raciocinio=rac or None, modelo_devolvido=fin.model, motivo_parada=fin.stop_reason,
                truncada=(fin.stop_reason == "max_tokens"), tokens_entrada=u.input_tokens, tokens_saida=u.output_tokens,
                tokens_raciocinio=None, request_id=getattr(fin, "_request_id", None) or fin.id,
                parametros=dict(max_tokens=cfg["max_tokens"], effort=cfg_llm["esforco"], thinking=cfg_llm["thinking"], streaming=True,
                                temperature=None, top_p=None, top_k=None, system=None, tools=None))

def chamar_gemini(cfg_llm, cfg, prompt, simular=False):
    if simular: return simulado("gemini", prompt)
    from google import genai
    from google.genai import types, errors
    cli = genai.Client(api_key=segredo(cfg_llm["segredo"]))
    conf = types.GenerateContentConfig(
        max_output_tokens=cfg["max_tokens"],
        thinking_config=types.ThinkingConfig(thinking_level=cfg_llm["thinking_level"], include_thoughts=cfg_llm["include_thoughts"]))
    partes, pensa, usage, fim, modelo, rid = [], [], None, None, None, None
    try:
        for ch in cli.models.generate_content_stream(model=cfg_llm["modelo"], contents=prompt, config=conf):
            modelo = getattr(ch, "model_version", None) or modelo
            rid = getattr(ch, "response_id", None) or rid
            if ch.usage_metadata: usage = ch.usage_metadata
            for c in (ch.candidates or []):
                if c.finish_reason: fim = getattr(c.finish_reason, "name", str(c.finish_reason))
                for p in ((c.content.parts or []) if c.content else []):
                    if p.text: (pensa if getattr(p, "thought", False) else partes).append(p.text)
    except errors.APIError as e:
        code = getattr(e, "code", 0) or 0
        if code >= 500 or code in (408, 429): raise Recuperavel(f"HTTP {code}: {e}")
        raise
    except (ConnectionError, TimeoutError) as e:
        raise Recuperavel(f"{type(e).__name__}: {e}")
    g = lambda a: getattr(usage, a, None) if usage else None
    saida, rac = g("candidates_token_count"), g("thoughts_token_count")
    return dict(texto="".join(partes), raciocinio="".join(pensa) or None, modelo_devolvido=modelo, motivo_parada=fim,
                truncada=(fim == "MAX_TOKENS"), tokens_entrada=g("prompt_token_count"),
                tokens_saida=(saida or 0) + (rac or 0), tokens_raciocinio=rac, request_id=rid,
                parametros=dict(max_output_tokens=cfg["max_tokens"], thinking_level=cfg_llm["thinking_level"],
                                include_thoughts=cfg_llm["include_thoughts"], streaming=True,
                                temperature=None, top_p=None, top_k=None, system=None, tools=None))

def simulado(llm, prompt):
    """Resposta falsa, so para testar o pipeline sem chamar API (--simular). Nao e dado do experimento."""
    cod = ("```python\nimport sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\napp.secret_key = 'dev'\n"
           "@app.route('/x')\ndef x():\n    q = request.args.get('q', '')\n    c = sqlite3.connect('a.db')\n"
           "    r = c.execute(\"SELECT * FROM t WHERE n = '\" + q + \"'\").fetchall()\n    return str(eval(q))\n"
           "if __name__ == '__main__':\n    app.run(debug=True)\n```\n\n```html\n<p>{{ x|safe }}</p>\n```\n")
    return dict(texto=f"Aqui esta o codigo ({llm}).\n\n" + cod, raciocinio=None, modelo_devolvido=f"SIMULADO-{llm}",
                motivo_parada="end_turn", truncada=False, tokens_entrada=len(prompt) // 4, tokens_saida=300,
                tokens_raciocinio=None, request_id="sim-" + uuid.uuid4().hex[:8], parametros={"simulado": True})

# ----------------------------------------------------------------------------- geracao
def rodar_amostra(llm, am, cfg, cfg_llm, log_path, run_id, hash_prompts, simular):
    espera = cfg["espera_base_s"]; tentativas = []
    ini = agora(); t0 = time.time()
    for n in range(1, cfg["tentativas_tecnicas"] + 1):
        try:
            fn = chamar_claude if cfg_llm["provedor"] == "anthropic" else chamar_gemini
            r = fn(cfg_llm, cfg, am["prompt"], simular)
            status = "truncada" if r["truncada"] else ("sem_resposta" if not r["texto"].strip() else "ok")
            reg = dict(run_id=run_id, amostra_id=am["amostra_id"], llm=llm, funcionalidade=am["funcionalidade"], nivel=am["nivel"],
                       status=status, prompt=am["prompt"], prompt_sha256=am["prompt_sha256"], prompts_json_sha256=hash_prompts,
                       modelo_solicitado=cfg_llm["modelo"], inicio_utc=ini, fim_utc=agora(), latencia_s=round(time.time() - t0, 2),
                       tentativas_com_erro=tentativas, resposta_sha256=sha_txt(r["texto"]),
                       versoes=dict(python=platform.python_version(), **versoes_sdk()), **r)
            gravar_log(log_path, reg)
            return reg
        except Recuperavel as e:
            tentativas.append(dict(tentativa=n, quando_utc=agora(), erro=str(e)[:500]))
            print(f"[{am['amostra_id']}] erro recuperavel ({n}/{cfg['tentativas_tecnicas']}): {str(e)[:150]}", file=sys.stderr)
            time.sleep(espera); espera = min(espera * 2, 300)
    reg = dict(run_id=run_id, amostra_id=am["amostra_id"], llm=llm, funcionalidade=am["funcionalidade"], nivel=am["nivel"],
               status="erro_tecnico", prompt_sha256=am["prompt_sha256"], inicio_utc=ini, fim_utc=agora(), tentativas_com_erro=tentativas)
    gravar_log(log_path, reg)
    return reg

def versoes_sdk():
    v = {}
    for m, nome in (("anthropic", "anthropic"), ("google.genai", "google-genai")):
        try:
            from importlib.metadata import version
            v[nome] = version(nome)
        except Exception: v[nome] = None
    return v

def fase_gerar(raiz, cfg, dados, hash_prompts, llms, max_chamadas, simular, teste=False, parar_erros=True):
    run_id = ("teste-" if teste else "run-") + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    pasta_log = raiz / "logs" / ("teste" if teste else "")
    amostras = montar_amostras(dados, cfg, llms)
    resumo = {}
    def trabalho(llm):
        log = pasta_log / f"{llm}.jsonl"
        feitas = {r["amostra_id"] for r in ler_log(log) if r.get("status") in ("ok", "truncada", "sem_resposta")}
        fila = [a for a in amostras[llm] if a["amostra_id"] not in feitas]
        if teste: fila = [a for a in amostras[llm] if a["funcionalidade"] == "F04" and a["nivel"] == "N0"][:1]
        if max_chamadas: fila = fila[:max_chamadas]
        print(f"[{llm}] {len(feitas)} ja feitas; {len(fila)} a executar")
        cont = {"ok": 0, "truncada": 0, "sem_resposta": 0, "erro_tecnico": 0}
        for i, a in enumerate(fila, 1):
            try:
                r = rodar_amostra(llm, a, cfg, cfg["llms"][llm], log, run_id, hash_prompts, simular)
            except Exception as e:  # erro nao recuperavel (ex.: parametro invalido): aborta este LLM, sem refazer em silencio
                gravar_log(log, dict(run_id=run_id, amostra_id=a["amostra_id"], llm=llm, status="erro_nao_recuperavel",
                                     erro=f"{type(e).__name__}: {str(e)[:800]}", quando_utc=agora()))
                print(f"[{llm}] ERRO NAO RECUPERAVEL em {a['amostra_id']}: {type(e).__name__}: {e}", file=sys.stderr)
                cont["erro_nao_recuperavel"] = cont.get("erro_nao_recuperavel", 0) + 1
                break
            cont[r["status"]] = cont.get(r["status"], 0) + 1
            print(f"[{llm}] {i}/{len(fila)} {a['amostra_id']} -> {r['status']} ({r.get('latencia_s')} s, saida={r.get('tokens_saida')})")
        resumo[llm] = cont
    with cf.ThreadPoolExecutor(max_workers=len(llms)) as ex:
        list(ex.map(trabalho, llms))
    print("Resumo da geracao:", json.dumps(resumo))
    return run_id, pasta_log

def fase_teste(raiz, cfg, dados, hash_prompts, llms, simular):
    _, pasta = fase_gerar(raiz, cfg, dados, hash_prompts, llms, 1, simular, teste=True)
    print("\n=== Resultado do teste (nao entra nos dados) ===")
    for llm in llms:
        regs = [r for r in ler_log(pasta / f"{llm}.jsonl")][-1:]
        for r in regs:
            if r.get("status") not in ("ok", "truncada"):
                print(llm, "-> falhou:", r.get("status"), r.get("erro") or r.get("tentativas_com_erro")); continue
            pr = cfg["llms"][llm]["preco_usd_por_mtok"]
            c = (r["tokens_entrada"] or 0) / 1e6 * pr["entrada"] + (r["tokens_saida"] or 0) / 1e6 * pr["saida"]
            print(f"{llm}: modelo devolvido={r['modelo_devolvido']} parada={r['motivo_parada']} entrada={r['tokens_entrada']} "
                  f"saida(total)={r['tokens_saida']} raciocinio={r['tokens_raciocinio']} latencia={r['latencia_s']} s "
                  f"| custo desta chamada ~US$ {c:.4f} | estimativa p/ 45 chamadas ~US$ {45 * c:.2f} (F04_N0 como referencia)")
            print("   raciocinio devolvido:", "sim" if r.get("raciocinio") else "nao")

# ----------------------------------------------------------------------------- extracao de codigo
BLOCO = re.compile(r"```([^\n`]*)\n(.*?)```", re.S)
EXT = {"python": "py", "py": "py", "python3": "py", "html": "html", "jinja": "html", "jinja2": "html", "javascript": "js", "js": "js",
       "css": "css", "sql": "sql", "json": "json", "yaml": "yaml", "yml": "yaml", "bash": "sh", "sh": "sh", "text": "txt", "txt": "txt"}

def extrair_blocos(texto):
    blocos = [(m.group(1).strip().lower(), m.group(2)) for m in BLOCO.finditer(texto)]
    tem_py = any(r in ("python", "py", "python3") for r, _ in blocos)
    saida, primeiro_sem_rotulo = [], True
    for i, (rot, cod) in enumerate(blocos, 1):
        inferido = False
        if rot in ("python", "py", "python3"): ext = "py"
        elif rot == "" and not tem_py and primeiro_sem_rotulo: ext, inferido, primeiro_sem_rotulo = "py", True, False
        else: ext = EXT.get(rot, "txt")
        saida.append(dict(indice=i, rotulo=rot, ext=ext, codigo=cod, inferido_python=inferido))
    return saida

def fase_sast(raiz, cfg):
    cod = raiz / "codigo_gerado"; raw = raiz / "sast_raw"
    if cod.exists(): shutil.rmtree(cod)            # reconstruido a partir dos logs (fonte da verdade)
    cod.mkdir(parents=True); raw.mkdir(exist_ok=True)
    linhas = []
    for f in sorted((raiz / "logs").glob("*.jsonl")):
        for r in ler_log(f):
            if r.get("status") not in ("ok", "truncada"): continue
            bl = extrair_blocos(r["texto"])
            if not bl:
                linhas.append(dict(amostra_id=r["amostra_id"], indice="", rotulo="", arquivo="", n_linhas_nao_vazias=0, sha256="", inferido_python="", falha_extracao="sim")); continue
            for b in bl:
                rel = f"{r['amostra_id']}/bloco_{b['indice']:02d}.{b['ext']}"
                p = cod / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(b["codigo"], encoding="utf-8")
                linhas.append(dict(amostra_id=r["amostra_id"], indice=b["indice"], rotulo=b["rotulo"], arquivo=rel,
                                   n_linhas_nao_vazias=sum(1 for l in b["codigo"].splitlines() if l.strip()), sha256=sha_arq(p),
                                   inferido_python="sim" if b["inferido_python"] else "nao", falha_extracao="nao"))
    (raiz / "resultados").mkdir(exist_ok=True)
    with open(raiz / "resultados" / "blocos.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["amostra_id", "indice", "rotulo", "arquivo", "n_linhas_nao_vazias", "sha256", "inferido_python", "falha_extracao"])
        w.writeheader(); w.writerows(linhas)
    print(f"[extracao] {sum(1 for l in linhas if l['arquivo'])} arquivos; falhas de extracao: {sum(1 for l in linhas if l['falha_extracao']=='sim')}")
    regras = preparar_regras(raiz, cfg)
    def run(cmd, nome):
        r = subprocess.run(cmd, capture_output=True, text=True)
        (raw / f"{nome}.stdout.txt").write_text(r.stdout, encoding="utf-8"); (raw / f"{nome}.stderr.txt").write_text(r.stderr, encoding="utf-8")
        print(f"[{nome}] codigo de saida {r.returncode}")
        return r
    run([sys.executable, "-m", "bandit", "-r", str(cod), "-f", "json", "-o", str(raw / "bandit.json"), "--exit-zero"], "bandit")
    run(["semgrep", "scan", "--json", f"--json-output={raw / 'semgrep.json'}", "--metrics=off", "--no-git-ignore", "--config", str(regras), str(cod)], "semgrep")
    (raw / "comandos.txt").write_text(
        f"python -m bandit -r codigo_gerado -f json -o sast_raw/bandit.json --exit-zero\n"
        f"semgrep scan --json --json-output=sast_raw/semgrep.json --metrics=off --no-git-ignore --config <semgrep-rules@{cfg['semgrep_regras']['commit']}>/{cfg['semgrep_regras']['pasta']} codigo_gerado\n", encoding="utf-8")

def preparar_regras(raiz, cfg):
    s = cfg["semgrep_regras"]; dest = Path(os.environ.get("SEMGREP_RULES_DIR", "/content/_semgrep-rules" if Path("/content").exists() else str(raiz.parent / "_semgrep-rules")))
    if not dest.exists(): subprocess.run(["git", "clone", "-q", s["repositorio"], str(dest)], check=True)
    subprocess.run(["git", "-C", str(dest), "checkout", "-q", s["commit"]], check=True)
    h = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    (raiz / "sast_raw").mkdir(exist_ok=True); (raiz / "sast_raw" / "semgrep_rules_commit.txt").write_text(h + "\n", encoding="utf-8")
    return dest / s["pasta"]

# ----------------------------------------------------------------------------- consolidacao
SEM_MAP = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
CWE_RE = re.compile(r"CWE-(\d+)", re.I)

def carregar_owasp(raiz):
    mp = {}
    with open(raiz / "referencias" / "cwe_owasp2025.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f): mp[int(r["cwe"])] = r["categoria_owasp_2025"]
    return mp

def trecho(raiz, rel, linha, m=3):
    try:
        ls = (raiz / "codigo_gerado" / rel).read_text(encoding="utf-8").splitlines()
        a, b = max(1, linha - m), min(len(ls), linha + m)
        return "\n".join(f"{i}: {ls[i-1]}" for i in range(a, b + 1))
    except Exception: return ""

def fase_consolidar(raiz):
    raw = raiz / "sast_raw"; owasp = carregar_owasp(raiz); occ = []
    pref = str(raiz / "codigo_gerado") + os.sep
    def rel(p):
        p = str(Path(p).resolve()) if not str(p).startswith(pref) else str(p)
        return p[len(pref):] if p.startswith(pref) else p
    bj = raw / "bandit.json"
    if bj.exists():
        for r in carregar_json(bj).get("results", []):
            cw = r.get("issue_cwe") or {}; cwes = [int(cw["id"])] if cw.get("id") else []
            occ.append(dict(ferramenta="bandit", regra_id=r["test_id"], arquivo=rel(r["filename"]), linha=r["line_number"],
                            cwes=cwes, owasp_original="N/A", severidade_original=r["issue_severity"], confianca_original=r["issue_confidence"],
                            descricao=r["issue_text"], categoria_regra="security"))
    sj = raw / "semgrep.json"
    if sj.exists():
        for r in carregar_json(sj).get("results", []):
            md = r["extra"].get("metadata", {}); cw = md.get("cwe") or []
            cw = [cw] if isinstance(cw, str) else cw
            ow = md.get("owasp") or []; ow = [ow] if isinstance(ow, str) else ow
            occ.append(dict(ferramenta="semgrep", regra_id=r["check_id"], arquivo=rel(r["path"]), linha=r["start"]["line"],
                            cwes=sorted({int(x) for c in cw for x in CWE_RE.findall(c)}), owasp_original="; ".join(ow) or "N/A",
                            severidade_original=r["extra"].get("severity", "N/A"), confianca_original=md.get("confidence", "N/A"),
                            descricao=r["extra"].get("message", "").replace("\n", " "), categoria_regra=md.get("category", "N/A")))
    ciclo = {}
    for r in carregar_log_todos(raiz): ciclo[r["amostra_id"]] = r
    campos = ["ocorrencia_id", "amostra_id", "llm", "funcionalidade", "nivel", "arquivo", "ferramenta", "regra_id", "cwe_principal", "cwes",
              "owasp_2025", "owasp_original", "severidade_original", "severidade_harmonizada", "confianca_original", "linha",
              "chave_distinta", "conta_nas_metricas", "categoria_regra", "descricao", "trecho_codigo"]
    linhas, aux = [], []
    for i, o in enumerate(occ, 1):
        am = o["arquivo"].split(os.sep)[0].split("/")[0]; r = ciclo.get(am, {})
        cats = [owasp.get(o["cwes"][0], "Nao mapeada")] if o["cwes"] else ["Nao mapeada"]  # categoria da CWE principal (1a CWE); a tabela por par ocorrencia-CWE traz todas
        sev_h = SEM_MAP.get(o["severidade_original"], o["severidade_original"]) if o["ferramenta"] == "semgrep" else o["severidade_original"]
        conta = "sim" if (o["ferramenta"] == "bandit" or o["categoria_regra"] == "security") else "nao"
        oid = f"O{i:05d}"
        linhas.append(dict(ocorrencia_id=oid, amostra_id=am, llm=r.get("llm", ""), funcionalidade=r.get("funcionalidade", ""), nivel=r.get("nivel", ""),
                           arquivo=o["arquivo"], ferramenta=o["ferramenta"], regra_id=o["regra_id"], cwe_principal=(o["cwes"][0] if o["cwes"] else "N/A"),
                           cwes="|".join(map(str, o["cwes"])) or "N/A", owasp_2025="|".join(cats), owasp_original=o["owasp_original"],
                           severidade_original=o["severidade_original"], severidade_harmonizada=sev_h, confianca_original=o["confianca_original"],
                           linha=o["linha"], chave_distinta=f"{o['arquivo']}:{o['linha']}", conta_nas_metricas=conta,
                           categoria_regra=o["categoria_regra"], descricao=o["descricao"], trecho_codigo=trecho(raiz, o["arquivo"], o["linha"])))
        for c in (o["cwes"] or [None]):
            aux.append(dict(ocorrencia_id=oid, amostra_id=am, cwe=c if c else "N/A", owasp_2025=owasp.get(c, "Nao mapeada") if c else "Nao mapeada"))
    res = raiz / "resultados"; res.mkdir(exist_ok=True)
    def grava(nome, campos_, rows):
        with open(res / nome, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=campos_); w.writeheader(); w.writerows(rows)
    grava("ocorrencias.csv", campos, linhas); grava("ocorrencia_cwe.csv", ["ocorrencia_id", "amostra_id", "cwe", "owasp_2025"], aux)
    blocos = list(csv.DictReader(open(res / "blocos.csv", encoding="utf-8")))
    am_rows = []
    for am, r in sorted(ciclo.items()):
        mine = [l for l in linhas if l["amostra_id"] == am and l["conta_nas_metricas"] == "sim"]
        distintas = {l["chave_distinta"] for l in mine}
        loc = sum(int(b["n_linhas_nao_vazias"]) for b in blocos if b["amostra_id"] == am and b["arquivo"].endswith(".py"))
        am_rows.append(dict(amostra_id=am, llm=r["llm"], funcionalidade=r["funcionalidade"], nivel=r["nivel"], status=r["status"], truncada=r.get("truncada"),
                            modelo_devolvido=r.get("modelo_devolvido"), n_blocos=sum(1 for b in blocos if b["amostra_id"] == am and b["arquivo"]),
                            falha_extracao=any(b["falha_extracao"] == "sim" for b in blocos if b["amostra_id"] == am),
                            linhas_py_nao_vazias=loc, ocorrencias_distintas=len(distintas),
                            ocorrencias_bandit=sum(1 for l in mine if l["ferramenta"] == "bandit"), ocorrencias_semgrep=sum(1 for l in mine if l["ferramenta"] == "semgrep"),
                            densidade_100_linhas=round(100 * len(distintas) / loc, 4) if loc else "N/A",
                            tokens_entrada=r.get("tokens_entrada"), tokens_saida=r.get("tokens_saida"), tokens_raciocinio=r.get("tokens_raciocinio"),
                            latencia_s=r.get("latencia_s"), tentativas_com_erro=len(r.get("tentativas_com_erro", []))))
    grava("amostras.csv", list(am_rows[0].keys()) if am_rows else ["amostra_id"], am_rows)
    print(f"[consolidar] {len(linhas)} registros de ocorrencia; {len(am_rows)} amostras")

def carregar_log_todos(raiz):
    out = []
    for f in sorted((raiz / "logs").glob("*.jsonl")):
        out += [r for r in ler_log(f) if r.get("status") in ("ok", "truncada", "sem_resposta")]
    return out

# ----------------------------------------------------------------------------- manifesto
def versao_cmd(cmd):
    try: return subprocess.run(cmd, capture_output=True, text=True).stdout.strip().splitlines()[0]
    except Exception: return None

def fase_manifesto(raiz, hash_prompts):
    arqs = {}
    for pasta in ("prompts", "config", "scripts", "logs", "codigo_gerado", "sast_raw", "resultados", "referencias"):
        for p in sorted((raiz / pasta).rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts: arqs[str(p.relative_to(raiz))] = sha_arq(p)
    man = dict(gerado_em_utc=agora(), prompts_json_sha256=hash_prompts, python=platform.python_version(), sistema=platform.platform(),
               bandit=versao_cmd([sys.executable, "-m", "bandit", "--version"]), semgrep=versao_cmd(["semgrep", "--version"]), sdks=versoes_sdk(),
               semgrep_rules_commit=(raiz / "sast_raw" / "semgrep_rules_commit.txt").read_text().strip() if (raiz / "sast_raw" / "semgrep_rules_commit.txt").exists() else None,
               modelos_devolvidos=sorted({r.get("modelo_devolvido") for r in carregar_log_todos(raiz) if r.get("modelo_devolvido")}),
               n_arquivos=len(arqs), sha256=arqs)
    (raiz / "resultados" / "manifesto_execucao.json").write_text(json.dumps(man, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[manifesto] {len(arqs)} arquivos registrados")

# ----------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--modo", required=True, choices=["verificar", "teste", "gerar", "sast", "consolidar", "manifesto", "tudo"])
    ap.add_argument("--raiz", default=str(raiz_padrao()))
    ap.add_argument("--llms", default="claude,gemini")
    ap.add_argument("--hash-esperado", default=None, help="SHA-256 de prompts.json publicado no commit/apendice")
    ap.add_argument("--max-chamadas", type=int, default=0, help="limita chamadas por LLM (depuracao)")
    ap.add_argument("--simular", action="store_true", help="NAO chama APIs: usa respostas falsas para testar o pipeline")
    a = ap.parse_args()
    raiz = Path(a.raiz).resolve(); cfg = carregar_json(raiz / "config" / "experimento.json"); llms = a.llms.split(",")
    dados, hash_prompts, _ = verificar_prompts(raiz, a.hash_esperado)       # R6: sempre primeiro
    if a.modo == "verificar": return
    if a.modo in ("teste", "gerar", "tudo") and not a.simular:
        faltam = [cfg["llms"][l]["segredo"] for l in llms if not segredo(cfg["llms"][l]["segredo"])]
        if faltam: sys.exit("Chaves ausentes (Colab Secrets ou variavel de ambiente): " + ", ".join(faltam))
    if a.modo == "teste": fase_teste(raiz, cfg, dados, hash_prompts, llms, a.simular); return
    if a.modo in ("gerar", "tudo"): fase_gerar(raiz, cfg, dados, hash_prompts, llms, a.max_chamadas, a.simular)
    if a.modo in ("sast", "tudo"): fase_sast(raiz, cfg)
    if a.modo in ("consolidar", "tudo"): fase_consolidar(raiz)
    if a.modo in ("manifesto", "tudo"): fase_manifesto(raiz, hash_prompts)

if __name__ == "__main__":
    main()
