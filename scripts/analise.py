#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Analise estatistica e graficos (apenas a partir de resultados/*.csv; sem numeros digitados a mao).

Testes (decididos antes da execucao):
  T1  Friedman por LLM (3 niveis pareados por funcionalidade, n=15) + Wilcoxon pareado entre pares de niveis, ajuste de Holm (3 comparacoes)
  T2  Wilcoxon pareado entre os dois LLMs em cada nivel, ajuste de Holm (3 comparacoes)
  Efeito: A12 de Vargha e Delaney. Descritivo, sem teste: binario (>=1 ocorrencia), por CWE, por funcionalidade, interacao.
Metrica primaria: ocorrencias_distintas (pares arquivo-linha) por amostra.
Sensibilidades (T1 e T2): (i) densidade por 100 linhas; (ii) sem amostras truncadas; (iii) S2: ocorrencias distintas cuja severidade
harmonizada nao e apenas LOW (linha so sai se todos os seus registros forem LOW; valores sem correspondencia sao mantidos).
"""
import argparse, itertools, json, warnings
from pathlib import Path
import numpy as np, pandas as pd
from scipy import stats

warnings.filterwarnings("ignore", category=RuntimeWarning)  # Friedman degenerado quando nao ha variacao
NIVEIS = ["N0", "N1", "N2"]

def a12(x, y):
    x, y = np.asarray(x, float), np.asarray(y, float)
    g = (x[:, None] > y[None, :]).sum() + 0.5 * (x[:, None] == y[None, :]).sum()
    return g / (len(x) * len(y))

def holm(p):
    p = np.asarray(p, float); m = len(p); ordem = np.argsort(p); aj = np.empty(m); mx = 0
    for k, i in enumerate(ordem):
        mx = max(mx, (m - k) * p[i]); aj[i] = min(1.0, mx)
    return aj

def wilcoxon(a, b):
    d = np.asarray(a, float) - np.asarray(b, float)
    if np.all(d == 0): return np.nan, np.nan, 0
    nz = int((d != 0).sum())
    r = stats.wilcoxon(a, b, zero_method="wilcox", method="auto")
    return float(r.statistic), float(r.pvalue), nz

def largura(df, valor):
    return df.pivot_table(index=["llm", "funcionalidade"], columns="nivel", values=valor, aggfunc="first")

def t1(am, valor):
    linhas = []
    for llm, g in am.groupby("llm"):
        w = largura(g, valor).loc[llm].dropna()
        if len(w) < 3: continue
        fr = stats.friedmanchisquare(*[w[n] for n in NIVEIS]) if all(n in w for n in NIVEIS) else None
        pares = list(itertools.combinations(NIVEIS, 2)); res = [wilcoxon(w[a], w[b]) for a, b in pares]
        ph = holm([r[1] if not np.isnan(r[1]) else 1.0 for r in res])
        for (a, b), r, p in zip(pares, res, ph):
            linhas.append(dict(llm=llm, n_funcionalidades=len(w), friedman_chi2=getattr(fr, "statistic", np.nan), friedman_p=getattr(fr, "pvalue", np.nan),
                               par=f"{a} x {b}", wilcoxon_W=r[0], n_diferencas_nao_nulas=r[2], p_bruto=r[1], p_holm=p,
                               A12=a12(w[a], w[b]), mediana_a=float(np.median(w[a])), mediana_b=float(np.median(w[b]))))
    return pd.DataFrame(linhas)

def t2(am, valor):
    linhas = []; w = largura(am, valor)
    llms = sorted(am["llm"].unique())
    if len(llms) != 2: return pd.DataFrame()
    res = []
    for n in NIVEIS:
        a = w.loc[llms[0]][n].dropna(); b = w.loc[llms[1]][n].dropna(); idx = a.index.intersection(b.index)
        res.append((n, a[idx].values, b[idx].values))
    brutos = [wilcoxon(a, b) for _, a, b in res]; ph = holm([r[1] if not np.isnan(r[1]) else 1.0 for r in brutos])
    for (n, a, b), r, p in zip(res, brutos, ph):
        linhas.append(dict(nivel=n, llm_a=llms[0], llm_b=llms[1], n_funcionalidades=len(a), wilcoxon_W=r[0], n_diferencas_nao_nulas=r[2],
                           p_bruto=r[1], p_holm=p, A12=a12(a, b), mediana_a=float(np.median(a)), mediana_b=float(np.median(b))))
    return pd.DataFrame(linhas)

def contagem_s2(oc, ids):
    """S2: por amostra, ocorrencias distintas (arquivo:linha) que nao tem TODOS os registros com severidade harmonizada LOW."""
    if not len(oc): return pd.Series(0, index=ids)
    m = oc[oc["conta_nas_metricas"] == "sim"]
    if not len(m): return pd.Series(0, index=ids)
    por_linha = m.groupby(["amostra_id", "chave_distinta"])["severidade_harmonizada"].apply(lambda s: not (s == "LOW").all())
    cont = por_linha.groupby(level=0).sum().astype(int)
    return ids.map(cont).fillna(0).astype(int)

def descritivo(am, oc):
    d = {}
    d["por_llm_nivel"] = am.groupby(["llm", "nivel"]).agg(n=("amostra_id", "count"), total=("ocorrencias_distintas", "sum"), media=("ocorrencias_distintas", "mean"),
                          mediana=("ocorrencias_distintas", "median"), dp=("ocorrencias_distintas", "std"),
                          com_alguma=("ocorrencias_distintas", lambda s: int((s > 0).sum()))).reset_index()
    d["por_funcionalidade"] = am.pivot_table(index="funcionalidade", columns=["llm", "nivel"], values="ocorrencias_distintas", aggfunc="first").reset_index()
    d["ranking_funcionalidades"] = am.groupby("funcionalidade")["ocorrencias_distintas"].agg(["sum", "mean"]).sort_values("sum", ascending=False).reset_index()
    if len(oc):
        m = oc[oc["conta_nas_metricas"] == "sim"]
        d["cwe_por_llm_nivel"] = m.groupby(["llm", "nivel", "cwe_principal"]).agg(ocorrencias=("chave_distinta", "nunique")).reset_index().sort_values(["llm", "nivel", "ocorrencias"], ascending=[True, True, False])
        d["owasp_por_llm_nivel"] = m.groupby(["llm", "nivel", "owasp_2025"]).agg(ocorrencias=("chave_distinta", "nunique")).reset_index()
        d["severidade_harmonizada"] = m.groupby(["llm", "nivel", "ferramenta", "severidade_original", "severidade_harmonizada"]).size().rename("registros").reset_index()
        d["concordancia_ferramentas"] = (m.groupby("chave_distinta")["ferramenta"].nunique().value_counts().rename_axis("n_ferramentas_na_mesma_linha").rename("linhas").reset_index())
    return d

def graficos(am, saida):
    import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
    cores = {"claude": "#4C78A8", "gemini": "#E39A32"}
    r = am.groupby(["llm", "nivel"])["ocorrencias_distintas"].agg(["mean", "std", "count"]).reset_index()
    fig, ax = plt.subplots(figsize=(6.4, 3.8)); larg = 0.38
    for i, llm in enumerate(sorted(am["llm"].unique())):
        s = r[r.llm == llm].set_index("nivel").reindex(NIVEIS)
        ax.bar(np.arange(3) + (i - 0.5) * larg, s["mean"], larg, yerr=s["std"] / np.sqrt(s["count"]), capsize=3, label=llm, color=cores.get(llm))
    ax.set_xticks(range(3)); ax.set_xticklabels(["Nível 0", "Nível 1", "Nível 2"]); ax.set_ylabel("Ocorrências distintas por amostra (média ± erro-padrão)")
    ax.legend(frameon=False); ax.spines[["top", "right"]].set_visible(False); fig.tight_layout(); fig.savefig(saida / "fig_media_por_nivel.png", dpi=200); plt.close(fig)
    h = am.pivot_table(index="funcionalidade", columns=["llm", "nivel"], values="ocorrencias_distintas", aggfunc="first")
    fig, ax = plt.subplots(figsize=(6.4, 5.2)); im = ax.imshow(h.values, aspect="auto", cmap="Blues")
    ax.set_xticks(range(h.shape[1])); ax.set_xticklabels([f"{a}\n{b}" for a, b in h.columns], fontsize=7); ax.set_yticks(range(h.shape[0])); ax.set_yticklabels(h.index, fontsize=8)
    for i in range(h.shape[0]):
        for j in range(h.shape[1]): ax.text(j, i, int(h.values[i, j]) if not np.isnan(h.values[i, j]) else "", ha="center", va="center", fontsize=7)
    fig.colorbar(im, label="Ocorrências distintas"); fig.tight_layout(); fig.savefig(saida / "fig_funcionalidade_x_nivel.png", dpi=200); plt.close(fig)

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--raiz", default=str(Path(__file__).resolve().parent.parent)); a = ap.parse_args()
    raiz = Path(a.raiz); res = raiz / "resultados"; out = raiz / "analise"; out.mkdir(exist_ok=True)
    am = pd.read_csv(res / "amostras.csv"); oc = pd.read_csv(res / "ocorrencias.csv", low_memory=False)
    am = am[am["status"].isin(["ok", "truncada"])]
    t1(am, "ocorrencias_distintas").to_csv(out / "T1_friedman_wilcoxon_holm.csv", index=False)
    t2(am, "ocorrencias_distintas").to_csv(out / "T2_llm_por_nivel.csv", index=False)
    am2 = am.copy(); am2["densidade_100_linhas"] = pd.to_numeric(am2["densidade_100_linhas"], errors="coerce")
    t1(am2.dropna(subset=["densidade_100_linhas"]), "densidade_100_linhas").to_csv(out / "sens_T1_densidade.csv", index=False)
    t2(am2.dropna(subset=["densidade_100_linhas"]), "densidade_100_linhas").to_csv(out / "sens_T2_densidade.csv", index=False)
    sem_trunc = am[am["truncada"].astype(str) != "True"]
    t1(sem_trunc, "ocorrencias_distintas").to_csv(out / "sens_T1_sem_truncadas.csv", index=False)
    t2(sem_trunc, "ocorrencias_distintas").to_csv(out / "sens_T2_sem_truncadas.csv", index=False)
    am_s2 = am.copy(); am_s2["ocorrencias_s2"] = contagem_s2(oc, am_s2["amostra_id"]).values
    am_s2[["amostra_id", "llm", "funcionalidade", "nivel", "ocorrencias_distintas", "ocorrencias_s2"]].to_csv(out / "sens_S2_contagem_por_amostra.csv", index=False)
    t1(am_s2, "ocorrencias_s2").to_csv(out / "sens_T1_severidade_S2.csv", index=False)
    t2(am_s2, "ocorrencias_s2").to_csv(out / "sens_T2_severidade_S2.csv", index=False)
    for nome, df in descritivo(am, oc).items(): df.to_csv(out / f"desc_{nome}.csv", index=False)
    graficos(am, out); print("Analise concluida em", out)

if __name__ == "__main__":
    main()
