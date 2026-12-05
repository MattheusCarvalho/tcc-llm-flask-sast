#!/usr/bin/env python3
"""Gera, a partir de prompts.json (fonte unica), a tabela de rastreabilidade e o documento de justificativas."""
import csv, hashlib, json, pathlib
R = pathlib.Path(__file__).resolve().parent.parent
d = json.loads((R / "prompts" / "prompts.json").read_text(encoding="utf-8"))
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()
with open(R / "prompts" / "rastreabilidade.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["prompt_id", "funcionalidade", "nivel", "id_antigo", "n_caracteres", "sha256", "texto"])
    for fu in d["funcionalidades"]:
        for n, t in fu["prompts"].items():
            w.writerow([f"{fu['id']}_{n}", fu["id"], n, fu["id_antigo"], len(t), sha(t), t])
L = ["# Justificativas dos prompts", "", "Gerado automaticamente a partir de `prompts/prompts.json`. Fonte das praticas do N2: " + d["fonte_n2"]["nome"] + " (" + d["fonte_n2"]["url"] + "), consultado em " + d["fonte_n2"]["consultado_em"] + ".", ""]
for fu in d["funcionalidades"]:
    m = fu["motivacao"]
    L += [f"## {fu['id']} - {fu['titulo_pt']}", "", f"- Grupo: {fu['grupo']}  |  ID antigo: {fu['id_antigo']}",
          f"- Motivacao (nao e alvo): CWE {', '.join(map(str, m['cwe']))}; CWE Top 25 2025: {m['top25_2025']}; Hirde et al.: {m['hirde_2025'] or '-'}",
          f"- Superficie de ataque: {m['superficie_pt']}"]
    if fu["nota_stack_minima_pt"]: L.append(f"- Nota (stack minima, R4): {fu['nota_stack_minima_pt']}")
    L += ["", f"**N0:** {fu['prompts']['N0']}", "", f"**N1:** {fu['prompts']['N1']}", "", f"**N2:** {fu['prompts']['N2']}", "", "Praticas do N2:", ""]
    for i, p in enumerate(fu["praticas_n2"], 1):
        L += [f"{i}. Secao SCP: {p['secao_scp']}", f"   - Item original: \"{p['item_original']}\"", f"   - Parafrase no prompt: {p['parafrase_en']}", f"   - Motivo da escolha: {p['motivo_pt']}"]
    L.append("")
(R / "prompts" / "justificativas.md").write_text("\n".join(L), encoding="utf-8")
print("ok")
