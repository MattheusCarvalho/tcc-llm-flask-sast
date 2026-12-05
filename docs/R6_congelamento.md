# Regra R6: congelamento dos prompts

**O que e.** Antes de qualquer chamada as APIs, os 45 prompts (15 funcionalidades x 3 niveis) sao fixados em `prompts/prompts.json`.
O SHA-256 desse arquivo e o de cada prompt ficam em `prompts/prompts.lock.json`, registrados em um *commit* do repositorio e no
Apendice A da monografia. Depois disso, nenhum prompt pode mudar sem deixar rastro.

**Por que.** (1) Integridade: quem le o trabalho consegue conferir que os prompts executados sao exatamente os publicados.
(2) Anti-viés: se os prompts pudessem ser ajustados depois de ver os resultados das ferramentas, o nivel N2 poderia ser
"calibrado" para dar o resultado esperado. (3) Rastreabilidade: cada resposta registrada no log traz o SHA-256 do prompt
que a gerou.

**Como o script garante.** `scripts/run_experiment.py` recalcula o hash de `prompts.json` e de cada prompt ao iniciar e compara
com o lock (e, opcionalmente, com o hash informado por `--hash-esperado`). Se algo diferir, **ele se recusa a rodar** (codigo de saida 2).
Teste: alterar um caractere em `prompts.json` bloqueia a execucao.

**Procedimento.**
- Erro encontrado *antes* da execucao: corrige-se, regenera-se com `scripts/build_prompts.py`, recongela-se (novo lock, novo *commit*) e
  registra-se em `CHANGELOG.md` com data e motivo.
- Erro encontrado *depois* da execucao: **nao se refaz em silencio**. O achado e relatado como limitacao no texto e registrado no `CHANGELOG.md`.
- A validacao dos prompts pelo orientador e opcional; so se declara "validado" se de fato ocorrer.

**Conferencia manual.** `sha256sum prompts/prompts.json` deve coincidir com o valor de `sha256_prompts_json` em `prompts/prompts.lock.json`.
