# Vulnerabilidades em codigo Flask gerado por LLMs: pacote de replicacao

Pacote de replicacao do TCC *Analise de vulnerabilidades de seguranca em funcionalidades web em Flask geradas por LLMs: um estudo
utilizando ferramentas SAST* (Matheus Phelipe Carvalho, UNIRIO, Bacharelado em Sistemas de Informacao; orientador: Jobson Luiz Massolar;
coorientador: Bruno Pedraca).

**Pergunta central.** Quando a instrucao e pouco especifica, LLMs geram codigo com ocorrencias detectaveis por ferramentas SAST, e isso muda
quando a instrucao inclui orientacao de seguranca mais especifica?

**Desenho.** 15 funcionalidades web em Flask x 3 niveis de instrucao (N0 Base, N1 Generico, N2 Especifico) x 2 LLMs (Claude Sonnet 5.5 e
Gemini 4 Hydrogen) = 90 amostras (1 execucao por celula). O codigo e gerado por API, fora de qualquer interface de chat, e analisado por
Bandit e Semgrep. Nenhum codigo gerado e executado.

## Estrutura
| Pasta/arquivo | Conteudo |
|---|---|
| `prompts/` | `prompts.json` (45 prompts, **congelado**), `prompts.lock.json` (SHA-256), `rastreabilidade.csv`, `justificativas.md` |
| `config/experimento.json` | Modelos, esforco, `max_tokens`, semente da ordem de execucao |
| `scripts/` | `run_experiment.py` (pipeline), `analise.py` (estatistica e graficos), `build_prompts.py`, `gerar_docs_prompts.py` |
| `colab_executar.ipynb` | Roteiro para rodar no Google Colab |
| `logs/` | Uma linha JSON por chamada (prompt, resposta bruta, tokens, parametros, erros). So de acrescimo |
| `codigo_gerado/` | Blocos de codigo extraidos, por amostra |
| `sast_raw/` | Saida bruta do Bandit e do Semgrep |
| `resultados/` | CSV consolidados e `manifesto_execucao.json` |
| `analise/` | Tabelas e figuras da analise |
| `monografia/` | Codigo-fonte LaTeX da monografia (compilar com pdflatex e bibtex) |
| `exemplos/` | Trechos de codigo citados na monografia, com o criterio de escolha |
| `referencias/cwe_owasp2025.csv` | Mapeamento CWE -> OWASP Top 10:2025 (paginas oficiais) |
| `docs/` | `R6_congelamento.md`, `dicionario_de_dados.md`, `modelos.md` |

## Como executar
1. `pip install -r requirements.txt` (ou use o notebook no Colab).
2. Defina as chaves **somente** como variaveis de ambiente ou *Colab Secrets*: `ANTHROPIC_API_KEY` e `GEMINI_API_KEY`. Nunca as coloque em arquivos.
3. `python scripts/run_experiment.py --modo verificar` confere os prompts (regra R6).
4. `python scripts/run_experiment.py --modo teste` faz 2 chamadas para medir tokens e custo.
5. `python scripts/run_experiment.py --modo tudo` gera, roda os SAST, consolida e cria o manifesto. A execucao e retomavel.
6. `python scripts/analise.py` produz as tabelas e figuras.

## Integridade dos prompts (R6)
Veja `docs/R6_congelamento.md`. O script se recusa a rodar se `prompts.json` difere do lock.

## Status e licenca
Repositorio publico (https://github.com/MattheusCarvalho/tcc-llm-flask-sast); sera registrado no Zenodo, com DOI, apos a defesa. Codigo: MIT (`LICENSE`). Dados, resultados e documentacao: CC BY 4.0 (`LICENSE-DADOS.md`). Ver tambem `CITATION.cff`.
O texto do checklist OWASP SCP citado nos prompts esta sob CC BY-SA (OWASP).
