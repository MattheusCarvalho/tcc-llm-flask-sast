# Dicionario de dados

Nenhum valor e inventado: quando a ferramenta nao fornece o dado, a coluna recebe `N/A`.

## resultados/ocorrencias.csv (uma linha por registro de uma ferramenta)
| Coluna | Significado | Origem |
|---|---|---|
| ocorrencia_id | Identificador sequencial (O00001...) | gerado |
| amostra_id | `{llm}_{funcionalidade}_{nivel}`, ex.: `claude_F04_N2` | gerado |
| llm, funcionalidade, nivel | Atributos da amostra (`claude`/`gemini`; F01-F15; N0/N1/N2) | log de geracao |
| arquivo | Caminho do arquivo analisado, relativo a `codigo_gerado/` | ferramenta |
| ferramenta | `bandit` ou `semgrep` | - |
| regra_id | Bandit: `test_id` (ex.: B608). Semgrep: `check_id` | ferramenta |
| cwe_principal, cwes | Primeira CWE e lista (separada por `\|`) declaradas pela ferramenta. Bandit: `issue_cwe` (uma). Semgrep: `metadata.cwe` (pode ser mais de uma) | ferramenta |
| owasp_2025 | Categoria do OWASP Top 10:2025 derivada da CWE principal (a primeira da lista) pela tabela oficial `referencias/cwe_owasp2025.csv`; `Nao mapeada` se a CWE nao esta na tabela | derivado |
| owasp_original | Rotulo OWASP que a propria ferramenta devolveu (Semgrep `metadata.owasp`; Bandit nao fornece). Preservado para auditoria; as edicoes podem ser misturadas | ferramenta |
| severidade_original | Bandit: `issue_severity` (LOW/MEDIUM/HIGH). Semgrep: `extra.severity` (ERROR/WARNING/INFO) | ferramenta |
| severidade_harmonizada | Semgrep: ERROR->HIGH, WARNING->MEDIUM, INFO->LOW (documentacao do Semgrep); outros valores copiados sem alteracao. Bandit: igual a original | derivado |
| confianca_original | Bandit: `issue_confidence`. Semgrep: `metadata.confidence` | ferramenta |
| linha | Linha inicial da ocorrencia | ferramenta |
| chave_distinta | `arquivo:linha`. Define a **ocorrencia distinta**; se as duas ferramentas apontam a mesma linha, conta uma vez nas metricas | derivado |
| conta_nas_metricas | `sim` para Bandit e para Semgrep com `metadata.category = security`; `nao` para as demais regras do Semgrep | derivado |
| categoria_regra | `metadata.category` do Semgrep (Bandit: `security`) | ferramenta |
| descricao | Mensagem da ferramenta | ferramenta |
| trecho_codigo | Linha da ocorrencia +/- 3, com numeracao | `codigo_gerado/` |

## resultados/ocorrencia_cwe.csv (uma linha por par ocorrencia-CWE)
`ocorrencia_id, amostra_id, cwe, owasp_2025`. Necessaria porque uma regra pode declarar varias CWEs; traz a categoria OWASP de cada CWE.

## resultados/amostras.csv (uma linha por amostra; 90 linhas)
`amostra_id, llm, funcionalidade, nivel, status` (ok / truncada / sem_resposta), `truncada, modelo_devolvido, n_blocos, falha_extracao,
linhas_py_nao_vazias, ocorrencias_distintas` (**metrica primaria**: pares arquivo-linha com `conta_nas_metricas = sim`), `ocorrencias_bandit,
ocorrencias_semgrep, densidade_100_linhas` (sensibilidade), `tokens_entrada, tokens_saida, tokens_raciocinio, latencia_s, tentativas_com_erro`.

## resultados/blocos.csv (um registro por bloco de codigo extraido)
`amostra_id, indice, rotulo` (rotulo do bloco na resposta), `arquivo, n_linhas_nao_vazias, sha256, inferido_python, falha_extracao`.
Regra de extracao (fixa): todos os blocos delimitados por tres crases sao salvos; blocos rotulados `python`/`py`/`python3` viram `.py`;
sem bloco rotulado como Python, o primeiro bloco sem rotulo e tratado como Python (`inferido_python = sim`); sem bloco, `falha_extracao = sim`
(dado do experimento, nao corrigido).

## logs/{claude,gemini}.jsonl (so de acrescimo; uma linha por chamada)
`run_id, amostra_id, llm, funcionalidade, nivel, status, prompt` (literal), `prompt_sha256, prompts_json_sha256, modelo_solicitado, modelo_devolvido,
parametros, inicio_utc, fim_utc, latencia_s, texto` (resposta bruta), `raciocinio` (resumo, quando a API devolve), `motivo_parada, truncada,
tokens_entrada, tokens_saida` (inclui raciocinio), `tokens_raciocinio, request_id, tentativas_com_erro, resposta_sha256, versoes`.
`logs/teste/` guarda as 2 chamadas de medicao de custo; **nao fazem parte dos dados**.

## sast_raw/
Saida bruta e sem alteracao: `bandit.json`, `semgrep.json`, `*.stdout.txt`, `*.stderr.txt`, `comandos.txt`, `semgrep_rules_commit.txt`.

## resultados/manifesto_execucao.json
Versoes (Python, Bandit, Semgrep, SDKs), commit das regras do Semgrep, IDs de modelo devolvidos pelas APIs, SHA-256 de prompts, configuracao, scripts, logs, codigo gerado e resultados.

## Limitacoes de equivalencia entre as ferramentas
- Severidade e confianca sao definidas pelo autor de cada teste/regra; Bandit e Semgrep nao usam a mesma escala nem os mesmos criterios. A analise principal **conta ocorrencias** e nao compara severidade entre ferramentas.
- O Bandit nao tem definicao oficial publicada de severidade e confianca; o Semgrep usa ERROR/WARNING/INFO (equivalentes a HIGH/MEDIUM/LOW) e exige `confidence` nas regras de seguranca.
- O mesmo problema pode receber CWE diferente em cada ferramenta (ex.: `debug=True`).
