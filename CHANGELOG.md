# Registro de mudancas

Todo ajuste nos prompts, no codigo ou nos dados fica registrado aqui, com data e motivo (regra R6).

## [1.0] - 2026-12-05
- Prompts congelados (45: 15 funcionalidades x 3 niveis). SHA-256 em `prompts/prompts.lock.json` e no Apendice A da monografia.
- Script do experimento (`scripts/run_experiment.py`), analise (`scripts/analise.py`) e tabela CWE -> OWASP Top 10:2025.

## [1.1] - 2026-12-05
- Adicionado `monografia/` (fonte LaTeX). Prompts, lock e script de verificacao (R6) inalterados: o hash `aa67df91...5647fef` continua valido.

## [1.1.1] - 2026-12-05
- Monografia: declaracao de uso de IA (secao 4.12 e declaracao final); removida a secao sobre acesso pago ao Gemini. Prompts e lock inalterados.

## [1.1.2] - 2026-12-05
- Licencas definidas: MIT (codigo) e CC BY 4.0 (dados e documentacao), em `LICENSE` e `LICENSE-DADOS.md`.

## [1.2] - 2026-12-05
- Repositorio tornado publico; README e CITATION.cff atualizados; link incluido na monografia. Prompts e lock inalterados.

## [1.2.1] - 2026-12-05
- Monografia (secao 4.5): documentados o registro imediato com fsync, a retomada, o tratamento de sem_resposta e truncada e a extracao em etapa separada. Scripts e prompts inalterados.

## [1.3] - 2026-12-05
- scripts/run_experiment.py: `owasp_2025` passa a vir da CWE principal (1a CWE), como descrito na monografia (secao 4.8); a tabela `ocorrencia_cwe.csv` continua trazendo a categoria de cada CWE.
- scripts/analise.py: adicionadas as sensibilidades S2 (T1 e T2 sem ocorrencias de severidade harmonizada LOW) e T2 sem truncadas; rotulos dos graficos como Nivel 0/1/2. A sensibilidade sem confianca LOW nao foi implementada (decisao pendente do autor).
- Nomes dos niveis removidos da monografia, README e graficos (apenas Nivel 0, 1 e 2). `prompts/prompts.json` nao foi alterado (hash inalterado).
- Monografia: frase sobre analise restrita a arquivos .py (secao 4.5) e definicao operacional das sensibilidades (secoes 4.8 e 4.9).

## [1.3.1] - 2026-12-05
- Monografia, Apendice A: incluido o prompt N1 completo de cada funcionalidade. Scripts e prompts inalterados.
