# Modelos e parametros

| | Claude Sonnet 5.5 | Gemini 4 Hydrogen |
|---|---|---|
| ID da API | `claude-sonnet-5-5` | `gemini-4-hydrogen` |
| Esforco | `output_config.effort = "max"` (maximo) | `thinking_level = "XHIGH"` (maximo) |
| Raciocinio | adaptativo, resumo solicitado (`display = "summarized"`) | `include_thoughts = true` |
| `max_tokens` / `max_output_tokens` | 65.536 (inclui o raciocinio) | 65.536 (raciocinio tambem conta) |
| Streaming | sim (exigido pela API para saidas longas) | sim |
| temperature / top_p / top_k | nao configurados (a API do Sonnet 5.5 os rejeita; no Gemini 4 sao ignorados) | nao configurados |
| System prompt / ferramentas | nenhum | nenhum |

Cada chamada usa contexto novo. Respostas truncadas sao marcadas (`status = truncada`) e reportadas, sem repeticao por conteudo.
Erros tecnicos (HTTP 429/5xx, conexao) tem novas tentativas com espera crescente, todas registradas em `tentativas_com_erro`.
Um erro nao recuperavel (ex.: parametro recusado pela API) interrompe aquele LLM e fica registrado, sem trocar parametros em silencio.
Os parametros acima vem de `config/experimento.json`. Os nomes exatos aceitos pela API sao conferidos no modo `teste`.
