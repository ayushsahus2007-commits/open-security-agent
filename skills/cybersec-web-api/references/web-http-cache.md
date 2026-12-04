# Consistência de HTTP, parsers e cache compartilhado

## Resumo técnico e arquitetura

A cadeia converte método, URI, autoridade, cabeçalhos e framing. O cache tem chave, variantes, política de armazenamento, freshness e revalidação.

## Pré-requisitos

Liste CDN, reverse proxies, origens, versões HTTP, redirects e regras de chave de cache. Separe configurado, publicado e observado.

## Invariantes e fronteiras de confiança

Decisão de acesso e roteamento devem usar interpretação canônica consistente. Uma resposta personalizada exige política explícita sobre compartilhamento e variação. Identidade verificada no edge precisa de ligação à identidade da origem.

## Classes de falhas, evidências e falsos positivos

Headers influentes omitidos da chave, divergência de normalização e regras de cache em conflito podem causar exposição ou inconsistência. Stale e revalidation explicam divergência legítima.

## Avaliação autorizada e interpretação das evidências

Use fixtures locais com dois perfis fictícios e represente cada decisão como chave, origem, versão e resultado. Compare traces de objetos públicos e privados sem payloads ofensivos.

## Mitigação, impacto contextual e reteste

Defina política explícita para respostas privadas, alinhe normalização e rejeite entradas ambíguas por padrão no parser. Reteste variantes, revalidação, cache miss e mudança de sessão. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Headers Age e Vary precisam de análise conjunta com o CDN. Prova de exposição exige evidência do conteúdo e do contexto. Consulte RFC 9110 e 9112.

## Referências primárias

- [Referência principal](https://www.rfc-editor.org/rfc/rfc9111.html)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc9110.html)
- [Referência complementar](https://www.rfc-editor.org/rfc/rfc6265.html)

## Documento relacionado

- [Sessões, origem e fronteiras navegador-servidor](web-sessoes-origem.md)

Origem no pacote CyberSec 2.0.2: `web-http-cache`. A fonte primária e versões aplicáveis constam no texto. SHA-256 do corpo de origem: `dc918560f33b9943546c564e235ce64a9c21da86c5690f65248630cc4d7d82ae`.
