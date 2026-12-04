---
name: cybersec-dependencias
description: "Revisa dependências, segredos e supply chain de projetos próprios. Use para lockfiles, SBOM, CI/CD, provenance, aplicabilidade de CVEs e priorização de patches."
---

# Dependencias defensiva

Trabalhe com repositórios próprios ou autorizados, código local, configurações exportadas e evidência saneada. Limite a atividade a revisão defensiva, correções e testes locais de propriedades esperadas com dados fictícios. Use as permissões normais do cliente.

## Fluxo

1. Identifique os componentes na versão efetivamente publicada e compare lockfile, SBOM e artefato de release. Registre origem e escopo da evidência.
2. Verifique advisory primário, versão local, backports e exposição antes de priorizar. Use CVSS, EPSS e KEV como sinais distintos.
3. Revise o workflow de build e promoção pelo vínculo entre identidade, digest, permissões e acesso a segredos. Ao reportar possível segredo, cite caminho e tipo com valor redigido.
4. Ao corrigir, prefira a menor atualização compatível e rode as verificações existentes do projeto. Documente rollback e confirme o digest ou versão que entrou em execução.

## Resultado

Para cada achado, registre evidência e localização, versão, propriedade afetada, impacto contextual, proposta de correção e critério de reteste. Separe observado, inferido e desconhecido. Indique testes que foram executados e resultados. Preserve dados sensíveis fora da saída. Use IDs de requisitos somente com versão e fonte verificadas.

## Referências sob demanda

Leia somente os documentos pertinentes à tarefa.

- [SBOM, provenance e promoção de artefatos](references/supply-chain-provenance-sbom.md)
- [Isolamento em CI/CD e ciclo de vida de segredos](references/supply-chain-ci-segredos.md)
- [Priorização com CVE, CWE, CVSS, EPSS e KEV](references/gestao-priorizacao-cve.md)
- [Reconciliação de evidências na triagem de vulnerabilidades](references/gestao-vulnerability-triage.md)
