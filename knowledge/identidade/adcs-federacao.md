---
id: "identidade-adcs-federacao"
title: "AD CS, federação, MFA e governança de certificados"
domain: "identidade"
subdomain: "adcs-federacao"
source_id: "microsoft"
source_url: "https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/active-directory-certificate-services-overview"
source_version: null
published_at: null
retrieved_at: "2026-11-28T17:11:00.585629+00:00"
license: "Original project synthesis"
content_type: "synthesis"
review_status: "editorial"
related_ids: ["identidade-ad-grafo"]
cwe_ids: []
attack_ids: []
language: "pt-BR"
sha256: "7a54f63c2271573aa96ff05ff6e7ca0a5da90154d1c30796c91fe05a65694cae"
---
# AD CS, federação, MFA e governança de certificados

## Resumo técnico e arquitetura

A CA valida inscrição, emite certificado e mantém estado de revogação. A federação transforma claims e propaga confiança entre emissores. MFA protege a etapa de autenticação.

## Pré-requisitos

Catalogue CAs, templates, EKUs, ACL de emissão, identidade federada, recovery, MFA e ciclo de revogação.

## Invariantes e fronteiras de confiança

Uso de certificado para identidade requer associação inequívoca, escopo de emissão mínimo e validação de EKU e status. Alteração de MFA e recuperação exigem identidade forte.

## Classes de falhas, evidências e falsos positivos

Template amplo, claim mapeada incorretamente ou revogação indisponível ampliam confiança. Renovação planejada e inscrição de máquina podem parecer emissão suspeita.

## Avaliação autorizada e interpretação das evidências

Compare versão do template, sujeito esperado, approval e usuário que solicitou em registros sintéticos. Exercite rotação e revogação com certificados de uma CA de teste.

## Mitigação, impacto contextual e reteste

Separe administração de template, CA e aplicações. Restrinja enrollment, aplique MFA resistente a phishing onde couber e reteste o fluxo de recuperação. Avalie o impacto pelo ativo, pela autoridade efetiva e pela condição observável descrita na análise.

## Limitações e questões abertas

Revogação depende de cache e comportamento do consumidor. Uma autenticação forte anterior não garante classificação correta do principal federado.

## Referências primárias

- [Referência principal](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/active-directory-certificate-services-overview)

## Documento relacionado

- [Active Directory, Kerberos e grafo efetivo de privilégios](ad-grafo.md)
