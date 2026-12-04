# Registro de cobertura e achados

Registre a revisão do código e enumere as superfícies antes de revisar
candidatos. Cada superfície recebe um estado: `revisada`, `pendente`
ou `fora-do-escopo`. Anote a motivação. Use a contagem de
revisadas sobre elegíveis. Uma área pendente continua no denominador.
Evidências de outra revisão ficam históricas até nova conferência.

Para cada candidato, registre localização, propriedade, premissas, risco
contextual e correção proposta. Classifique como `confirmado`,
`precisa-validacao` ou `descartado`. Confirmação exige evidência revisada
e superfície revisada. Uma análise estática pode provar uma propriedade
do código. Efeitos em produção exigem evidência do ambiente correspondente.
Releia a evidência com a hipótese alternativa e confirme se os testes
executados cobrem a conclusão.

## Formato local

```json
{
  "revision": "fixture-local",
  "surfaces": [
    {"id":"login","status":"revisada","reason":"Revisado o serviço de sessão e seus testes."},
    {"id":"fila","status":"pendente","reason":"O manifesto do consumidor ainda precisa ser revisado."}
  ],
  "findings": [
    {"id":"A-01","surface":"fila","status":"precisa-validacao","reason":"Falta a versão efetiva da policy."}
  ]
}
```

Execute `python3 scripts/validar_registro.py /caminho/registro.json` a partir
da pasta desta skill. O validador confere vínculos e estados e imprime a
cobertura. Dados do projeto ficam fora do pacote da skill.
