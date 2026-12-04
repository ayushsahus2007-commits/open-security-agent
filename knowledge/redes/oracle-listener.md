# Oracle Net e TNS Listener: inventário, correção e evidências

## Aplicabilidade do alerta histórico

O alerta Oracle para CVE-2012-1675, também conhecido como TNS Listener Poison
ou TNS poisoning, enumera versões específicas de Oracle Database. Use a versão
efetiva do produto, os patches instalados e o advisory compatível para decidir
se o alerta histórico se aplica. Um banner que identifica Oracle Net ou uma
porta de listener acessível indica superfície exposta. O estado da correção
depende da revisão e da configuração efetivas.

## Evidências para revisão defensiva

Peça ao administrador uma exportação da versão e dos patches, a política de
origem de registros de serviço e o inventário de listeners por ambiente.
Compare registros aceitos com o conjunto de nós esperados e correlacione
alterações inesperadas com mudanças autorizadas de topologia ou manutenção.
Em Oracle RAC, identifique se a configuração examinada pertence a um listener
SCAN gerenciado pelo agente de cluster. A documentação do produto descreve
casos em que o agente determina os valores efetivos.

## Correção e reteste

Use a solução do fabricante aplicável à edição e à topologia. Revise restrições
de registro de serviço conforme a documentação da versão instalada e a
segmentação prevista para a administração do serviço. Valide por inventário
de patches, configuração efetiva, logs existentes e comparação com a linha de
base em ambiente próprio. Preserve a evidência de que serviços legítimos
continuam disponíveis após a correção.

## Fontes primárias

- [Alerta Oracle CVE-2012-1675](https://www.oracle.com/security-alerts/alert-cve-2012-1675.html)
- [Parâmetros do Oracle Net Listener, documentação 19c](https://docs.oracle.com/en/database/oracle/oracle-database/19/netrf/oracle-net-listener-parameters-in-listener-ora.html)

Origem no pacote CyberSec 2.0.2: `redes-oracle-listener`. A fonte primária e versões aplicáveis constam no texto. SHA-256 do corpo de origem: `96b6e6b85e37be9604fc9790ce7efccf341bbe2ed36ece3a8732e679033abbce`.
