# Comece pelo exemplo

1. Baixe o ZIP no GitHub em **Code → Download ZIP** ou clone o repositório. Extraia a pasta.
2. Abra a pasta que contém o README no Codex, Claude Code, Cursor, Grok Build, Antigravity ou DeepSeek Harness.
3. Cole o pedido abaixo. A primeira revisão usa um exemplo fictício que já veio com o projeto.

> Leia AGENTS.md e agents/red.md. Revise examples/before/pod.json. Mostre qual configuração merece atenção e onde está a evidência. Compare com examples/after/pod.json e explique em português o que foi corrigido e o que dependeria de observar o sistema em execução.

Se preferir o terminal do Kali, execute na pasta do projeto:

```bash
python3 -m open_security_agent demo
python3 -m open_security_agent aws-findings examples/aws-findings.json
python3 -m open_security_agent list --domain web
python3 -m open_security_agent search "Oracle listener"
```

**Para usar no seu próprio sistema**, abra o checkout e a pasta autorizada no seu cliente. Diga qual projeto, arquivo ou alteração deve ser revisado. Para instalar só as sete especialidades em um projeto que você já abriu no Codex e no Claude Code, rode o instalador a partir do Open Security Agent. Substitua o caminho pelo da sua pasta.

```bash
python3 integrations/install_skills.py ambos --projeto "/caminho/do/seu/projeto"
```

O instalador preserva cópias idênticas e avisa se já existe outra versão de uma especialidade. Os arquivos de trabalho ficam no projeto escolhido. A base completa, a CLI e os oito papéis ficam na pasta do Open Security Agent. Para uma revisão única, basta abrir a pasta e usar o pedido acima. Consulte os [seis clientes](clients.md), o [navegador local](browser.md) e os [testes executados](validation.md).
