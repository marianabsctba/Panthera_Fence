# Arquitetura do Panthera Fence

## Ideia

Auditor de configuração de firewall e roteador que roda inteiro no navegador. A pessoa abre o arquivo de configuração exportado do equipamento, e o Fence mostra o que está exposto, a gravidade, a linha exata do arquivo e o comando que corrige. Nada sai do computador: a página tem `connect-src 'none'`.

Fabricantes:

| Fabricante | Arquivo aceito |
| --- | --- |
| MikroTik (RouterOS 6 e 7) | saída de `/export` ou `/export verbose` (`.rsc`) |
| FortiGate (FortiOS 6 e 7) | backup de configuração em texto (`.conf`), sem senha de cifra |
| pfSense (CE e Plus) | `config.xml` do backup, sem cifra |
| OPNsense | `config.xml` do backup, sem cifra (mesmo leitor do pfSense) |
| IPFire | backup `.ipf` (tar.gz). `js/arquivo.js` tira dele só os arquivos de `/var/ipfire` que interessam e junta num texto, com `### /var/ipfire/<arquivo>` antes de cada um; as regras são `chave,campo0,campo1,...` em `firewall/input`, `firewall/config` e `firewall/outgoing` |
| Sophos Firewall (SFOS) | `Entities.xml` da exportação de configuração, ou o `.tar` que a contém |
| Check Point (Gaia R80 em diante) | `show configuration` do clish e/ou a base de regras em JSON do `mgmt_cli`; os dois juntos viram um modelo só |
| Palo Alto (PAN-OS) | `running-config.xml` |
| Cisco ASA | `show running-config` |

## Fluxo

```
arquivo(s) ──► detectar fabricante ──► leitor do fabricante ──► modelo comum
                                                               │
                         ┌─────────────────────────────────────┤
                         ▼                                     ▼
            regras do fabricante + regras gerais        simulador de pacote
                         │                                     │
                         ▼                                     ▼
                  achados com linha e correção        "este pacote passa?"
                         │
                         ▼
                 tela, impressão (PDF) e relatório .md
```

## Peças

- `js/rede.js`: endereços, máscaras, faixas e portas (IPv4).
- `js/xml.js`: leitor de XML mínimo que guarda o número da linha de cada elemento, para a evidência apontar a linha certa (o `DOMParser` não dá linha e não existe no Node dos testes).
- `js/arquivo.js`: abre o arquivo como texto, inclusive `.tar` e `.tar.gz` da exportação do Sophos e arquivos em UTF-16.
- `js/leitores/*.js`: um leitor por fabricante. Cada um devolve o **modelo comum**:
  - `equipamento`: fabricante, nome, versão, modelo;
  - `interfaces`: nome, endereços e papel (`wan`, `lan` ou desconhecido);
  - `regras`: filtro na ordem em que o equipamento avalia, com origem, destino, serviço, ação, se está ativa, se registra log, e a linha;
  - `nat`: redirecionamentos de porta da internet para dentro;
  - dados próprios de cada fabricante em `bruto`, usados pelas regras dele.
- `js/regras/*.js`: verificações. As do fabricante conhecem os padrões e as falhas daquele equipamento e escrevem a correção na sintaxe dele. As gerais (`gerais.js`) olham só o modelo comum: regra que libera tudo, regra que nunca é alcançada por estar coberta por outra acima, redirecionamento de porta perigosa, regras desativadas e sem log.
- `js/simulador.js`: avalia um pacote (origem, destino, protocolo, porta, por onde chega) contra as regras, na ordem e com o padrão do fabricante quando nada casa. As verificações de exposição usam o mesmo simulador: "um pacote da internet chega no Winbox?".
- `js/relatorio.js`: nota de 0 a 100 e relatório em Markdown com segredos mascarados.
- `js/i18n.js`: língua atual e `tr(pt, en, es)`, usado nos leitores e nas regras na hora da análise. Trocar a língua refaz a análise com os mesmos arquivos.
- `js/textos.js`: textos fixos da tela nas três línguas.
- `js/app.js`: tela.

## Decisões

- **Sem build e sem dependência.** JavaScript em módulos, como os outros Panthera de página única. Testes com `node ferramentas/testar.js`.
- **Padrão do fabricante conta.** O `/export` do MikroTik só traz o que mudou do padrão; o leitor aplica os padrões do RouterOS (serviços ligados, MAC Winbox em todas as interfaces e assim por diante). Na dúvida entre versões, vale o padrão mais inseguro, e o achado diz isso.
- **Condição que não sei avaliar não casa.** Regras com condições que dependem do estado em execução (listas dinâmicas, horário, camada 7) são tratadas como não casando, e o resultado da simulação avisa que é provável, não certo.
- **Segredos nunca aparecem inteiros.** Senha, chave e comunidade SNMP aparecem mascaradas na tela e no relatório.
- **Três línguas no mesmo código.** O texto do achado nasce na língua escolhida, em vez de passar por um dicionário de chaves: assim cada frase fica junto da lógica que a monta, com a concordância certa em cada língua.
- **Publicado por regra ou por NAT.** MikroTik, FortiGate, pfSense, OPNsense, IPFire e Sophos publicam serviço por redirecionamento, e a verificação geral olha o NAT. Check Point, Palo Alto e ASA também liberam direto na regra (`publicaPorRegra`), então a verificação de porta perigosa olha as regras que vêm da internet, sem repetir o que o NAT já apontou.
- **IPv6 fica para depois.** Regras só de IPv6 aparecem na lista, mas não entram na simulação.

## Limites conhecidos

- Os leitores de FortiGate, Sophos, OPNsense, IPFire, Check Point, Palo Alto e Cisco ASA seguem o formato documentado e foram testados com arquivos de exemplo escritos à mão. Arquivos reais de versões diferentes podem trazer campos que o leitor ignora.
- A lista de falhas conhecidas por versão é curta e cobre só as exploradas em massa. Não substitui o boletim do fabricante.
- VDOMs do FortiGate: a configuração é lida como se fosse uma VDOM só. No Palo Alto, só o primeiro vsys. No Check Point, só a camada exportada.
