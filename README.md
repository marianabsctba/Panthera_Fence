# Panthera Fence

Auditor de configuração de firewall e roteador que roda inteiro no navegador. Abra o arquivo de configuração do seu **MikroTik**, **FortiGate**, **pfSense**, **OPNsense**, **IPFire**, **Sophos Firewall**, **Check Point**, **Palo Alto** ou **Cisco ASA** e veja o que está aberto para a internet, a gravidade, a linha exata do problema e o comando que corrige.

Em português, inglês e espanhol: a página segue a língua do navegador e tem os botões PT, EN e ES no topo. Achados, correções, simulação e relatório mudam junto.

**Powered by Mariana BS**

**No ar:** https://marianabsctba.github.io/Panthera_Fence/

Nada sai do computador. A página tem uma Content-Security-Policy com `connect-src 'none'`: depois de carregada, ela não consegue abrir conexão nenhuma. Senhas, chaves e comunidades SNMP aparecem mascaradas na tela e no relatório.

## O que faz

- **Lê a configuração de verdade**, com os padrões de fábrica de cada equipamento. O `/export` do MikroTik só traz o que mudou; o Fence sabe que Winbox, API e Telnet vêm ligados e que a cadeia `input` aceita tudo se nada bloquear.
- **Simula pacotes.** As verificações de exposição não adivinham pelo texto: elas mandam um pacote "da internet" pelas regras, na ordem em que o equipamento avalia, passando por redirecionamento de porta (dst-nat, VIP, port forward, DNAT, NAT de objeto do ASA, NAT de destino do PAN-OS). A aba "Simular pacote" deixa você testar qualquer combinação e mostra por qual regra o pacote passou ou parou.
- **Aponta a linha e dá a correção** na sintaxe do fabricante (comandos do RouterOS, blocos `config` do FortiOS, `clish` e `mgmt_cli` do Check Point, `set` do PAN-OS, comandos do ASA, caminho na tela do pfSense, do OPNsense, do IPFire e do Sophos).
- **Regras gerais** para todos: regra que libera tudo, regra que nunca é aplicada porque outra acima já cobre, regra redundante, porta perigosa publicada (RDP, SMB, bancos de dados, Telnet, VNC...), regras sem registro e sem descrição.
- **Relatório** em Markdown ou impresso em PDF, com nota de 0 a 100.

### Verificações por fabricante

| | Exemplos |
| --- | --- |
| MikroTik | Winbox, API, SSH, Telnet, FTP e WebFig expostos; DNS aberto (amplificação); SOCKS e proxy abertos; SNMP; teste de banda; UPnP; MAC Winbox e descoberta em todas as interfaces; PPTP; L2TP sem IPsec; IPsec fraco; Wi-Fi aberto, WEP ou WPA; CVE-2018-14847 e CVE-2023-30799 pela versão; falta de log remoto e NTP |
| FortiGate | administração (HTTP, HTTPS, SSH, Telnet, SNMP, FGFM) na interface de internet; admin sem trusthost e sem 2FA; strong-crypto; TLS antigo; VPN SSL com CVE-2024-21762, CVE-2023-27997 e CVE-2022-42475; CVE-2024-55591 e CVE-2022-40684 na administração; usuários de VPN sem 2FA; IPsec fraco e modo agressivo; política da internet sem IPS e antivírus; SNMP public |
| pfSense | administração web e SSH liberados na WAN; web sem TLS; SSH com senha; DNS aberto; WAN sem bloqueio de bogons e redes privadas; SNMP; IPsec e OpenVPN fracos; conta admin padrão |
| OPNsense | as mesmas do pfSense, mais SSH com login de root; aliases do formato novo |
| IPFire | SSH e tela de administração (444) abertos na RED, SSH com senha e com túnel, regra que libera o IPFire inteiro, política de encaminhamento liberada, porta perigosa redirecionada |
| Sophos | administração, SSH, portal do usuário, VPN SSL, DNS, SNMP e proxy liberados na zona WAN; regra da internet sem IPS; sem bloqueio de login; senha sem complexidade; IPsec fraco; SNMP public |
| Check Point | política que deixa a internet chegar no portal do Gaia ou no SSH; falta de regra furtiva (stealth) e de regra de limpeza com log; VPN de acesso remoto e a CVE-2024-24919; allowed-client aberto; Telnet; SNMP v1/v2c e public; sem bloqueio de login; senha mínima curta; admin com /bin/bash; timeouts longos; falta de syslog e NTP |
| Palo Alto | perfil de gerência (HTTPS, HTTP, SSH, Telnet, SNMP, User-ID) em interface de internet; CVE-2024-3400 no GlobalProtect e CVE-2024-0012 na administração pela versão; Telnet e HTTP na porta de gerência; gerência sem permitted-ip; regra da internet sem perfil de segurança; perfis IKE e IPsec fracos em uso; SNMP public; conta admin; timeout longo |
| Cisco ASA | ASDM, SSH e Telnet liberados na outside; VPN de acesso remoto sem segundo fator (CVE-2023-20269); SSH versão 1; IKEv1 e transform sets fracos; modo agressivo ligado; sem enable e sem AAA; listas de acesso soltas; falta de log remoto e NTP |

## Arquivos aceitos

| Equipamento | Como tirar |
| --- | --- |
| MikroTik (RouterOS 6 e 7) | `/export file=config` e baixe o `config.rsc` em Files |
| FortiGate (FortiOS 6 e 7) | Configuration > Backup > Local PC, **sem** cifra |
| pfSense | Diagnostics > Backup & Restore > Download configuration as XML, **sem** "Encrypt" |
| OPNsense | System > Configuration > Backups > Download configuration, **sem** senha de cifra |
| IPFire | System > Backup: crie o backup e baixe o arquivo `.ipf` (o Fence abre o pacote e lê só regras, zonas, objetos e SSH) |
| Sophos Firewall | Backup & firmware > Import export > Export full configuration (o `.tar` abre direto) |
| Check Point (Gaia R80 em diante) | dois arquivos, e dá para abrir um ou os dois juntos: `show configuration` no clish do gateway, e `mgmt_cli -r true show access-rulebase name "Network" details-level full use-object-dictionary true limit 500 --format json` no servidor de gerência |
| Palo Alto (PAN-OS) | Device > Setup > Operations > Export named configuration snapshot, `running-config.xml` |
| Cisco ASA | `show running-config` salvo em texto |

## Limites

- Só IPv4 na simulação. Regras só de IPv6 aparecem na lista, mas não entram nas contas.
- Condições que dependem do equipamento ligado (listas de endereço dinâmicas, usuários, horários, objetos de FQDN) são tratadas como "não casa", e o resultado avisa que é provável. Confirme exposições com um teste de fora.
- Os leitores de FortiGate, Sophos, OPNsense, IPFire, Check Point, Palo Alto e Cisco ASA seguem o formato documentado pelos fabricantes e foram testados com os exemplos da pasta `exemplos/`. Arquivos reais de outras versões podem trazer campos que o leitor ainda ignora: abra uma issue com um trecho (sem senhas).
- VDOMs do FortiGate são lidas como se fossem uma só. No Palo Alto, só o primeiro vsys; no Check Point, só a camada exportada (camadas internas aparecem como "decisão em outra camada").
- Check Point: a regra furtiva e o portal do Gaia dependem de o objeto do gateway estar no dicionário do JSON, o que acontece com `use-object-dictionary true`.
- A lista de falhas por versão é curta e cobre só as exploradas em massa. Não substitui o boletim de segurança do fabricante.

O desenho completo está em [docs/arquitetura.md](docs/arquitetura.md).

## Desenvolvimento

Site estático, sem build e sem dependências.

```sh
node ferramentas/servir.js           # http://localhost:8644
node ferramentas/testar.js           # testes dos leitores, regras, simulação e das três línguas
node ferramentas/montar-exemplos.js  # regenera js/exemplos.js a partir de exemplos/
```

Para adicionar uma verificação, escreva a função em `js/regras/<fabricante>.js` e um caso em `exemplos/` que a dispare. Todo texto que a pessoa lê passa por `tr(pt, en, es)` (de `js/i18n.js`); o teste roda os exemplos nas três línguas e falha se algum título ou explicação ficar igual ao português. Os textos fixos da tela ficam em `js/textos.js`. Para um fabricante novo, crie o leitor em `js/leitores/`, devolvendo o modelo comum descrito na arquitetura, e registre em `js/analisar.js`.

## Créditos

- Fonte da assinatura: Mr De Haviland (SIL Open Font License, em `fontes/OFL-MrDeHaviland.txt`).
- MikroTik, RouterOS, Winbox, Fortinet, FortiGate, FortiOS, pfSense, OPNsense, IPFire, Sophos, Check Point, Gaia, Palo Alto Networks, PAN-OS, GlobalProtect, Cisco e ASA são marcas de seus donos. Este projeto não tem relação com eles.

## Licença

MIT. Feito por Mariana BS.
