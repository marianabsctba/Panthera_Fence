# Panthera Fence

Auditor de configuração de firewall e roteador que roda inteiro no navegador. Abra o arquivo de configuração do seu **MikroTik**, **FortiGate**, **pfSense** ou **Sophos Firewall** e veja o que está aberto para a internet, a gravidade, a linha exata do problema e o comando que corrige.

**Powered by Mariana BS**

**No ar:** https://marianabsctba.github.io/Panthera_Fence/

Nada sai do computador. A página tem uma Content-Security-Policy com `connect-src 'none'`: depois de carregada, ela não consegue abrir conexão nenhuma. Senhas, chaves e comunidades SNMP aparecem mascaradas na tela e no relatório.

## O que faz

- **Lê a configuração de verdade**, com os padrões de fábrica de cada equipamento. O `/export` do MikroTik só traz o que mudou; o Fence sabe que Winbox, API e Telnet vêm ligados e que a cadeia `input` aceita tudo se nada bloquear.
- **Simula pacotes.** As verificações de exposição não adivinham pelo texto: elas mandam um pacote "da internet" pelas regras, na ordem em que o equipamento avalia, passando por redirecionamento de porta (dst-nat, VIP, port forward, DNAT). A aba "Simular pacote" deixa você testar qualquer combinação e mostra por qual regra o pacote passou ou parou.
- **Aponta a linha e dá a correção** na sintaxe do fabricante (comandos do RouterOS, blocos `config` do FortiOS, caminho na tela do pfSense e do Sophos).
- **Regras gerais** para todos: regra que libera tudo, regra que nunca é aplicada porque outra acima já cobre, regra redundante, porta perigosa publicada (RDP, SMB, bancos de dados, Telnet, VNC...), regras sem registro e sem descrição.
- **Relatório** em Markdown ou impresso em PDF, com nota de 0 a 100.

### Verificações por fabricante

| | Exemplos |
| --- | --- |
| MikroTik | Winbox, API, SSH, Telnet, FTP e WebFig expostos; DNS aberto (amplificação); SOCKS e proxy abertos; SNMP; teste de banda; UPnP; MAC Winbox e descoberta em todas as interfaces; PPTP; L2TP sem IPsec; IPsec fraco; Wi-Fi aberto, WEP ou WPA; CVE-2018-14847 e CVE-2023-30799 pela versão; falta de log remoto e NTP |
| FortiGate | administração (HTTP, HTTPS, SSH, Telnet, SNMP, FGFM) na interface de internet; admin sem trusthost e sem 2FA; strong-crypto; TLS antigo; VPN SSL com CVE-2024-21762, CVE-2023-27997 e CVE-2022-42475; CVE-2024-55591 e CVE-2022-40684 na administração; usuários de VPN sem 2FA; IPsec fraco e modo agressivo; política da internet sem IPS e antivírus; SNMP public |
| pfSense | administração web e SSH liberados na WAN; web sem TLS; SSH com senha; DNS aberto; WAN sem bloqueio de bogons e redes privadas; SNMP; IPsec e OpenVPN fracos; conta admin padrão |
| Sophos | administração, SSH, portal do usuário, VPN SSL, DNS, SNMP e proxy liberados na zona WAN; regra da internet sem IPS; sem bloqueio de login; senha sem complexidade; IPsec fraco; SNMP public |

## Arquivos aceitos

| Equipamento | Como tirar |
| --- | --- |
| MikroTik (RouterOS 6 e 7) | `/export file=config` e baixe o `config.rsc` em Files |
| FortiGate (FortiOS 6 e 7) | Configuration > Backup > Local PC, **sem** cifra |
| pfSense | Diagnostics > Backup & Restore > Download configuration as XML, **sem** "Encrypt" |
| Sophos Firewall | Backup & firmware > Import export > Export full configuration (o `.tar` abre direto) |

## Limites

- Só IPv4 na simulação. Regras só de IPv6 aparecem na lista, mas não entram nas contas.
- Condições que dependem do equipamento ligado (listas de endereço dinâmicas, usuários, horários, objetos de FQDN) são tratadas como "não casa", e o resultado avisa que é provável. Confirme exposições com um teste de fora.
- Os leitores de FortiGate e Sophos seguem o formato documentado pelos fabricantes e foram testados com os exemplos da pasta `exemplos/`. Arquivos reais de outras versões podem trazer campos que o leitor ainda ignora: abra uma issue com um trecho (sem senhas).
- VDOMs do FortiGate são lidas como se fossem uma só.
- A lista de falhas por versão é curta e cobre só as exploradas em massa. Não substitui o boletim de segurança do fabricante.

O desenho completo está em [docs/arquitetura.md](docs/arquitetura.md).

## Desenvolvimento

Site estático, sem build e sem dependências.

```sh
node ferramentas/servir.js           # http://localhost:8644
node ferramentas/testar.js           # testes dos leitores, regras e simulação
node ferramentas/montar-exemplos.js  # regenera js/exemplos.js a partir de exemplos/
```

Para adicionar uma verificação, escreva a função em `js/regras/<fabricante>.js` e um caso em `exemplos/` que a dispare. Para um fabricante novo, crie o leitor em `js/leitores/`, devolvendo o modelo comum descrito na arquitetura, e registre em `js/analisar.js`.

## Créditos

- Fonte da assinatura: Mr De Haviland (SIL Open Font License, em `fontes/OFL-MrDeHaviland.txt`).
- MikroTik, RouterOS, Winbox, Fortinet, FortiGate, FortiOS, pfSense e Sophos são marcas de seus donos. Este projeto não tem relação com eles.

## Licença

MIT. Feito por Mariana BS.
