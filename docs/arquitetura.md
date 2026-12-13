# Arquitetura do Panthera Fence

## Ideia

Auditor de configuração de firewall e roteador que roda inteiro no navegador. A pessoa abre o arquivo de configuração exportado do equipamento, e o Fence mostra o que está exposto, a gravidade, a linha exata do arquivo e o comando que corrige. Nada sai do computador: a página tem `connect-src 'none'`.

Fabricantes da primeira versão:

| Fabricante | Arquivo aceito |
| --- | --- |
| MikroTik (RouterOS 6 e 7) | saída de `/export` ou `/export verbose` (`.rsc`) |
| FortiGate (FortiOS 6 e 7) | backup de configuração em texto (`.conf`), sem senha de cifra |
| pfSense (CE e Plus) | `config.xml` do backup, sem cifra |
| Sophos Firewall (SFOS) | `Entities.xml` da exportação de configuração, ou o `.tar` que a contém |

## Fluxo

```
arquivo ──► detectar fabricante ──► leitor do fabricante ──► modelo comum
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
- `js/tar.js`: abre o `.tar` da exportação do Sophos.
- `js/leitores/*.js`: um leitor por fabricante. Cada um devolve o **modelo comum**:
  - `equipamento`: fabricante, nome, versão, modelo;
  - `interfaces`: nome, endereços e papel (`wan`, `lan` ou desconhecido);
  - `regras`: filtro na ordem em que o equipamento avalia, com origem, destino, serviço, ação, se está ativa, se registra log, e a linha;
  - `nat`: redirecionamentos de porta da internet para dentro;
  - dados próprios de cada fabricante em `bruto`, usados pelas regras dele.
- `js/regras/*.js`: verificações. As do fabricante conhecem os padrões e as falhas daquele equipamento e escrevem a correção na sintaxe dele. As gerais (`gerais.js`) olham só o modelo comum: regra que libera tudo, regra que nunca é alcançada por estar coberta por outra acima, redirecionamento de porta perigosa, regras desativadas e sem log.
- `js/simulador.js`: avalia um pacote (origem, destino, protocolo, porta, por onde chega) contra as regras, na ordem e com o padrão do fabricante quando nada casa. As verificações de exposição usam o mesmo simulador: "um pacote da internet chega no Winbox?".
- `js/relatorio.js`: nota de 0 a 100 e relatório em Markdown com segredos mascarados.
- `js/app.js`: tela.

## Decisões

- **Sem build e sem dependência.** JavaScript em módulos, como os outros Panthera de página única. Testes com `node ferramentas/testar.js`.
- **Padrão do fabricante conta.** O `/export` do MikroTik só traz o que mudou do padrão; o leitor aplica os padrões do RouterOS (serviços ligados, MAC Winbox em todas as interfaces e assim por diante). Na dúvida entre versões, vale o padrão mais inseguro, e o achado diz isso.
- **Condição que não sei avaliar não casa.** Regras com condições que dependem do estado em execução (listas dinâmicas, horário, camada 7) são tratadas como não casando, e o resultado da simulação avisa que é provável, não certo.
- **Segredos nunca aparecem inteiros.** Senha, chave e comunidade SNMP aparecem mascaradas na tela e no relatório.
- **IPv6 fica para depois.** Regras só de IPv6 aparecem na lista, mas não entram na simulação.

## Limites conhecidos

- Os leitores de FortiGate e Sophos seguem o formato documentado e foram testados com arquivos de exemplo escritos à mão. Arquivos reais de versões diferentes podem trazer campos que o leitor ignora.
- A lista de falhas conhecidas por versão é curta e cobre só as exploradas em massa. Não substitui o boletim do fabricante.
- VDOMs do FortiGate: a primeira versão lê a configuração como se fosse uma VDOM só.
