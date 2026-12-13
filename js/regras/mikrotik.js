// Verificações do RouterOS (MikroTik).

import { achado, linhaDe } from '../achado.js';
import { IP_INTERNET, lerFaixa, faixaContem, ipParaNumero, ehPrivado } from '../rede.js';
import { comparar, dentro } from '../versao.js';

// Serviços de gerência e o padrão de fábrica (ligado, a menos que o arquivo diga o contrário).
const SERVICOS = {
  telnet: { porta: 23, sev: 'critica', nome: 'Telnet', claro: true },
  ftp: { porta: 21, sev: 'critica', nome: 'FTP', claro: true },
  www: { porta: 80, sev: 'alta', nome: 'WebFig sem TLS', claro: true },
  ssh: { porta: 22, sev: 'alta', nome: 'SSH' },
  'www-ssl': { porta: 443, sev: 'alta', nome: 'WebFig com TLS', desligadoPadrao: true },
  api: { porta: 8728, sev: 'alta', nome: 'API', claro: true },
  winbox: { porta: 8291, sev: 'critica', nome: 'Winbox' },
  'api-ssl': { porta: 8729, sev: 'alta', nome: 'API com TLS' },
};

function bloqueioWan(b) {
  const lista = b.listaWan ?? 'WAN';
  const criar = b.listaWan ? '' : `/interface list add name=WAN\n/interface list member add list=WAN interface=${[...b.ondeWan][0]}\n`;
  return `${criar}/ip firewall filter
add chain=input action=accept connection-state=established,related,untracked comment="respostas de conexões do roteador"
add chain=input action=drop connection-state=invalid
add chain=input action=accept protocol=icmp
add chain=input action=drop in-interface-list=${lista} comment="nada entra no roteador pela internet"
# as regras acima precisam ficar no fim da cadeia input; mova com:
# /ip firewall filter move [find comment="nada entra no roteador pela internet"] destination=999`;
}

// O pacote vindo da internet chega no próprio roteador?
function chegaNoRoteador(modelo, protocolo, porta) {
  for (const wan of modelo.bruto.ondeWan) {
    const r = modelo.simular({ origem: IP_INTERNET, destino: 'equipamento', protocolo, porta, entrada: wan });
    if (r.decisao === 'passa' && r.cadeia === 'input') return { ...r, wan };
  }
  return null;
}

function evidenciaExposicao(modelo, r, linhaExtra) {
  return [linhaExtra ? linhaDe(modelo, linhaExtra) : null, r.regra ? linhaDe(modelo, r.regra.linha) : null];
}

function textoPorque(r, base) {
  const como = r.regra ? `A regra da linha ${r.regra.linha} aceita esse acesso.` : 'Nenhuma regra da cadeia input bloqueia, e o RouterOS aceita o que não for bloqueado.';
  return `${base} ${como}${r.incerto ? ' Algumas condições dependem do estado do roteador em execução: confirme com um teste de fora.' : ''}`;
}

export function verificarMikrotik(modelo) {
  const b = modelo.bruto;
  const saida = [];
  const add = (a) => saida.push(achado(a));

  if (modelo.wanPresumida) {
    add({
      id: 'MT-WAN-PRESUMIDA', severidade: 'info', titulo: 'Não encontrei qual interface é a internet',
      porque: 'O arquivo não tem lista WAN, cliente DHCP, PPPoE nem endereço público. Considerei ether1 como a saída para a internet, como no padrão de fábrica.',
      correcao: '/interface list add name=WAN\n/interface list member add list=WAN interface=<interface da operadora>',
    });
  }

  // Serviços de gerência.
  for (const [nome, s] of Object.entries(SERVICOS)) {
    const aj = b.ajuste('ip service', nome);
    const p = aj?.props ?? {};
    const desligado = p.disabled ? p.disabled === 'yes' : !!s.desligadoPadrao;
    if (desligado) continue;
    const porta = Number(p.port) || s.porta;
    const enderecos = (p.address ?? '').split(',').filter(Boolean).map(lerFaixa).filter(Boolean);
    const restrito = enderecos.length && !enderecos.some((f) => faixaContem(f, IP_INTERNET));
    const r = restrito ? null : chegaNoRoteador(modelo, 'tcp', porta);
    if (r) {
      add({
        id: `MT-SERVICO-EXPOSTO-${nome.toUpperCase()}`, severidade: s.sev,
        titulo: `${s.nome} do roteador aberto para a internet (porta ${porta})`,
        porque: textoPorque(r, `Qualquer pessoa na internet consegue tentar entrar no ${s.nome}, que é usado por robôs de força bruta o tempo todo${nome === 'winbox' ? ' e já teve falha que entregava as senhas sem login (CVE-2018-14847)' : ''}${s.claro ? ', e a senha trafega sem cifra' : ''}.`),
        evidencia: evidenciaExposicao(modelo, r, aj?.linha),
        correcao: `/ip service set ${nome} address=<rede de gerência, ex. 192.168.88.0/24>${s.claro ? `\n/ip service set ${nome} disabled=yes` : ''}\n${bloqueioWan(b)}`,
      });
    } else if (s.claro) {
      add({
        id: `MT-SERVICO-SEM-CIFRA-${nome.toUpperCase()}`, severidade: 'baixa',
        titulo: `${s.nome} ligado, com senha sem cifra`,
        porque: `Não está aberto para a internet, mas quem estiver na rede interna pode capturar a senha de quem usa o ${s.nome}.`,
        evidencia: [aj ? linhaDe(modelo, aj.linha) : null],
        correcao: `/ip service set ${nome} disabled=yes`,
      });
    }
  }

  // Porta qualquer: o roteador tem bloqueio final na entrada?
  const qualquer = chegaNoRoteador(modelo, 'tcp', 51413);
  if (qualquer) {
    add({
      id: 'MT-ENTRADA-SEM-BLOQUEIO', severidade: 'critica', titulo: 'O roteador aceita conexão da internet em qualquer porta',
      porque: textoPorque(qualquer, 'A cadeia input não termina com um bloqueio para o que vem da internet. Qualquer serviço que for ligado no futuro já nasce exposto.'),
      evidencia: [qualquer.regra ? linhaDe(modelo, qualquer.regra.linha) : null],
      correcao: bloqueioWan(b),
    });
  }

  // Encaminhamento da internet para a rede interna.
  const lan = modelo.interfaces.find((i) => i.papel === 'lan' && i.enderecos.some((e) => ehPrivado(ipParaNumero(e.split('/')[0]) ?? 0)));
  if (lan) {
    const f = lerFaixa(lan.enderecos[0]);
    const alvo = f.de + Math.min(10, f.ate - f.de - 1);
    const wan = [...b.ondeWan][0];
    const r = modelo.simular({ origem: IP_INTERNET, destino: alvo, protocolo: 'tcp', porta: 445, entrada: wan });
    if (r.decisao === 'passa') {
      add({
        id: 'MT-ENCAMINHAMENTO-ABERTO', severidade: 'alta', titulo: 'A cadeia forward deixa a internet abrir conexão com a rede interna',
        porque: `Um pacote novo vindo de ${wan} para ${lan.nome} passa ${r.regra ? `pela regra da linha ${r.regra.linha}` : 'porque nada o bloqueia'}. Hoje o NAT esconde a rede, mas vizinhos da operadora, IPv6 e redirecionamentos mal feitos chegam direto nas máquinas.`,
        evidencia: [r.regra ? linhaDe(modelo, r.regra.linha) : null],
        correcao: `/ip firewall filter
add chain=forward action=accept connection-state=established,related,untracked
add chain=forward action=drop connection-state=invalid
add chain=forward action=drop in-interface-list=${b.listaWan ?? 'WAN'} connection-nat-state=!dstnat comment="só entra da internet o que foi redirecionado"`,
      });
    }
  }

  // DNS aberto.
  const dns = b.ajuste('ip dns');
  if (dns?.props['allow-remote-requests'] === 'yes') {
    const r = chegaNoRoteador(modelo, 'udp', 53);
    if (r) {
      add({
        id: 'MT-DNS-ABERTO', severidade: 'critica', titulo: 'DNS do roteador responde para a internet inteira',
        porque: textoPorque(r, 'Resolvedor DNS aberto é usado como canhão em ataques de negação de serviço por amplificação: o seu link vira arma contra terceiros e fica lento.'),
        evidencia: evidenciaExposicao(modelo, r, dns.linha),
        correcao: `/ip firewall filter add chain=input in-interface-list=${b.listaWan ?? 'WAN'} protocol=udp dst-port=53 action=drop comment="DNS só para a rede interna"\n/ip firewall filter add chain=input in-interface-list=${b.listaWan ?? 'WAN'} protocol=tcp dst-port=53 action=drop\n# ou, se ninguém usa o roteador como DNS: /ip dns set allow-remote-requests=no`,
      });
    }
  }

  // SNMP.
  const snmp = b.ajuste('snmp');
  if (snmp?.props.enabled === 'yes') {
    const com = b.secao('snmp community');
    const nomes = com.map((c) => c.props.name).filter(Boolean);
    const publica = !nomes.length || nomes.includes('public');
    const r = chegaNoRoteador(modelo, 'udp', 161);
    if (r) {
      add({
        id: 'MT-SNMP-EXPOSTO', severidade: 'alta', titulo: 'SNMP aberto para a internet',
        porque: textoPorque(r, `O SNMP entrega rotas, interfaces e nomes para quem souber a comunidade${publica ? ', e aqui ela continua "public"' : ''}.`),
        evidencia: evidenciaExposicao(modelo, r, snmp.linha),
        correcao: '/snmp community set [find] addresses=<servidor de monitoramento>/32\n/ip firewall filter add chain=input in-interface-list=WAN protocol=udp dst-port=161 action=drop',
      });
    } else if (publica) {
      add({
        id: 'MT-SNMP-PUBLIC', severidade: 'media', titulo: 'SNMP com a comunidade padrão "public"',
        porque: 'Qualquer máquina da rede interna lê a configuração de rede do roteador.',
        evidencia: [linhaDe(modelo, snmp.linha), com[0] ? linhaDe(modelo, com[0].linha) : null],
        correcao: '/snmp community set [find default=yes] name=<nome difícil> addresses=<servidor de monitoramento>/32\n# melhor ainda: SNMPv3 com authentication-protocol=SHA1 e encryption-protocol=AES',
      });
    }
  }

  // Proxy e SOCKS: abuso clássico de roteador MikroTik.
  for (const [secao, porta0, nome, id] of [['ip socks', 1080, 'SOCKS', 'MT-SOCKS'], ['ip proxy', 8080, 'proxy web', 'MT-PROXY']]) {
    const aj = b.ajuste(secao);
    if (aj?.props.enabled !== 'yes') continue;
    const porta = Number(aj.props.port) || porta0;
    const r = chegaNoRoteador(modelo, 'tcp', porta);
    add({
      id, severidade: r ? 'critica' : 'media',
      titulo: r ? `${nome} do roteador aberto para a internet` : `${nome} ligado no roteador`,
      porque: r
        ? textoPorque(r, `Roteadores com ${nome} aberto viram ponte para criminosos esconderem a origem de ataques e fraudes, e o IP que aparece é o seu. Isso também é sinal clássico de roteador já invadido.`)
        : `Ligar ${nome} no roteador é raro. Se ninguém ligou de propósito, trate como sinal de invasão: troque as senhas e atualize.`,
      evidencia: [linhaDe(modelo, aj.linha), r?.regra ? linhaDe(modelo, r.regra.linha) : null],
      correcao: `/${secao} set enabled=no`,
    });
  }

  // Servidor de teste de banda.
  const bt = b.ajuste('tool bandwidth-server');
  if (bt?.props.enabled !== 'no') {
    const r = chegaNoRoteador(modelo, 'tcp', 2000);
    add({
      id: 'MT-TESTE-DE-BANDA', severidade: r ? 'media' : 'baixa',
      titulo: r ? 'Servidor de teste de banda aberto para a internet' : 'Servidor de teste de banda ligado',
      porque: `${r ? 'Pela internet, alguém pode usar o teste para encher o seu link ou tentar senhas na porta 2000.' : 'Vem ligado de fábrica e quase nunca é usado.'}`,
      evidencia: [bt ? linhaDe(modelo, bt.linha) : null],
      correcao: '/tool bandwidth-server set enabled=no',
    });
  }

  // UPnP.
  const upnp = b.ajuste('ip upnp');
  if (upnp?.props.enabled === 'yes') {
    add({
      id: 'MT-UPNP', severidade: 'media', titulo: 'UPnP ligado',
      porque: 'Com UPnP, qualquer programa da rede interna, inclusive um vírus, abre porta para a internet sem ninguém aprovar.',
      evidencia: [linhaDe(modelo, upnp.linha)],
      correcao: '/ip upnp set enabled=no',
    });
  }

  // Acesso por MAC e descoberta de vizinhos.
  for (const [secao, id, nome] of [['tool mac-server', 'MT-MAC-TELNET', 'Telnet por MAC'], ['tool mac-server mac-winbox', 'MT-MAC-WINBOX', 'Winbox por MAC']]) {
    const aj = b.ajuste(secao);
    const lista = aj?.props['allowed-interface-list'];
    if (aj?.props.disabled === 'yes' || (lista && lista !== 'all')) continue;
    add({
      id, severidade: 'media', titulo: `${nome} liberado em todas as interfaces`,
      porque: `Quem está no mesmo segmento da interface da operadora consegue abrir o ${nome} do roteador sem passar pelo firewall de IP.`,
      evidencia: [aj ? linhaDe(modelo, aj.linha) : null],
      correcao: `/${secao} set allowed-interface-list=${b.listaLan ?? 'LAN'}`,
    });
  }
  const viz = b.ajuste('ip neighbor discovery-settings');
  const listaViz = viz?.props['discover-interface-list'];
  if (!listaViz || listaViz === 'all') {
    add({
      id: 'MT-DESCOBERTA', severidade: 'baixa', titulo: 'Roteador se anuncia em todas as interfaces',
      porque: 'A descoberta de vizinhos conta modelo, versão e endereço do roteador para quem estiver do lado da operadora.',
      evidencia: [viz ? linhaDe(modelo, viz.linha) : null],
      correcao: `/ip neighbor discovery-settings set discover-interface-list=${b.listaLan ?? 'LAN'}`,
    });
  }

  const romon = b.ajuste('tool romon');
  if (romon?.props.enabled === 'yes') {
    add({
      id: 'MT-ROMON', severidade: 'baixa', titulo: 'RoMON ligado',
      porque: 'O RoMON dá acesso de gerência por camada 2 entre roteadores, por fora do firewall de IP.',
      evidencia: [linhaDe(modelo, romon.linha)],
      correcao: '/tool romon set enabled=no',
    });
  }

  const ssh = b.ajuste('ip ssh');
  if (ssh?.props['strong-crypto'] !== 'yes') {
    add({
      id: 'MT-SSH-CRIPTO', severidade: 'baixa', titulo: 'SSH aceita criptografia fraca',
      porque: 'Sem strong-crypto, o SSH ainda negocia algoritmos antigos (SHA-1, chaves curtas).',
      evidencia: [ssh ? linhaDe(modelo, ssh.linha) : null],
      correcao: '/ip ssh set strong-crypto=yes',
    });
  }

  // VPNs.
  const pptp = b.ajuste('interface pptp-server server');
  if (pptp?.props.enabled === 'yes') {
    add({
      id: 'MT-PPTP', severidade: 'alta', titulo: 'Servidor PPTP ligado',
      porque: 'O PPTP usa MS-CHAPv2, quebrado há mais de dez anos: quem captura o login recupera a senha.',
      evidencia: [linhaDe(modelo, pptp.linha)],
      correcao: '/interface pptp-server server set enabled=no\n# migre para WireGuard: /interface wireguard add name=wg-acesso listen-port=13231',
    });
  }
  const l2tp = b.ajuste('interface l2tp-server server');
  if (l2tp?.props.enabled === 'yes' && !['yes', 'required'].includes(l2tp.props['use-ipsec'])) {
    add({
      id: 'MT-L2TP-SEM-IPSEC', severidade: 'media', titulo: 'L2TP sem IPsec',
      porque: 'L2TP sozinho não cifra nada: login e tráfego da VPN passam em claro.',
      evidencia: [linhaDe(modelo, l2tp.linha)],
      correcao: '/interface l2tp-server server set use-ipsec=required ipsec-secret=<segredo longo>',
    });
  }
  const fracos = /(^|,)(des|3des|md5|null|modp768|modp1024)(,|$)/;
  for (const sec of ['ip ipsec proposal', 'ip ipsec profile']) {
    for (const c of b.secao(sec)) {
      const campos = ['enc-algorithms', 'auth-algorithms', 'pfs-group', 'enc-algorithm', 'hash-algorithm', 'dh-group'].filter((k) => fracos.test(c.props[k] ?? ''));
      if (!campos.length) continue;
      add({
        id: 'MT-IPSEC-FRACO', severidade: 'media', titulo: 'IPsec com algoritmo fraco',
        porque: `${campos.map((k) => `${k}=${c.props[k]}`).join(', ')}: DES, 3DES, MD5 e grupos DH de 768 e 1024 bits já não protegem contra quem grava o tráfego hoje para quebrar depois.`,
        evidencia: [linhaDe(modelo, c.linha)],
        correcao: `/${sec} set ${c.alvo || '[find default=yes]'} ${sec.endsWith('proposal') ? 'enc-algorithms=aes-256-gcm auth-algorithms=sha256 pfs-group=modp2048' : 'enc-algorithm=aes-256 hash-algorithm=sha256 dh-group=ecp256,modp2048'}`,
      });
    }
  }
  for (const c of b.secao('ip ipsec peer')) {
    if (c.props['exchange-mode'] === 'aggressive') {
      add({
        id: 'MT-IPSEC-AGRESSIVO', severidade: 'media', titulo: 'IPsec em modo agressivo',
        porque: 'No modo agressivo, quem só escuta a negociação consegue tentar adivinhar a chave compartilhada fora da rede.',
        evidencia: [linhaDe(modelo, c.linha)],
        correcao: `/ip ipsec peer set [find name=${c.props.name ?? '<par>'}] exchange-mode=ike2`,
      });
    }
  }

  // Wi-Fi (pacote wireless antigo e wifi novo).
  const perfis = new Map();
  for (const c of b.secao('interface wireless security-profiles')) {
    const nome = c.props.name ?? (/default/.test(c.alvo) ? 'default' : c.alvo);
    perfis.set(nome, { ...(perfis.get(nome) ?? {}), ...c.props, linha: c.linha });
  }
  for (const w of b.secao('interface wireless')) {
    if (w.props.disabled === 'yes') continue;
    const perfil = perfis.get(w.props['security-profile'] ?? 'default') ?? { mode: 'none' };
    const modo = perfil.mode ?? 'none';
    const tipos = perfil['authentication-types'] ?? '';
    if (modo === 'none') {
      add({ id: 'MT-WIFI-ABERTO', severidade: 'alta', titulo: `Wi-Fi ${w.props.ssid ?? ''} sem senha`.trim(), porque: 'A rede sem fio aceita qualquer pessoa ao alcance do sinal, já dentro da rede interna.', evidencia: [linhaDe(modelo, w.linha)], correcao: '/interface wireless security-profiles set [find default=yes] mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key=<senha longa>' });
    } else if (/static-keys/.test(modo)) {
      add({ id: 'MT-WIFI-WEP', severidade: 'alta', titulo: 'Wi-Fi com WEP', porque: 'WEP se quebra em minutos.', evidencia: [linhaDe(modelo, perfil.linha)], correcao: '/interface wireless security-profiles set [find] mode=dynamic-keys authentication-types=wpa2-psk' });
    } else if (/(^|,)wpa-psk/.test(tipos) && !/wpa2/.test(tipos)) {
      add({ id: 'MT-WIFI-WPA1', severidade: 'media', titulo: 'Wi-Fi só com WPA', porque: 'WPA (TKIP) tem falhas conhecidas; use WPA2 ou WPA3.', evidencia: [linhaDe(modelo, perfil.linha)], correcao: '/interface wireless security-profiles set [find] authentication-types=wpa2-psk' });
    }
  }
  for (const w of b.secao('interface wifi')) {
    if (w.props.disabled === 'yes') continue;
    const tipos = w.props['security.authentication-types'];
    if (!tipos && !w.props.security && !w.props.configuration) {
      add({ id: 'MT-WIFI-ABERTO', severidade: 'alta', titulo: 'Wi-Fi sem senha', porque: 'A interface Wi-Fi não tem tipo de autenticação: a rede fica aberta.', evidencia: [linhaDe(modelo, w.linha)], correcao: `/interface wifi set ${w.alvo || '[find]'} security.authentication-types=wpa2-psk,wpa3-psk security.passphrase=<senha longa>` });
    } else if (tipos && /(^|,)wpa-psk/.test(tipos) && !/wpa2|wpa3/.test(tipos)) {
      add({ id: 'MT-WIFI-WPA1', severidade: 'media', titulo: 'Wi-Fi só com WPA', porque: 'WPA (TKIP) tem falhas conhecidas; use WPA2 ou WPA3.', evidencia: [linhaDe(modelo, w.linha)], correcao: `/interface wifi set ${w.alvo || '[find]'} security.authentication-types=wpa2-psk,wpa3-psk` });
    }
  }

  // Versão com falha explorada.
  const v = modelo.equipamento.versao;
  if (v) {
    if (comparar(v, '6.40.8') < 0 || dentro(v, [['6.41', '6.42']])) {
      add({ id: 'MT-CVE-2018-14847', severidade: 'critica', titulo: `RouterOS ${v} com a falha do Winbox que entrega as senhas`, porque: 'A CVE-2018-14847 deixa ler o arquivo de usuários pelo Winbox sem login. Foi usada em massa para montar botnets com roteadores MikroTik.', referencias: ['CVE-2018-14847'], correcao: '/system package update check-for-updates\n/system package update install\n# depois da atualização, troque todas as senhas: elas podem já ter vazado' });
    }
    if (comparar(v, '7') < 0 && (comparar(v, '6.48.7') < 0 || dentro(v, [['6.49', '6.49.6']]))) {
      add({ id: 'MT-CVE-2023-30799', severidade: 'alta', titulo: `RouterOS ${v} com escalada de admin para super-admin`, porque: 'A CVE-2023-30799 transforma qualquer conta de administrador em controle total do sistema operacional do roteador.', referencias: ['CVE-2023-30799'], correcao: '/system package update install\n# vá para 6.49.7 ou mais nova, ou para o RouterOS 7' });
    }
  }

  // Registro e hora.
  const remoto = b.adicionados('system logging action').some((a) => a.props.target === 'remote' && a.props.remote);
  if (!remoto) {
    add({ id: 'MT-SEM-LOG-REMOTO', severidade: 'baixa', titulo: 'Logs só ficam no roteador', porque: 'Se o roteador for invadido ou reiniciado, o registro do que aconteceu some junto.', correcao: '/system logging action add name=remoto target=remote remote=<IP do syslog>\n/system logging add action=remoto topics=info,warning,error,critical,account,firewall' });
  }
  const ntp = b.ajuste('system ntp client');
  if (ntp?.props.enabled !== 'yes' && !b.adicionados('system ntp client servers').length) {
    add({ id: 'MT-SEM-NTP', severidade: 'baixa', titulo: 'Relógio sem sincronização', porque: 'Sem hora certa, os logs não batem com os de outros equipamentos numa investigação.', correcao: '/system ntp client set enabled=yes\n/system ntp client servers add address=a.st1.ntp.br\n/system ntp client servers add address=b.st1.ntp.br' });
  }

  // Segredos no arquivo e usuários.
  const comSegredo = modelo.linhas.map((l, i) => ({ l, i })).filter(({ l }) => /(password|pre-shared-key|passphrase|secret|ipsec-secret)=/.test(l));
  if (comSegredo.length) {
    add({ id: 'MT-SEGREDOS-NO-ARQUIVO', severidade: 'info', titulo: `O arquivo tem ${comSegredo.length} senha(s) em texto`, porque: 'A exportação foi feita com show-sensitive. Aqui elas aparecem mascaradas, mas não mande esse arquivo para ninguém.', evidencia: comSegredo.slice(0, 3).map(({ i }) => linhaDe(modelo, i + 1)), correcao: '# para compartilhar, exporte sem senhas:\n/export file=config-sem-senhas' });
  }
  add({ id: 'MT-USUARIOS', severidade: 'info', titulo: 'Confira os usuários à parte', porque: 'O /export não traz usuários. Veja se o usuário admin de fábrica foi renomeado ou removido, se todos têm senha forte e se cada um está no grupo certo.', correcao: '/user print detail\n/user add name=<seu-nome> group=full password=<senha longa>\n/user disable admin' });

  return saida;
}
