// Verificações do Sophos Firewall (SFOS).

import { achado, linhaDe } from '../achado.js';
import { IP_INTERNET } from '../rede.js';
import { texto, buscar, filho } from '../xml.js';
import { ACESSO_EQUIPAMENTO, portaDoAcesso } from '../leitores/sophos.js';
import { tr } from '../i18n.js';

const MOTIVO = {
  HTTPS: () => tr('a administração web do Sophos já teve desvio de autenticação explorado em massa (CVE-2022-1040) e é alvo constante de força bruta', 'the Sophos web administration already had an authentication bypass exploited at scale (CVE-2022-1040) and is a constant brute force target', 'la administración web de Sophos ya tuvo una evasión de autenticación explotada en masa (CVE-2022-1040) y es blanco constante de fuerza bruta'),
  SSH: () => tr('robôs tentam senhas de administrador o tempo todo', 'bots try administrator passwords all the time', 'los robots prueban contraseñas de administrador todo el tiempo'),
  UserPortal: () => tr('o portal do usuário foi a porta de entrada das campanhas que exploraram a CVE-2022-1040 e a CVE-2022-3236', 'the user portal was the way in for the campaigns that exploited CVE-2022-1040 and CVE-2022-3236', 'el portal del usuario fue la puerta de entrada de las campañas que explotaron la CVE-2022-1040 y la CVE-2022-3236'),
  SSLVPN: () => tr('a VPN fica exposta como qualquer VPN; mantenha o firmware em dia e use segundo fator', 'the VPN is exposed like any VPN; keep the firmware updated and use a second factor', 'la VPN queda expuesta como cualquier VPN; mantén el firmware al día y usa segundo factor'),
  DNS: () => tr('resolvedor DNS respondendo para a internet vira canhão de ataques de amplificação', 'a DNS resolver answering the internet becomes a cannon for amplification attacks', 'un resolvedor DNS que responde a internet se vuelve cañón de ataques de amplificación'),
  SNMP: () => tr('quem souber a comunidade lê rotas, interfaces e nomes', 'whoever knows the community reads routes, interfaces and names', 'quien sepa la comunidad lee rutas, interfaces y nombres'),
  WebProxy: () => tr('proxy aberto vira ponte para criminosos esconderem a origem de ataques, e o IP que aparece é o seu', 'an open proxy becomes a bridge for criminals to hide where attacks come from, and the IP that shows up is yours', 'un proxy abierto se vuelve puente para que criminales oculten el origen de ataques, y la IP que aparece es la tuya'),
  SMTPRelay: () => tr('relay aberto manda spam em seu nome e põe o seu IP em listas de bloqueio', 'an open relay sends spam in your name and puts your IP on block lists', 'un relay abierto manda spam en tu nombre y pone tu IP en listas de bloqueo'),
};

export function verificarSophos(modelo) {
  const b = modelo.bruto;
  const saida = [];
  const add = (a) => saida.push(achado(a));
  const todos = b.todos;

  // Acesso ao equipamento a partir de zonas WAN.
  for (const zona of b.zonas.values()) {
    if (zona.tipo.toUpperCase() !== 'WAN') continue;
    for (const s of zona.acesso) {
      const info = ACESSO_EQUIPAMENTO[s];
      if (!info || info.sev === 'info') continue;
      const porta = portaDoAcesso(modelo, s);
      const r = modelo.simular({ origem: IP_INTERNET, destino: 'equipamento', protocolo: info.protocolo, porta, entrada: zona.nome });
      if (r.decisao !== 'passa') continue;
      const [npt, nen, nes] = info.nome;
      const fem = !!info.liberado;
      const motivo = MOTIVO[s]?.() ?? tr('serviço do equipamento exposto sem necessidade', 'device service exposed for no reason', 'servicio del equipo expuesto sin necesidad');
      const maiusc = (x) => `${x[0].toUpperCase()}${x.slice(1)}`;
      add({
        id: `SO-ACESSO-WAN-${s.toUpperCase()}`, severidade: info.sev,
        titulo: tr(`${maiusc(npt)} ${fem ? 'liberada' : 'liberado'} na zona ${zona.nome}`, `${maiusc(nen)} allowed on zone ${zona.nome}`, `${maiusc(nes)} ${fem ? 'permitida' : 'permitido'} en la zona ${zona.nome}`),
        porque: tr(
          `Qualquer pessoa na internet alcança ${fem ? 'a' : 'o'} ${npt} na porta ${porta}: ${motivo}.`,
          `Anyone on the internet reaches the ${nen} on port ${porta}: ${motivo}.`,
          `Cualquiera en internet alcanza ${fem ? 'la' : 'el'} ${nes} en el puerto ${porta}: ${motivo}.`),
        evidencia: [linhaDe(modelo, zona.linhaAcesso)],
        correcao: tr(
          `Administration > Device access: desmarque ${s} na coluna ${zona.nome}.\nSe precisa administrar de fora, use a VPN e entre pela LAN, ou crie uma exceção (Local service ACL exception) só para o IP da equipe.`,
          `Administration > Device access: uncheck ${s} in the ${zona.nome} column.\nIf you must manage from outside, use the VPN and come in through the LAN, or create a Local service ACL exception for your team IP only.`,
          `Administration > Device access: desmarca ${s} en la columna ${zona.nome}.\nSi necesitas administrar desde afuera, usa la VPN y entra por la LAN, o crea una excepción (Local service ACL exception) solo para la IP del equipo.`),
      });
    }
  }

  // Regras da internet para dentro sem proteção.
  for (const r of modelo.regras) {
    if (!r.ativa || r.acao !== 'aceitar' || !r.daInternet || r.paraInternet || r.protecao || r.ipv6) continue;
    add({
      id: 'SO-REGRA-SEM-PROTECAO', severidade: 'media',
      titulo: tr(`Regra "${r.id}" deixa a internet entrar sem IPS`, `Rule "${r.id}" lets the internet in without IPS`, `La regla "${r.id}" deja entrar a internet sin IPS`),
      porque: tr('Tráfego que chega da internet a um servidor interno deveria passar ao menos pela prevenção de intrusão.', 'Traffic from the internet to an internal server should at least go through intrusion prevention.', 'El tráfico que llega de internet a un servidor interno debería pasar al menos por la prevención de intrusiones.'),
      evidencia: [linhaDe(modelo, r.linha)],
      correcao: tr(`Rules and policies > Firewall rules > ${r.id}: em "Intrusion prevention", escolha uma política (ex. WAN TO LAN).`, `Rules and policies > Firewall rules > ${r.id}: under "Intrusion prevention", pick a policy (e.g. WAN TO LAN).`, `Rules and policies > Firewall rules > ${r.id}: en "Intrusion prevention", elige una política (ej. WAN TO LAN).`),
    });
  }

  // Administração.
  const admin = b.admin;
  const noComplex = buscar(admin, 'PasswordComplexityCheck')[0];
  if (noComplex && texto(noComplex) === 'Disable') {
    add({
      id: 'SO-SENHA-SIMPLES', severidade: 'baixa',
      titulo: tr('Senha de administrador sem regra de complexidade', 'Administrator password without complexity rules', 'Contraseña de administrador sin regla de complejidad'),
      porque: tr('Nada impede senha curta ou óbvia nas contas de administração.', 'Nothing prevents short or obvious passwords on admin accounts.', 'Nada impide contraseñas cortas u obvias en las cuentas de administración.'),
      evidencia: [linhaDe(modelo, noComplex.linha)],
      correcao: tr('Administration > Admin and user settings > Administrator password complexity settings: ligue a verificação, com mínimo de 12 caracteres.', 'Administration > Admin and user settings > Administrator password complexity settings: turn the check on, with at least 12 characters.', 'Administration > Admin and user settings > Administrator password complexity settings: activa la verificación, con mínimo de 12 caracteres.'),
    });
  }
  const bloqueio = buscar(admin, 'BlockLogin')[0];
  if (bloqueio && texto(bloqueio) === 'Disable') {
    add({
      id: 'SO-SEM-BLOQUEIO-LOGIN', severidade: 'media',
      titulo: tr('Login de administrador sem bloqueio por tentativas', 'Administrator login without lockout after failed attempts', 'Login de administrador sin bloqueo por intentos'),
      porque: tr('Sem bloqueio, força bruta na tela de login pode rodar para sempre.', 'Without lockout, brute force on the login page can run forever.', 'Sin bloqueo, la fuerza bruta en la pantalla de login puede seguir para siempre.'),
      evidencia: [linhaDe(modelo, bloqueio.linha)],
      correcao: tr('Administration > Admin and user settings > Login security: Block login = ligado.', 'Administration > Admin and user settings > Login security: Block login = on.', 'Administration > Admin and user settings > Login security: Block login = activado.'),
    });
  }

  // SNMP.
  for (const c of todos('SNMPCommunity')) {
    const nome = texto(c, 'Name');
    if (!['public', 'private'].includes(nome.toLowerCase())) continue;
    add({
      id: 'SO-SNMP-COMUNIDADE', severidade: 'media',
      titulo: tr(`Comunidade SNMP "${nome}"`, `SNMP community "${nome}"`, `Comunidad SNMP "${nome}"`),
      porque: tr('É a primeira que qualquer varredura tenta.', 'It is the first one every scanner tries.', 'Es la primera que prueba cualquier escaneo.'),
      evidencia: [linhaDe(modelo, c.linha)],
      correcao: tr('System services > SNMP: troque a comunidade ou use SNMPv3.', 'System services > SNMP: change the community or use SNMPv3.', 'System services > SNMP: cambia la comunidad o usa SNMPv3.'),
    });
  }

  // IPsec.
  for (const perfil of [...todos('IPSecProfile'), ...todos('VPNIPSecProfile')]) {
    const nome = texto(perfil, 'Name') || '?';
    const textos = [];
    const varrer = (no) => {
      for (const f of no.filhos) {
        if (/Algorithm|DHGroup|Mode|KeyExchange/i.test(f.nome) && f.texto.trim()) textos.push(`${f.nome}=${f.texto.trim()}`);
        varrer(f);
      }
    };
    varrer(perfil);
    const fracos = textos.filter((t) => /=(DES|3DES|MD5|1\s*\(DH768\)|2\s*\(DH1024\)|5\s*\(DH1536\)|DH(768|1024|1536))\b/i.test(t) || /=Aggressive/i.test(t));
    if (!fracos.length) continue;
    const lista = fracos.join(', ');
    add({
      id: 'SO-IPSEC-FRACO', severidade: 'media',
      titulo: tr(`Perfil IPsec "${nome}" com algoritmo fraco`, `IPsec profile "${nome}" with weak algorithm`, `Perfil IPsec "${nome}" con algoritmo débil`),
      porque: tr(`${lista}: DES, 3DES, MD5, grupos DH pequenos e modo agressivo não protegem contra quem grava o tráfego.`, `${lista}: DES, 3DES, MD5, small DH groups and aggressive mode do not protect against someone recording the traffic.`, `${lista}: DES, 3DES, MD5, grupos DH pequeños y modo agresivo no protegen contra quien graba el tráfico.`),
      evidencia: [linhaDe(modelo, perfil.linha)],
      correcao: tr('Configure > Site-to-site VPN > IPsec profiles: IKEv2, AES-GCM 256, SHA2 256 ou mais, grupo DH 14, 19 ou 20.', 'Configure > Site-to-site VPN > IPsec profiles: IKEv2, AES-GCM 256, SHA2 256 or better, DH group 14, 19 or 20.', 'Configure > Site-to-site VPN > IPsec profiles: IKEv2, AES-GCM 256, SHA2 256 o más, grupo DH 14, 19 o 20.'),
    });
  }

  // Registro remoto.
  if (!todos('SyslogServers').some((s) => texto(s, 'IPAddress') || texto(s, 'Name'))) {
    add({
      id: 'SO-SEM-LOG-REMOTO', severidade: 'baixa',
      titulo: tr('Logs só ficam no equipamento', 'Logs stay only on the device', 'Los logs solo quedan en el equipo'),
      porque: tr('Se o firewall for invadido ou reiniciado, o registro do que aconteceu some junto.', 'If the firewall is compromised or rebooted, the record of what happened goes with it.', 'Si el firewall es invadido o reiniciado, el registro de lo que pasó desaparece con él.'),
      correcao: tr('System services > Log settings: adicione um servidor syslog e marque os eventos de firewall, IPS e administração.', 'System services > Log settings: add a syslog server and tick firewall, IPS and admin events.', 'System services > Log settings: agrega un servidor syslog y marca los eventos de firewall, IPS y administración.'),
    });
  }

  // Avisos de leitura.
  if (!filho(b.raiz, 'FirewallRule') && !todos('FirewallRule').length) {
    add({
      id: 'SO-SEM-REGRAS', severidade: 'info',
      titulo: tr('O arquivo não tem regras de firewall', 'The file has no firewall rules', 'El archivo no tiene reglas de firewall'),
      porque: tr('A exportação pode ter sido feita só de alguns itens. Exporte a configuração completa para a análise de regras.', 'The export may cover only some items. Export the full configuration for the rule analysis.', 'La exportación puede haberse hecho solo de algunos ítems. Exporta la configuración completa para el análisis de reglas.'),
      correcao: 'Backup and firmware > Import export > Export full configuration.',
    });
  }
  return saida;
}
