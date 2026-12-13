// Verificações do Sophos Firewall (SFOS).

import { achado, linhaDe } from '../achado.js';
import { IP_INTERNET } from '../rede.js';
import { texto, buscar, filho } from '../xml.js';
import { ACESSO_EQUIPAMENTO, portaDoAcesso } from '../leitores/sophos.js';

const MOTIVO = {
  HTTPS: 'a administração web do Sophos já teve desvio de autenticação explorado em massa (CVE-2022-1040) e é alvo constante de força bruta',
  SSH: 'robôs tentam senhas de administrador o tempo todo',
  UserPortal: 'o portal do usuário foi a porta de entrada das campanhas que exploraram a CVE-2022-1040 e a CVE-2022-3236',
  SSLVPN: 'a VPN fica exposta como qualquer VPN; mantenha o firmware em dia e use segundo fator',
  DNS: 'resolvedor DNS respondendo para a internet vira canhão de ataques de amplificação',
  SNMP: 'quem souber a comunidade lê rotas, interfaces e nomes',
  WebProxy: 'proxy aberto vira ponte para criminosos esconderem a origem de ataques, e o IP que aparece é o seu',
  SMTPRelay: 'relay aberto manda spam em seu nome e põe o seu IP em listas de bloqueio',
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
      add({
        id: `SO-ACESSO-WAN-${s.toUpperCase()}`, severidade: info.sev,
        titulo: `${info.nome[0].toUpperCase()}${info.nome.slice(1)} ${info.liberado ?? 'liberado'} na zona ${zona.nome}`,
        porque: `Qualquer pessoa na internet alcança ${info.liberado ? 'a' : 'o'} ${info.nome} na porta ${porta}: ${MOTIVO[s] ?? 'serviço do equipamento exposto sem necessidade'}.`,
        evidencia: [linhaDe(modelo, zona.linhaAcesso)],
        correcao: `Administration > Device access: desmarque ${s} na coluna ${zona.nome}.\nSe precisa administrar de fora, use a VPN e entre pela LAN, ou crie uma exceção (Local service ACL exception) só para o IP da equipe.`,
      });
    }
  }

  // Regras da internet para dentro sem proteção.
  for (const r of modelo.regras) {
    if (!r.ativa || r.acao !== 'aceitar' || !r.daInternet || r.paraInternet || r.protecao || r.ipv6) continue;
    add({ id: 'SO-REGRA-SEM-PROTECAO', severidade: 'media', titulo: `Regra "${r.id}" deixa a internet entrar sem IPS`, porque: 'Tráfego que chega da internet a um servidor interno deveria passar ao menos pela prevenção de intrusão.', evidencia: [linhaDe(modelo, r.linha)], correcao: `Rules and policies > Firewall rules > ${r.id}: em "Intrusion prevention", escolha uma política (ex. WAN TO LAN).` });
  }

  // Administração.
  const admin = b.admin;
  const complexidade = texto(buscar(admin, 'PasswordComplexityCheck')[0] ?? null);
  if (complexidade === 'Disable') {
    add({ id: 'SO-SENHA-SIMPLES', severidade: 'baixa', titulo: 'Senha de administrador sem regra de complexidade', porque: 'Nada impede senha curta ou óbvia nas contas de administração.', evidencia: [linhaDe(modelo, buscar(admin, 'PasswordComplexityCheck')[0].linha)], correcao: 'Administration > Admin and user settings > Administrator password complexity settings: ligue a verificação, com mínimo de 12 caracteres.' });
  }
  const bloqueio = buscar(admin, 'BlockLogin')[0];
  if (bloqueio && texto(bloqueio) === 'Disable') {
    add({ id: 'SO-SEM-BLOQUEIO-LOGIN', severidade: 'media', titulo: 'Login de administrador sem bloqueio por tentativas', porque: 'Sem bloqueio, força bruta na tela de login pode rodar para sempre.', evidencia: [linhaDe(modelo, bloqueio.linha)], correcao: 'Administration > Admin and user settings > Login security: Block login = ligado.' });
  }

  // SNMP.
  for (const c of todos('SNMPCommunity')) {
    const nome = texto(c, 'Name');
    if (!['public', 'private'].includes(nome.toLowerCase())) continue;
    add({ id: 'SO-SNMP-COMUNIDADE', severidade: 'media', titulo: `Comunidade SNMP "${nome}"`, porque: 'É a primeira que qualquer varredura tenta.', evidencia: [linhaDe(modelo, c.linha)], correcao: 'System services > SNMP: troque a comunidade ou use SNMPv3.' });
  }

  // IPsec.
  for (const perfil of [...todos('IPSecProfile'), ...todos('VPNIPSecProfile')]) {
    const nome = texto(perfil, 'Name') || 'sem nome';
    const textos = [];
    const varrer = (no) => {
      for (const f of no.filhos) {
        if (/Algorithm|DHGroup|Mode|KeyExchange/i.test(f.nome) && f.texto.trim()) textos.push(`${f.nome}=${f.texto.trim()}`);
        varrer(f);
      }
    };
    varrer(perfil);
    const fracos = textos.filter((t) => /=(DES|3DES|MD5|1\s*\(DH768\)|2\s*\(DH1024\)|5\s*\(DH1536\)|DH(768|1024|1536))\b/i.test(t) || /=Aggressive/i.test(t));
    if (fracos.length) {
      add({ id: 'SO-IPSEC-FRACO', severidade: 'media', titulo: `Perfil IPsec "${nome}" com algoritmo fraco`, porque: `${fracos.join(', ')}: DES, 3DES, MD5, grupos DH pequenos e modo agressivo não protegem contra quem grava o tráfego.`, evidencia: [linhaDe(modelo, perfil.linha)], correcao: 'Configure > Site-to-site VPN > IPsec profiles: IKEv2, AES-GCM 256, SHA2 256 ou mais, grupo DH 14, 19 ou 20.' });
    }
  }

  // Registro remoto.
  if (!todos('SyslogServers').some((s) => texto(s, 'IPAddress') || texto(s, 'Name'))) {
    add({ id: 'SO-SEM-LOG-REMOTO', severidade: 'baixa', titulo: 'Logs só ficam no equipamento', porque: 'Se o firewall for invadido ou reiniciado, o registro do que aconteceu some junto.', correcao: 'System services > Log settings: adicione um servidor syslog e marque os eventos de firewall, IPS e administração.' });
  }

  // Avisos de leitura.
  if (!filho(b.raiz, 'FirewallRule') && !todos('FirewallRule').length) {
    add({ id: 'SO-SEM-REGRAS', severidade: 'info', titulo: 'O arquivo não tem regras de firewall', porque: 'A exportação pode ter sido feita só de alguns itens. Exporte a configuração completa para a análise de regras.', correcao: 'Backup and firmware > Import export > Export full configuration.' });
  }
  return saida;
}
