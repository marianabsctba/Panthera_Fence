// Verificações do FortiGate (FortiOS).

import { achado, linhaDe } from '../achado.js';
import { IP_INTERNET } from '../rede.js';
import { dentro } from '../versao.js';
import { portasDeGerencia, sslVpnLigada } from '../leitores/fortigate.js';

const GERENCIA = {
  telnet: { sev: 'critica', nome: 'Telnet', aberto: 'aberto', porque: 'senha e comandos trafegam sem cifra' },
  http: { sev: 'critica', nome: 'administração web sem TLS', aberto: 'aberta', porque: 'a senha do administrador trafega sem cifra' },
  https: { sev: 'alta', nome: 'administração web', aberto: 'aberta', porque: 'a tela de login do FortiGate teve várias falhas de desvio de autenticação exploradas em massa (CVE-2022-40684, CVE-2024-55591)' },
  ssh: { sev: 'alta', nome: 'SSH', aberto: 'aberto', porque: 'robôs tentam senhas de administrador o tempo todo' },
  snmp: { sev: 'alta', nome: 'SNMP', aberto: 'aberto', porque: 'quem souber a comunidade lê rotas, interfaces e nomes' },
  fgfm: { sev: 'media', nome: 'gerência central (FGFM)', aberto: 'aberta', porque: 'a porta 541 só precisa estar aberta se o equipamento é gerenciado por um FortiManager do lado de fora' },
};

function bloco(caminho, edit, sets) {
  const dentroDoBloco = sets.map((s) => `${edit ? '        ' : '    '}${s}`).join('\n');
  return edit
    ? `config ${caminho}\n    edit "${edit}"\n${dentroDoBloco}\n    next\nend`
    : `config ${caminho}\n${dentroDoBloco}\nend`;
}

// Falhas exploradas em massa (lista curta; confira o boletim do fabricante).
const CVES_SSLVPN = [
  { id: 'CVE-2024-21762', faixas: [['6.0.0', '6.0.99'], ['6.2.0', '6.2.15'], ['6.4.0', '6.4.14'], ['7.0.0', '7.0.13'], ['7.2.0', '7.2.6'], ['7.4.0', '7.4.2']], texto: 'execução de código sem login pela VPN SSL' },
  { id: 'CVE-2023-27997', faixas: [['6.0.0', '6.0.16'], ['6.2.0', '6.2.13'], ['6.4.0', '6.4.12'], ['7.0.0', '7.0.11'], ['7.2.0', '7.2.4']], texto: 'estouro de memória na VPN SSL, sem login' },
  { id: 'CVE-2022-42475', faixas: [['6.0.0', '6.0.15'], ['6.2.0', '6.2.11'], ['6.4.0', '6.4.10'], ['7.0.0', '7.0.8'], ['7.2.0', '7.2.2']], texto: 'execução de código sem login pela VPN SSL' },
];
const CVES_ADMIN = [
  { id: 'CVE-2024-55591', faixas: [['7.0.0', '7.0.16']], texto: 'virar super administrador pela interface web sem senha' },
  { id: 'CVE-2022-40684', faixas: [['7.0.0', '7.0.6'], ['7.2.0', '7.2.1']], texto: 'desvio de autenticação na interface de administração' },
];

export function verificarFortigate(modelo) {
  const b = modelo.bruto;
  const saida = [];
  const add = (a) => saida.push(achado(a));
  const um = b.um;
  const portas = portasDeGerencia(modelo);
  const g = b.global;
  const gs = g?.sets ?? {};
  const v = modelo.equipamento.versao;

  if (!b.ifacesWan.length) {
    add({ id: 'FG-WAN-DESCONHECIDA', severidade: 'info', titulo: 'Não encontrei a interface de internet', porque: 'Nenhuma interface tem papel WAN, DHCP, PPPoE ou endereço público. As verificações de exposição ficaram sem base.', correcao: bloco('system interface', '<interface da operadora>', ['set role wan']) });
  }

  // Gerência aberta na internet.
  let gerenciaExposta = false;
  for (const it of modelo.interfaces.filter((i) => i.papel === 'wan')) {
    for (const nome of it.acesso) {
      const info = GERENCIA[nome];
      if (!info) continue;
      const s = portas[nome];
      const r = modelo.simular({ origem: IP_INTERNET, destino: 'equipamento', protocolo: s.protocolo, porta: s.porta, entrada: it.nome });
      if (r.decisao !== 'passa') continue;
      gerenciaExposta ||= ['https', 'http', 'ssh', 'telnet'].includes(nome);
      const resto = it.acesso.filter((a) => !GERENCIA[a]);
      add({
        id: `FG-GERENCIA-WAN-${nome.toUpperCase()}`, severidade: info.sev,
        titulo: `${info.nome[0].toUpperCase()}${info.nome.slice(1)} ${info.aberto} na interface de internet ${it.nome}`,
        porque: `Qualquer pessoa na internet alcança ${info.aberto === 'aberta' ? 'a' : 'o'} ${info.nome} na porta ${s.porta}: ${info.porque}. Administração deve ficar só na rede interna ou atrás de VPN.`,
        evidencia: [linhaDe(modelo, it.linhaAcesso)],
        correcao: bloco('system interface', it.nome, [`set allowaccess ${resto.length ? resto.join(' ') : 'ping'}`]) + (nome === 'fgfm' ? '' : '\n# se precisa mesmo administrar de fora, restrinja a origem:\n' + bloco('system admin', '<administrador>', ['set trusthost1 <IP da sua equipe> 255.255.255.255'])),
      });
    }
  }
  for (const it of modelo.interfaces.filter((i) => i.papel !== 'wan')) {
    for (const nome of ['http', 'telnet']) {
      if (!it.acesso.includes(nome)) continue;
      add({ id: `FG-GERENCIA-SEM-CIFRA-${nome.toUpperCase()}`, severidade: 'baixa', titulo: `${nome === 'http' ? 'HTTP' : 'Telnet'} de administração ligado em ${it.nome}`, porque: 'Dentro da rede, quem escuta o tráfego pega a senha do administrador.', evidencia: [linhaDe(modelo, it.linhaAcesso)], correcao: bloco('system interface', it.nome, [`set allowaccess ${it.acesso.filter((a) => a !== nome).join(' ') || 'ping'}`]) });
    }
  }

  // Administradores.
  const admins = b.edits('system admin');
  for (const a of admins) {
    const confiaveis = Object.entries(a.sets).filter(([k]) => /^trusthost\d+$/.test(k)).map(([, val]) => val.join(' '));
    const aberto = !confiaveis.length || confiaveis.some((t) => /^0\.0\.0\.0 0\.0\.0\.0$/.test(t));
    if (aberto) {
      add({ id: 'FG-ADMIN-SEM-TRUSTHOST', severidade: gerenciaExposta ? 'alta' : 'media', titulo: `Administrador "${a.nome}" pode entrar de qualquer endereço`, porque: `Sem trusthost, o login de ${a.nome} vale de qualquer lugar${gerenciaExposta ? ', inclusive da internet, onde a gerência está aberta' : ''}.`, evidencia: [linhaDe(modelo, a.linha)], correcao: bloco('system admin', a.nome, ['set trusthost1 <rede de gerência> 255.255.255.0']) });
    }
    if (um(a.sets, 'two-factor') !== 'fortitoken' && um(a.sets, 'two-factor') !== 'email' && um(a.sets, 'two-factor') !== 'sms' && um(a.sets, 'two-factor') !== 'fortitoken-cloud' && !a.sets['remote-auth']) {
      add({ id: 'FG-ADMIN-SEM-2FA', severidade: 'media', titulo: `Administrador "${a.nome}" sem segundo fator`, porque: 'Senha de administrador vazada ou adivinhada basta para entrar.', evidencia: [linhaDe(modelo, a.linha)], correcao: bloco('system admin', a.nome, ['set two-factor fortitoken', 'set fortitoken <número do token>']) });
    }
  }
  if (admins.some((a) => a.nome === 'admin')) {
    const a = admins.find((x) => x.nome === 'admin');
    add({ id: 'FG-ADMIN-PADRAO', severidade: 'baixa', titulo: 'Conta "admin" de fábrica continua existindo', porque: 'É o primeiro nome que qualquer robô tenta. Crie contas nominais e apague a padrão.', evidencia: [linhaDe(modelo, a.linha)], correcao: '# crie uma conta nominal com super_admin, entre com ela e então:\nconfig system admin\n    delete "admin"\nend' });
  }

  // Ajustes globais.
  const globalLinha = (k) => (g?.linhas[k] ? linhaDe(modelo, g.linhas[k]) : null);
  if (um(gs, 'strong-crypto') === 'disable') {
    add({ id: 'FG-STRONG-CRYPTO', severidade: 'media', titulo: 'Criptografia forte desligada', porque: 'Com strong-crypto desligado, a administração e as VPNs aceitam algoritmos fracos.', evidencia: [globalLinha('strong-crypto')], correcao: bloco('system global', null, ['set strong-crypto enable']) });
  }
  const versoesTls = gs['admin-https-ssl-versions'] ?? [];
  if (versoesTls.some((x) => /tlsv1-[01]$/.test(x))) {
    add({ id: 'FG-ADMIN-TLS-ANTIGO', severidade: 'media', titulo: 'Administração web aceita TLS 1.0 ou 1.1', porque: 'Essas versões têm ataques conhecidos e já foram aposentadas.', evidencia: [globalLinha('admin-https-ssl-versions')], correcao: bloco('system global', null, ['set admin-https-ssl-versions tlsv1-2 tlsv1-3']) });
  }
  const tempo = Number(um(gs, 'admintimeout') ?? 5);
  if (tempo > 15) {
    add({ id: 'FG-ADMIN-TIMEOUT', severidade: 'baixa', titulo: `Sessão de administração fica aberta por ${tempo} minutos`, porque: 'Tela de administração esquecida aberta é acesso para quem passar.', evidencia: [globalLinha('admintimeout')], correcao: bloco('system global', null, ['set admintimeout 10']) });
  }
  if (um(gs, 'admin-https-redirect') === 'disable' && modelo.interfaces.some((i) => i.acesso.includes('http'))) {
    add({ id: 'FG-HTTPS-REDIRECT', severidade: 'baixa', titulo: 'HTTP de administração não redireciona para HTTPS', porque: 'Quem digitar o endereço sem https entra numa tela sem cifra.', evidencia: [globalLinha('admin-https-redirect')], correcao: bloco('system global', null, ['set admin-https-redirect enable']) });
  }
  const pol = b.config('system password-policy');
  if (!pol || um(pol.sets, 'status') !== 'enable') {
    add({ id: 'FG-POLITICA-SENHA', severidade: 'baixa', titulo: 'Sem política de senha para administradores', porque: 'Nada impede senha curta ou sem troca.', evidencia: [pol ? linhaDe(modelo, pol.linha) : null], correcao: bloco('system password-policy', null, ['set status enable', 'set minimum-length 12', 'set min-upper-case-letter 1', 'set min-number 1', 'set expire-status enable']) });
  }

  // VPN SSL.
  const ssl = b.config('vpn ssl settings');
  if (sslVpnLigada(modelo)) {
    const ev = linhaDe(modelo, ssl.linha);
    let teveCve = false;
    if (v) {
      for (const c of CVES_SSLVPN) {
        if (!dentro(v, c.faixas)) continue;
        teveCve = true;
        add({ id: `FG-${c.id}`, severidade: 'critica', titulo: `FortiOS ${v} com VPN SSL ligada e vulnerável (${c.id})`, porque: `${c.id}: ${c.texto}. Está no catálogo de falhas exploradas ativamente e foi usada por grupos de ransomware.`, referencias: [c.id], evidencia: [ev], correcao: '# atualize o FortiOS para a versão corrigida mais nova do seu ramo\n# enquanto não atualizar, desligue a VPN SSL:\n' + bloco('vpn ssl settings', null, ['set status disable']) });
      }
    }
    const minimo = um(ssl.sets, 'ssl-min-proto-ver');
    if (minimo && /tls1-[01]$/.test(minimo)) {
      add({ id: 'FG-SSLVPN-TLS-ANTIGO', severidade: 'media', titulo: 'VPN SSL aceita TLS 1.0 ou 1.1', porque: 'Versões aposentadas, com ataques conhecidos.', evidencia: [ssl.linhas['ssl-min-proto-ver'] ? linhaDe(modelo, ssl.linhas['ssl-min-proto-ver']) : ev], correcao: bloco('vpn ssl settings', null, ['set ssl-min-proto-ver tls1-2']) });
    }
    if (!teveCve) {
      add({ id: 'FG-SSLVPN-LIGADA', severidade: 'media', titulo: 'VPN SSL ligada', porque: 'A VPN SSL do FortiGate foi a porta de entrada de várias invasões nos últimos anos, e o modo túnel saiu do FortiOS a partir da 7.6.3. Se ficar, mantenha o firmware sempre atualizado e use segundo fator.', evidencia: [ev], correcao: '# planeje a troca para VPN IPsec (IKEv2) com segundo fator' });
    }
    const usuarios = b.edits('user local').filter((u) => !u.sets['two-factor'] || um(u.sets, 'two-factor') === 'disable');
    if (usuarios.length) {
      add({ id: 'FG-VPN-SEM-2FA', severidade: 'alta', titulo: `${usuarios.length} usuário(s) de VPN sem segundo fator`, porque: 'Senha vazada em outro lugar vira acesso à rede interna pela VPN.', evidencia: usuarios.slice(0, 3).map((u) => linhaDe(modelo, u.linha)), correcao: bloco('user local', usuarios[0].nome, ['set two-factor fortitoken', 'set fortitoken <número do token>']) });
    }
  }
  if (v) {
    for (const c of CVES_ADMIN) {
      if (!dentro(v, c.faixas)) continue;
      add({ id: `FG-${c.id}`, severidade: gerenciaExposta ? 'critica' : 'alta', titulo: `FortiOS ${v} vulnerável na administração (${c.id})`, porque: `${c.id}: ${c.texto}.${gerenciaExposta ? ' E a administração está aberta para a internet.' : ' A administração não parece aberta para a internet, mas qualquer máquina interna invadida chega nela.'}`, referencias: [c.id], correcao: '# atualize o FortiOS para a versão corrigida mais nova do seu ramo' });
    }
  }

  // IPsec.
  for (const fase of b.edits('vpn ipsec phase1-interface').concat(b.edits('vpn ipsec phase1'))) {
    const s = fase.sets;
    const propostas = s.proposal ?? [];
    const fracas = propostas.filter((p) => /(^|-)(des|3des|md5)(-|$)/.test(p));
    const grupos = (s.dhgrp ?? []).filter((x) => ['1', '2', '5'].includes(x));
    if (fracas.length || grupos.length) {
      add({ id: 'FG-IPSEC-FRACO', severidade: 'media', titulo: `VPN ${fase.nome} com algoritmo fraco`, porque: `${[...fracas, ...grupos.map((x) => `grupo DH ${x}`)].join(', ')}: DES, 3DES, MD5 e grupos DH 1, 2 e 5 já não protegem contra quem grava o tráfego para quebrar depois.`, evidencia: [linhaDe(modelo, fase.linhas.proposal ?? fase.linha), fase.linhas.dhgrp ? linhaDe(modelo, fase.linhas.dhgrp) : null], correcao: bloco('vpn ipsec phase1-interface', fase.nome, ['set ike-version 2', 'set proposal aes256gcm-prfsha384 aes256-sha256', 'set dhgrp 20 19 14']) });
    }
    if (um(s, 'mode') === 'aggressive' && (um(s, 'authmethod') ?? 'psk') === 'psk') {
      add({ id: 'FG-IPSEC-AGRESSIVO', severidade: 'media', titulo: `VPN ${fase.nome} em modo agressivo com chave compartilhada`, porque: 'Quem só escuta a negociação consegue testar senhas da chave fora da rede.', evidencia: [linhaDe(modelo, fase.linhas.mode ?? fase.linha)], correcao: bloco('vpn ipsec phase1-interface', fase.nome, ['set ike-version 2', 'unset mode']) });
    }
  }
  for (const fase of b.edits('vpn ipsec phase2-interface')) {
    const fracas = (fase.sets.proposal ?? []).filter((p) => /(^|-)(des|3des|md5|null)(-|$)/.test(p));
    if (fracas.length || um(fase.sets, 'pfs') === 'disable') {
      add({ id: 'FG-IPSEC-FASE2', severidade: 'media', titulo: `Fase 2 da VPN ${fase.nome} fraca`, porque: `${fracas.length ? `${fracas.join(', ')} na proposta` : ''}${fracas.length && um(fase.sets, 'pfs') === 'disable' ? ' e ' : ''}${um(fase.sets, 'pfs') === 'disable' ? 'sem PFS (uma chave vazada abre todo o tráfego gravado)' : ''}.`, evidencia: [linhaDe(modelo, fase.linha)], correcao: bloco('vpn ipsec phase2-interface', fase.nome, ['set proposal aes256gcm aes256-sha256', 'set pfs enable', 'set dhgrp 20 19 14']) });
    }
  }

  // Políticas da internet para dentro sem inspeção.
  for (const r of modelo.regras) {
    if (!r.ativa || r.acao !== 'aceitar' || !r.daInternet || r.paraInternet || r.seguranca) continue;
    add({ id: 'FG-POLITICA-SEM-INSPECAO', severidade: 'media', titulo: `Política ${r.id} deixa a internet entrar sem inspeção`, porque: 'Tráfego que chega da internet a um servidor interno deveria passar ao menos pelo IPS e pelo antivírus.', evidencia: [linhaDe(modelo, r.linha)], correcao: bloco('firewall policy', r.id, ['set utm-status enable', 'set ips-sensor "default"', 'set av-profile "default"', 'set ssl-ssh-profile "certificate-inspection"']) });
  }

  // SNMP.
  for (const c of b.edits('system snmp community')) {
    const nome = um(c.sets, 'name') ?? '';
    if (nome === 'public' || nome === 'private') {
      add({ id: 'FG-SNMP-COMUNIDADE', severidade: 'media', titulo: `Comunidade SNMP "${nome}"`, porque: 'É a primeira que qualquer varredura tenta.', evidencia: [linhaDe(modelo, c.linha)], correcao: bloco('system snmp community', c.nome, ['set name "<nome difícil>"']) + '\n# melhor ainda: SNMPv3 em config system snmp user' });
    }
  }

  // Registro e hora.
  const syslog = b.config('log syslogd setting');
  const faz = b.config('log fortianalyzer setting');
  const nuvem = b.config('log fortiguard setting');
  const ligado = (c) => c && um(c.sets, 'status') === 'enable';
  if (!ligado(syslog) && !ligado(faz) && !ligado(nuvem)) {
    add({ id: 'FG-SEM-LOG-REMOTO', severidade: 'baixa', titulo: 'Logs só ficam no equipamento', porque: 'Se o FortiGate for invadido ou reiniciado, o registro do que aconteceu some junto.', correcao: bloco('log syslogd setting', null, ['set status enable', 'set server "<IP do syslog>"', 'set mode reliable']) });
  }
  const ntp = b.config('system ntp');
  if (ntp && um(ntp.sets, 'ntpsync') === 'disable') {
    add({ id: 'FG-SEM-NTP', severidade: 'baixa', titulo: 'Relógio sem sincronização', porque: 'Sem hora certa, os logs não batem com os de outros equipamentos numa investigação.', evidencia: [linhaDe(modelo, ntp.linha)], correcao: bloco('system ntp', null, ['set ntpsync enable', 'set type custom']) + '\n# e cadastre a.st1.ntp.br em config ntpserver' });
  }

  return saida;
}
