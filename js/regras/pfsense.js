// Verificações do pfSense.

import { achado, linhaDe } from '../achado.js';
import { IP_INTERNET } from '../rede.js';
import { filho, filhos, texto, existe, caminho, buscar } from '../xml.js';

export function verificarPfsense(modelo) {
  const b = modelo.bruto;
  const raiz = b.raiz;
  const sis = b.sistema;
  const saida = [];
  const add = (a) => saida.push(achado(a));
  const wans = modelo.interfaces.filter((i) => i.papel === 'wan');
  const chega = (protocolo, porta) => {
    for (const w of wans) {
      const r = modelo.simular({ origem: IP_INTERNET, destino: 'equipamento', protocolo, porta, entrada: w.nome });
      if (r.decisao === 'passa' && r.cadeia === 'local') return { ...r, wan: w };
    }
    return null;
  };
  const evRegra = (r) => (r?.regra?.linha ? linhaDe(modelo, r.regra.linha) : null);

  // Administração web e SSH.
  const web = caminho(sis, 'webgui');
  const protocolo = texto(web, 'protocol') || 'https';
  const portaWeb = Number(texto(web, 'port')) || (protocolo === 'http' ? 80 : 443);
  const rWeb = chega('tcp', portaWeb);
  if (rWeb) {
    add({
      id: 'PF-GERENCIA-WAN-WEB', severidade: protocolo === 'http' ? 'critica' : 'alta',
      titulo: `Tela de administração aberta na internet (${protocolo.toUpperCase()} ${portaWeb})`,
      porque: `A regra da linha ${rWeb.regra.linha} libera a porta da administração em ${rWeb.wan.descricao}. A tela de login do pfSense vira alvo de força bruta e de qualquer falha nova${protocolo === 'http' ? ', e a senha trafega sem cifra' : ''}.`,
      evidencia: [evRegra(rWeb)],
      correcao: 'Firewall > Rules > WAN: apague ou restrinja a origem da regra indicada.\nPara administrar de fora, use a VPN (WireGuard ou OpenVPN) e entre pela LAN.',
    });
  }
  if (protocolo === 'http') {
    add({ id: 'PF-WEBGUI-HTTP', severidade: 'media', titulo: 'Administração web sem TLS', porque: 'Quem escuta a rede interna pega a senha do administrador.', evidencia: [linhaDe(modelo, web.linha)], correcao: 'System > Advanced > Admin Access: Protocol = HTTPS (SSL/TLS)' });
  }
  const ssh = caminho(sis, 'ssh');
  if (ssh && existe(ssh, 'enable')) {
    const portaSsh = Number(texto(ssh, 'port')) || 22;
    const r = chega('tcp', portaSsh);
    const soChave = texto(ssh, 'sshdkeyonly') === 'enabled' || texto(ssh, 'sshdkeyonly') === 'both';
    if (r) {
      add({ id: 'PF-GERENCIA-WAN-SSH', severidade: soChave ? 'media' : 'alta', titulo: 'SSH do firewall aberto na internet', porque: `A regra da linha ${r.regra.linha} libera a porta ${portaSsh} em ${r.wan.descricao}${soChave ? '. Pelo menos só aceita chave' : ', e o SSH aceita senha'}.`, evidencia: [evRegra(r), linhaDe(modelo, ssh.linha)], correcao: 'Firewall > Rules > WAN: apague ou restrinja a origem da regra indicada.' });
    }
    if (!soChave) {
      add({ id: 'PF-SSH-SENHA', severidade: 'baixa', titulo: 'SSH aceita login por senha', porque: 'Chave é bem mais difícil de roubar ou adivinhar do que senha.', evidencia: [linhaDe(modelo, ssh.linha)], correcao: 'System > Advanced > Admin Access > Secure Shell: SSHd Key Only = Public Key Only' });
    }
  }

  // Conta padrão.
  const admin = filhos(sis, 'user').find((u) => texto(u, 'name') === 'admin' && !existe(u, 'disabled'));
  if (admin) {
    add({ id: 'PF-ADMIN-PADRAO', severidade: 'baixa', titulo: 'Conta "admin" de fábrica ativa', porque: 'É o primeiro nome que os robôs tentam. Crie contas nominais e desative a padrão.', evidencia: [linhaDe(modelo, admin.linha)], correcao: 'System > User Manager: crie seu usuário no grupo admins, entre com ele e desative "admin".' });
  }

  // Bogons e redes privadas na WAN.
  for (const w of wans) {
    if (w.bloqueiaBogons && w.bloqueiaPrivadas) continue;
    const falta = [!w.bloqueiaPrivadas && 'redes privadas', !w.bloqueiaBogons && 'bogons'].filter(Boolean).join(' e ');
    add({ id: 'PF-WAN-BOGONS', severidade: 'baixa', titulo: `${w.descricao} não bloqueia ${falta}`, porque: 'Da internet não deveria chegar pacote com origem privada ou em faixa não alocada: isso é falsificação.', evidencia: [linhaDe(modelo, w.linha)], correcao: `Interfaces > ${w.descricao}: marque "Block private networks" e "Block bogon networks".` });
  }

  // DNS.
  const unbound = filho(raiz, 'unbound');
  const dnsmasq = filho(raiz, 'dnsmasq');
  if (dnsmasq && existe(dnsmasq, 'enable')) {
    const r = chega('udp', 53);
    if (r) add({ id: 'PF-DNS-ABERTO', severidade: 'critica', titulo: 'Encaminhador DNS responde para a internet', porque: `A regra da linha ${r.regra.linha} libera a porta 53 na WAN e o encaminhador não tem lista de acesso: o seu link vira canhão de ataques de amplificação.`, evidencia: [evRegra(r)], correcao: 'Firewall > Rules > WAN: apague a regra da porta 53.\nServices > DNS Forwarder: Interfaces = só as internas.' });
  } else if (unbound && existe(unbound, 'enable')) {
    const r = chega('udp', 53);
    if (r) add({ id: 'PF-DNS-EXPOSTO', severidade: 'media', titulo: 'Resolvedor DNS alcançável da internet', porque: `A regra da linha ${r.regra.linha} libera a porta 53 na WAN. O resolvedor recusa consultas de fora por padrão, mas não há motivo para expor o serviço.`, evidencia: [evRegra(r)], correcao: 'Firewall > Rules > WAN: apague a regra da porta 53.\nServices > DNS Resolver: Network Interfaces = só as internas.' });
  }

  // SNMP.
  const snmp = filho(raiz, 'snmpd');
  if (snmp && existe(snmp, 'enable')) {
    const com = texto(snmp, 'rocommunity');
    const r = chega('udp', 161);
    if (r || com === 'public') {
      add({ id: r ? 'PF-SNMP-EXPOSTO' : 'PF-SNMP-PUBLIC', severidade: r ? 'alta' : 'media', titulo: r ? 'SNMP aberto na internet' : 'SNMP com a comunidade "public"', porque: `O SNMP entrega rotas, interfaces e nomes${com === 'public' ? ', e a comunidade é a padrão' : ''}.`, evidencia: [linhaDe(modelo, snmp.linha), evRegra(r)], correcao: 'Services > SNMP: troque a Read Community, e em Bind Interfaces escolha só a LAN.' });
    }
  }

  // IPsec.
  for (const f1 of filhos(filho(raiz, 'ipsec'), 'phase1')) {
    if (existe(f1, 'disabled')) continue;
    const nome = texto(f1, 'descr') || texto(f1, 'remote-gateway') || `ike ${texto(f1, 'ikeid')}`;
    const algs = buscar(f1, 'encryption-algorithm').map((n) => texto(n, 'name'));
    const hashes = buscar(f1, 'hash-algorithm').map((n) => texto(n));
    const grupos = buscar(f1, 'dhgroup').map((n) => texto(n));
    const fracos = [...algs.filter((a) => /^(des|3des|blowfish|cast128)$/.test(a)), ...hashes.filter((h) => /md5/.test(h)), ...grupos.filter((g) => ['1', '2', '5'].includes(g)).map((g) => `grupo DH ${g}`)];
    if (fracos.length) add({ id: 'PF-IPSEC-FRACO', severidade: 'media', titulo: `VPN ${nome} com algoritmo fraco`, porque: `${[...new Set(fracos)].join(', ')}: não protege contra quem grava o tráfego para quebrar depois.`, evidencia: [linhaDe(modelo, f1.linha)], correcao: 'VPN > IPsec > Fase 1: AES-GCM 256, SHA256 ou mais, grupo DH 14, 19 ou 20, IKEv2.' });
    if (texto(f1, 'mode') === 'aggressive' && /pre_shared_key/.test(texto(f1, 'authentication_method'))) add({ id: 'PF-IPSEC-AGRESSIVO', severidade: 'media', titulo: `VPN ${nome} em modo agressivo com chave compartilhada`, porque: 'Quem só escuta a negociação consegue testar senhas da chave fora da rede.', evidencia: [linhaDe(modelo, f1.linha)], correcao: 'VPN > IPsec > Fase 1: Key Exchange version = IKEv2 (ou Negotiation mode = Main).' });
  }
  for (const f2 of filhos(filho(raiz, 'ipsec'), 'phase2')) {
    const algs = buscar(f2, 'encryption-algorithm-option').map((n) => texto(n, 'name'));
    const hashes = filhos(f2, 'hash-algorithm-option').map((n) => texto(n));
    const fracos = [...algs.filter((a) => /^(des|3des|blowfish|cast128)$/.test(a)), ...hashes.filter((h) => /md5/.test(h))];
    const semPfs = texto(f2, 'pfsgroup') === '0';
    if (fracos.length || semPfs) add({ id: 'PF-IPSEC-FASE2', severidade: 'media', titulo: `Fase 2 da VPN ${texto(f2, 'descr') || texto(f2, 'uniqid')} fraca`, porque: `${fracos.length ? `${[...new Set(fracos)].join(', ')} na proposta. ` : ''}${semPfs ? 'Sem PFS, uma chave vazada abre todo o tráfego gravado.' : ''}`.trim(), evidencia: [linhaDe(modelo, f2.linha)], correcao: 'VPN > IPsec > Fase 2: AES-GCM 256 e PFS grupo 14 ou mais.' });
  }

  // OpenVPN.
  for (const s of filhos(filho(raiz, 'openvpn'), 'openvpn-server')) {
    if (existe(s, 'disable')) continue;
    const cifras = `${texto(s, 'crypto')},${texto(s, 'data_ciphers')},${texto(s, 'data_ciphers_fallback')}`;
    const digest = texto(s, 'digest');
    const fracos = [/BF-CBC|DES|RC2|CAST/i.test(cifras) && 'cifra antiga (Blowfish, DES ou CAST)', /md5/i.test(digest) && 'MD5', existe(s, 'tls') ? false : 'sem chave TLS de proteção do canal'].filter(Boolean);
    if (fracos.length) add({ id: 'PF-OPENVPN-FRACO', severidade: 'media', titulo: `OpenVPN ${texto(s, 'description') || texto(s, 'vpnid')} com proteção fraca`, porque: `${fracos.join(', ')}.`, evidencia: [linhaDe(modelo, s.linha)], correcao: 'VPN > OpenVPN > Servers: Data Encryption Algorithms = AES-256-GCM e CHACHA20-POLY1305, Auth Digest = SHA256, TLS Key ligada.' });
  }

  // Registro remoto.
  const syslog = filho(raiz, 'syslog');
  if (!texto(syslog, 'remoteserver')) {
    add({ id: 'PF-SEM-LOG-REMOTO', severidade: 'baixa', titulo: 'Logs só ficam no firewall', porque: 'Se o firewall for invadido ou reinstalado, o registro do que aconteceu some junto.', correcao: 'Status > System Logs > Settings: Enable Remote Logging, com o IP do seu syslog.' });
  }
  return saida;
}

