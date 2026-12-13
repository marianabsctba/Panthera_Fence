// Peças comuns da simulação de pacote.
// Pacote: { origem (número), destino (número ou 'equipamento'), protocolo ('tcp'|'udp'|'icmp'), porta, entrada (interface ou zona) }.
// Resultado: { decisao: 'passa'|'bloqueia', regra, padrao, incerto, passos: [texto] }.

import { faixaContem, portasContem, ehQualquer, QUALQUER } from './rede.js';
import { tr } from './i18n.js';

export const PORTAS_CONHECIDAS = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 135: 'RPC', 139: 'NetBIOS',
  143: 'IMAP', 161: 'SNMP', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 1080: 'SOCKS', 1433: 'SQL Server', 1521: 'Oracle',
  1723: 'PPTP', 2000: ['teste de banda', 'bandwidth test', 'prueba de ancho de banda'], 3306: 'MySQL', 3389: ['Área de Trabalho Remota', 'Remote Desktop', 'Escritorio Remoto'], 5432: 'PostgreSQL',
  5900: 'VNC', 5985: 'WinRM', 6379: 'Redis', 8080: 'proxy HTTP', 8291: 'Winbox', 8728: 'API', 8729: ['API com TLS', 'API over TLS', 'API con TLS'],
  9200: 'Elasticsearch', 27017: 'MongoDB', 10443: ['HTTPS alternativo', 'alternate HTTPS', 'HTTPS alternativo'], 4444: ['administração', 'administration', 'administración'], 541: ['gerência remota', 'remote management', 'gestión remota'], 8443: ['HTTPS alternativo', 'alternate HTTPS', 'HTTPS alternativo'], 264: 'Check Point', 18190: 'Check Point', 19009: 'Check Point',
};

// Portas que não deveriam chegar da internet a uma máquina interna.
export const PORTAS_PERIGOSAS = {
  3389: 'critica', 445: 'critica', 139: 'critica', 135: 'critica', 23: 'critica', 5900: 'critica', 5985: 'alta',
  1433: 'critica', 3306: 'critica', 5432: 'critica', 1521: 'critica', 6379: 'critica', 9200: 'critica', 27017: 'critica',
  21: 'alta', 22: 'alta', 161: 'alta', 389: 'alta', 8080: 'media',
};

export function nomePorta(p) {
  const n = PORTAS_CONHECIDAS[p];
  if (!n) return String(p);
  return `${p} (${Array.isArray(n) ? tr(...n) : n})`;
}

// Lista de faixas casa o IP? Lista vazia ou nula significa "qualquer".
export function casaFaixas(faixas, ip, negado = false) {
  if (!faixas || !faixas.length) return !negado;
  const dentro = faixas.some((f) => faixaContem(f, ip));
  return negado ? !dentro : dentro;
}

// Serviço: { protocolo: 'qualquer'|'tcp'|'udp'|'icmp'|'tcp/udp'|número, portas: lista ou null }.
export function casaServico(servicos, pacote) {
  if (!servicos || !servicos.length) return true;
  return servicos.some((s) => {
    const p = String(s.protocolo).toLowerCase();
    if (p !== 'qualquer' && p !== 'ip' && p !== 'all') {
      if (p === 'tcp/udp') {
        if (pacote.protocolo !== 'tcp' && pacote.protocolo !== 'udp') return false;
      } else if (p === '6') {
        if (pacote.protocolo !== 'tcp') return false;
      } else if (p === '17') {
        if (pacote.protocolo !== 'udp') return false;
      } else if (p === '1') {
        if (pacote.protocolo !== 'icmp') return false;
      } else if (p !== pacote.protocolo) return false;
    }
    if (!s.portas || pacote.protocolo === 'icmp') return true;
    return portasContem(s.portas, pacote.porta);
  });
}

export const SERVICO_QUALQUER = Object.freeze([{ protocolo: 'qualquer', portas: null }]);
export const LISTA_QUALQUER = Object.freeze([QUALQUER]);

export function servicoEhQualquer(servicos) {
  return !servicos || !servicos.length || servicos.some((s) => ['qualquer', 'ip', 'all'].includes(String(s.protocolo).toLowerCase()) && !s.portas);
}

export function faixasEhQualquer(faixas) {
  return !faixas || !faixas.length || faixas.some(ehQualquer);
}
