// Endereços IPv4, faixas e portas. Uma faixa é { de, ate } em números de 32 bits.

import { qualquer } from './i18n.js';

export const QUALQUER = Object.freeze({ de: 0, ate: 0xffffffff });

export function ipParaNumero(texto) {
  const p = String(texto).trim().split('.');
  if (p.length !== 4) return null;
  let n = 0;
  for (const parte of p) {
    if (!/^\d{1,3}$/.test(parte)) return null;
    const v = Number(parte);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

export function numeroParaIp(n) {
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

export function mascaraParaPrefixo(mascara) {
  const n = ipParaNumero(mascara);
  if (n === null) return null;
  let bits = 0;
  for (let i = 31; i >= 0; i--) {
    if (n & (2 ** i)) bits++;
    else break;
  }
  return bits;
}

function prefixoParaFaixa(base, prefixo) {
  if (prefixo < 0 || prefixo > 32) return null;
  const tamanho = 2 ** (32 - prefixo);
  const de = Math.floor(base / tamanho) * tamanho;
  return { de, ate: de + tamanho - 1 };
}

// Aceita "10.0.0.1", "10.0.0.0/8", "10.0.0.0/255.0.0.0", "10.0.0.0 255.0.0.0" e "10.0.0.1-10.0.0.9".
export function lerFaixa(texto) {
  if (texto === undefined || texto === null) return null;
  const t = String(texto).trim();
  if (!t) return null;
  if (/^(any|all|qualquer|0\.0\.0\.0\/0)$/i.test(t)) return QUALQUER;
  const traco = t.match(/^([\d.]+)\s*-\s*([\d.]+)$/);
  if (traco) {
    const a = ipParaNumero(traco[1]);
    const b = ipParaNumero(traco[2]);
    return a === null || b === null ? null : { de: Math.min(a, b), ate: Math.max(a, b) };
  }
  const partes = t.split(/[\s/]+/);
  const base = ipParaNumero(partes[0]);
  if (base === null) return null;
  if (partes.length === 1) return { de: base, ate: base };
  const p = /^\d+$/.test(partes[1]) ? Number(partes[1]) : mascaraParaPrefixo(partes[1]);
  if (p === null) return null;
  return prefixoParaFaixa(base, p);
}

export function faixaContem(faixa, ip) {
  return ip >= faixa.de && ip <= faixa.ate;
}

export function faixaCobre(maior, menor) {
  return menor.de >= maior.de && menor.ate <= maior.ate;
}

export function ehQualquer(faixa) {
  return faixa.de === 0 && faixa.ate === 0xffffffff;
}

export function textoFaixa(f) {
  if (ehQualquer(f)) return qualquer();
  if (f.de === f.ate) return numeroParaIp(f.de);
  const tamanho = f.ate - f.de + 1;
  const prefixo = 32 - Math.log2(tamanho);
  if (Number.isInteger(prefixo) && f.de % tamanho === 0) return `${numeroParaIp(f.de)}/${prefixo}`;
  return `${numeroParaIp(f.de)}-${numeroParaIp(f.ate)}`;
}

const PRIVADAS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16'].map(lerFaixa);

export function ehPrivado(ip) {
  return PRIVADAS.some((f) => faixaContem(f, ip));
}

// Portas: "80", "80,443", "1000-2000", "1000:2000". Devolve lista de { de, ate } ou null se não der para ler.
export function lerPortas(texto) {
  if (texto === undefined || texto === null || texto === '') return null;
  const lista = [];
  for (const pedaco of String(texto).split(/[\s,]+/)) {
    if (!pedaco) continue;
    const m = pedaco.match(/^(\d+)(?:[-:](\d+))?$/);
    if (!m) return null;
    const de = Number(m[1]);
    const ate = m[2] ? Number(m[2]) : de;
    lista.push({ de: Math.min(de, ate), ate: Math.max(de, ate) });
  }
  return lista.length ? lista : null;
}

export function portasContem(lista, porta) {
  return lista.some((f) => porta >= f.de && porta <= f.ate);
}

export function portasCobrem(maior, menor) {
  return menor.every((m) => maior.some((g) => m.de >= g.de && m.ate <= g.ate));
}

export function textoPortas(lista) {
  return lista.map((f) => (f.de === f.ate ? String(f.de) : `${f.de}-${f.ate}`)).join(',');
}

// Endereço de teste "da internet" usado nas verificações de exposição (TEST-NET-3).
export const IP_INTERNET = ipParaNumero('203.0.113.77');
