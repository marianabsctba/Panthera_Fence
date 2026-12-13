// Ponto de entrada: reconhece o fabricante, lê o arquivo e roda as verificações.

import { pareceMikrotik, lerMikrotik } from './leitores/mikrotik.js';
import { pareceFortigate, lerFortigate } from './leitores/fortigate.js';
import { parecePfsense, pfsenseCifrado, lerPfsense } from './leitores/pfsense.js';
import { pareceSophos, lerSophos } from './leitores/sophos.js';
import { verificarMikrotik } from './regras/mikrotik.js';
import { verificarFortigate } from './regras/fortigate.js';
import { verificarPfsense } from './regras/pfsense.js';
import { verificarSophos } from './regras/sophos.js';
import { verificarGerais } from './regras/gerais.js';
import { nota, ordenar } from './achado.js';

export const FABRICANTES = {
  mikrotik: { nome: 'MikroTik', parece: pareceMikrotik, ler: lerMikrotik, verificar: verificarMikrotik, arquivo: 'saída de /export (.rsc)' },
  fortigate: { nome: 'FortiGate', parece: pareceFortigate, ler: lerFortigate, verificar: verificarFortigate, arquivo: 'backup de configuração (.conf)' },
  pfsense: { nome: 'pfSense', parece: parecePfsense, ler: lerPfsense, verificar: verificarPfsense, arquivo: 'config.xml' },
  sophos: { nome: 'Sophos Firewall', parece: pareceSophos, ler: lerSophos, verificar: verificarSophos, arquivo: 'Entities.xml da exportação' },
};

export class ErroDeLeitura extends Error {}

export function detectar(texto) {
  if (pfsenseCifrado(texto)) throw new ErroDeLeitura('Este config.xml do pfSense está cifrado. Gere o backup de novo sem marcar "Encrypt this configuration file".');
  // Ordem importa: XML primeiro, porque o texto deles pode conter "/ip" em algum campo.
  for (const chave of ['pfsense', 'sophos', 'fortigate', 'mikrotik']) if (FABRICANTES[chave].parece(texto)) return chave;
  const inicio = texto.slice(0, 4000);
  if (inicio.includes('\0') || inicio.split('�').length > 20) {
    throw new ErroDeLeitura('O arquivo parece binário ou cifrado. No FortiGate, faça o backup sem senha; no Sophos, use a exportação de configuração (não o backup .bkp).');
  }
  throw new ErroDeLeitura('Não reconheci o fabricante. O Fence lê: MikroTik (/export), FortiGate (backup .conf), pfSense (config.xml) e Sophos Firewall (Entities.xml).');
}

export function analisar(texto, fabricante = detectar(texto)) {
  const f = FABRICANTES[fabricante];
  if (!f) throw new ErroDeLeitura(`fabricante desconhecido: ${fabricante}`);
  let modelo;
  try {
    modelo = f.ler(texto);
  } catch (e) {
    throw new ErroDeLeitura(`Não consegui ler o arquivo como ${f.nome}: ${e.message}`);
  }
  const achados = ordenar([...f.verificar(modelo), ...verificarGerais(modelo)]);
  return { fabricante, modelo, achados, nota: nota(achados) };
}
