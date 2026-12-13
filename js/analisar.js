// Ponto de entrada: reconhece o fabricante, lê o(s) arquivo(s) e roda as verificações.

import { pareceMikrotik, lerMikrotik } from './leitores/mikrotik.js';
import { pareceFortigate, lerFortigate } from './leitores/fortigate.js';
import { parecePfsense, pareceOpnsense, pfsenseCifrado, lerPfsense } from './leitores/pfsense.js';
import { pareceSophos, lerSophos } from './leitores/sophos.js';
import { pareceCheckpoint, lerCheckpoint } from './leitores/checkpoint.js';
import { parecePaloAlto, lerPaloAlto } from './leitores/paloalto.js';
import { pareceAsa, lerAsa } from './leitores/asa.js';
import { pareceIpfire, lerIpfire } from './leitores/ipfire.js';
import { verificarMikrotik } from './regras/mikrotik.js';
import { verificarFortigate } from './regras/fortigate.js';
import { verificarPfsense } from './regras/pfsense.js';
import { verificarSophos } from './regras/sophos.js';
import { verificarCheckpoint } from './regras/checkpoint.js';
import { verificarPaloAlto } from './regras/paloalto.js';
import { verificarAsa } from './regras/asa.js';
import { verificarIpfire } from './regras/ipfire.js';
import { verificarGerais } from './regras/gerais.js';
import { nota, ordenar } from './achado.js';
import { tr } from './i18n.js';

export const FABRICANTES = {
  mikrotik: { nome: 'MikroTik', parece: pareceMikrotik, ler: lerMikrotik, verificar: verificarMikrotik },
  fortigate: { nome: 'FortiGate', parece: pareceFortigate, ler: lerFortigate, verificar: verificarFortigate },
  pfsense: { nome: 'pfSense', parece: parecePfsense, ler: lerPfsense, verificar: verificarPfsense },
  opnsense: { nome: 'OPNsense', parece: pareceOpnsense, ler: lerPfsense, verificar: verificarPfsense },
  sophos: { nome: 'Sophos Firewall', parece: pareceSophos, ler: lerSophos, verificar: verificarSophos },
  checkpoint: { nome: 'Check Point', parece: pareceCheckpoint, ler: lerCheckpoint, verificar: verificarCheckpoint, varios: true },
  paloalto: { nome: 'Palo Alto', parece: parecePaloAlto, ler: lerPaloAlto, verificar: verificarPaloAlto },
  asa: { nome: 'Cisco ASA', parece: pareceAsa, ler: lerAsa, verificar: verificarAsa },
  ipfire: { nome: 'IPFire', parece: pareceIpfire, ler: lerIpfire, verificar: verificarIpfire },
};

// Ordem importa: XML e JSON primeiro, porque o texto deles pode conter "/ip" ou "set " em algum campo.
const ORDEM = ['ipfire', 'pfsense', 'opnsense', 'sophos', 'paloalto', 'checkpoint', 'fortigate', 'asa', 'mikrotik'];

export class ErroDeLeitura extends Error {}

export function detectar(texto) {
  if (pfsenseCifrado(texto)) {
    throw new ErroDeLeitura(tr(
      'Este config.xml está cifrado. Gere o backup de novo sem marcar a opção de cifrar o arquivo.',
      'This config.xml is encrypted. Make the backup again without ticking the option to encrypt the file.',
      'Este config.xml está cifrado. Genera el backup de nuevo sin marcar la opción de cifrar el archivo.'));
  }
  for (const chave of ORDEM) if (FABRICANTES[chave].parece(texto)) return chave;
  const inicio = texto.slice(0, 4000);
  if (inicio.includes('\0') || inicio.split('�').length > 20) {
    throw new ErroDeLeitura(tr(
      'O arquivo parece binário ou cifrado. No FortiGate, faça o backup sem senha; no Sophos, use a exportação de configuração (não o backup .bkp); no Palo Alto, exporte o running-config.xml.',
      'The file looks binary or encrypted. On FortiGate, make the backup without a password; on Sophos, use the configuration export (not the .bkp backup); on Palo Alto, export running-config.xml.',
      'El archivo parece binario o cifrado. En FortiGate, haz el backup sin contraseña; en Sophos, usa la exportación de configuración (no el backup .bkp); en Palo Alto, exporta running-config.xml.'));
  }
  throw new ErroDeLeitura(tr(
    'Não reconheci o fabricante. O Fence lê MikroTik, FortiGate, pfSense, OPNsense, IPFire, Sophos Firewall, Check Point, Palo Alto e Cisco ASA. Veja abaixo como exportar cada um.',
    'Could not recognize the vendor. Fence reads MikroTik, FortiGate, pfSense, OPNsense, IPFire, Sophos Firewall, Check Point, Palo Alto and Cisco ASA. See below how to export each one.',
    'No reconocí el fabricante. Fence lee MikroTik, FortiGate, pfSense, OPNsense, IPFire, Sophos Firewall, Check Point, Palo Alto y Cisco ASA. Mira abajo cómo exportar cada uno.'));
}

// entrada: texto, ou lista de { nome, texto }. Vários arquivos só para o Check Point (Gaia + regras).
export function analisar(entrada, fabricante) {
  const lista = typeof entrada === 'string' ? [{ nome: '', texto: entrada }] : entrada.filter((e) => e.texto?.trim());
  if (!lista.length) throw new ErroDeLeitura(tr('O arquivo está vazio.', 'The file is empty.', 'El archivo está vacío.'));
  const tipos = lista.map((e) => fabricante ?? detectar(e.texto));
  const tipo = tipos[0];
  const f = FABRICANTES[tipo];
  if (!f) throw new ErroDeLeitura(tr(`fabricante desconhecido: ${tipo}`, `unknown vendor: ${tipo}`, `fabricante desconocido: ${tipo}`));
  if (lista.length > 1 && (!f.varios || tipos.some((t) => t !== tipo))) {
    throw new ErroDeLeitura(tr(
      'Mande um arquivo por vez. Só o Check Point aceita dois juntos: a configuração do Gaia e a base de regras.',
      'Send one file at a time. Only Check Point takes two together: the Gaia configuration and the rulebase.',
      'Manda un archivo por vez. Solo Check Point acepta dos juntos: la configuración de Gaia y la base de reglas.'));
  }
  let modelo;
  try {
    modelo = f.varios ? f.ler(lista) : f.ler(lista[0].texto);
  } catch (e) {
    throw new ErroDeLeitura(tr(`Não consegui ler o arquivo como ${f.nome}: ${e.message}`, `Could not read the file as ${f.nome}: ${e.message}`, `No pude leer el archivo como ${f.nome}: ${e.message}`));
  }
  const achados = ordenar([...f.verificar(modelo), ...verificarGerais(modelo)]);
  return { fabricante: tipo, modelo, achados, nota: nota(achados) };
}
