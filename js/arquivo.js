// Abre o arquivo escolhido: texto puro, .gz ou .tar (exportação do Sophos, backup .ipf do IPFire).

import { tr } from './i18n.js';

// Arquivos do IPFire que o Fence usa. Viram um texto só, com uma linha "### caminho" antes de cada um.
const IPFIRE = /(^|\/)var\/ipfire\/(firewall\/(config|input|outgoing|settings)|optionsfw\/settings|ethernet\/settings|remote\/settings|fwhosts\/(customhosts|customnetworks|customgroups|customservices|customservicegrp)|main\/settings)$/;

async function descomprimir(bytes) {
  const fluxo = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
  return new Uint8Array(await new Response(fluxo).arrayBuffer());
}

function lerTar(bytes) {
  const nome = (ini, tam) => new TextDecoder().decode(bytes.subarray(ini, ini + tam)).replace(/\0.*$/s, '');
  const arquivos = [];
  let pos = 0;
  while (pos + 512 <= bytes.length) {
    const n = nome(pos, 100);
    if (!n) break;
    const prefixo = nome(pos + 345, 155);
    const tamanho = parseInt(nome(pos + 124, 12).trim() || '0', 8);
    const tipo = String.fromCharCode(bytes[pos + 156] || 48);
    const inicio = pos + 512;
    if (tipo === '0' || tipo === '\0') arquivos.push({ nome: prefixo ? `${prefixo}/${n}` : n, dados: bytes.subarray(inicio, inicio + tamanho) });
    pos = inicio + Math.ceil(tamanho / 512) * 512;
  }
  return arquivos;
}

const ehTar = (b) => b.length > 262 && new TextDecoder().decode(b.subarray(257, 262)) === 'ustar';

export async function abrir(bytes) {
  let b = bytes;
  if (b[0] === 0x1f && b[1] === 0x8b) b = await descomprimir(b);
  if (ehTar(b)) {
    const arquivos = lerTar(b);
    const doIpfire = arquivos.filter((a) => IPFIRE.test(a.nome));
    if (doIpfire.length) {
      const caminho = (n) => n.replace(/^.*?(var\/ipfire\/)/, '/$1');
      return doIpfire.map((a) => `### ${caminho(a.nome)}\n${new TextDecoder('utf-8').decode(a.dados).replace(/\n$/, '')}`).join('\n');
    }
    const entidades = arquivos.find((a) => /(^|\/)Entities\.xml$/i.test(a.nome));
    if (!entidades) {
      const lista = arquivos.map((a) => a.nome).slice(0, 8).join(', ');
      throw new Error(tr(`O pacote não tem configuração que o Fence reconheça. Arquivos encontrados: ${lista}`, `The package has no configuration Fence recognizes. Files found: ${lista}`, `El paquete no tiene configuración que Fence reconozca. Archivos encontrados: ${lista}`));
    }
    b = entidades.dados;
  }
  if (b[0] === 0xff && b[1] === 0xfe) return new TextDecoder('utf-16le').decode(b);
  return new TextDecoder('utf-8').decode(b).replace(/^﻿/, '');
}
