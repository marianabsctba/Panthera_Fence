// Tela do Panthera Fence.

import { analisar, ErroDeLeitura } from './analisar.js';
import { abrir } from './arquivo.js';
import { relatorioMarkdown, contagem } from './relatorio.js';
import { NOME_SEVERIDADE, SEVERIDADES } from './achado.js';
import { EXEMPLOS } from './exemplos.js';
import { ipParaNumero, numeroParaIp, IP_INTERNET } from './rede.js';
import { nomePorta } from './simulador.js';

const $ = (id) => document.getElementById(id);
const esc = (t) => String(t ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

let resultado = null;
let nomeArquivo = '';
const filtro = new Set();

// --- Entrada ---

function mostrarErro(msg) {
  $('erro').textContent = msg;
}

function analisarTexto(texto, nome) {
  mostrarErro('');
  try {
    resultado = analisar(texto);
    nomeArquivo = nome;
    filtro.clear();
    mostrarResultado();
  } catch (e) {
    mostrarErro(e instanceof ErroDeLeitura ? e.message : `Algo deu errado ao ler o arquivo: ${e.message}`);
    if (!(e instanceof ErroDeLeitura)) console.error(e);
  }
}

async function abrirArquivo(arquivo) {
  if (!arquivo) return;
  if (arquivo.size > 60 * 1024 * 1024) {
    mostrarErro('Arquivo grande demais para uma configuração (mais de 60 MB).');
    return;
  }
  try {
    const texto = await abrir(new Uint8Array(await arquivo.arrayBuffer()));
    analisarTexto(texto, arquivo.name);
  } catch (e) {
    mostrarErro(e.message);
  }
}

$('arquivo').addEventListener('change', (e) => abrirArquivo(e.target.files[0]));
const soltar = $('soltar');
for (const ev of ['dragenter', 'dragover']) soltar.addEventListener(ev, (e) => { e.preventDefault(); soltar.classList.add('sobre'); });
for (const ev of ['dragleave', 'drop']) soltar.addEventListener(ev, () => soltar.classList.remove('sobre'));
soltar.addEventListener('drop', (e) => { e.preventDefault(); abrirArquivo(e.dataTransfer.files[0]); });
document.addEventListener('dragover', (e) => e.preventDefault());
document.addEventListener('drop', (e) => {
  e.preventDefault();
  if (!$('tela-entrada').hidden) abrirArquivo(e.dataTransfer.files[0]);
});

$('abrir-colar').addEventListener('click', () => {
  $('colar').hidden = !$('colar').hidden;
  if (!$('colar').hidden) $('texto').focus();
});
$('analisar-texto').addEventListener('click', () => {
  const t = $('texto').value;
  if (!t.trim()) return mostrarErro('Cole o texto da configuração primeiro.');
  analisarTexto(t, 'texto colado');
});

for (const ex of EXEMPLOS) {
  const b = document.createElement('button');
  b.className = 'chip';
  b.textContent = ex.rotulo;
  b.addEventListener('click', () => analisarTexto(ex.texto, `exemplo: ${ex.nome}`));
  $('exemplos').append(b);
}

$('outro').addEventListener('click', () => {
  resultado = null;
  $('tela-resultado').hidden = true;
  $('tela-entrada').hidden = false;
  $('outro').hidden = true;
  $('arquivo').value = '';
  window.scrollTo(0, 0);
});

// --- Resultado ---

function mostrarResultado() {
  const { modelo, achados, nota } = resultado;
  const e = modelo.equipamento;
  $('tela-entrada').hidden = true;
  $('tela-resultado').hidden = false;
  $('outro').hidden = false;
  const caixa = $('nota');
  caixa.className = `nota ${nota >= 80 ? 'boa' : nota >= 50 ? 'meia' : 'ruim'}`;
  caixa.querySelector('b').textContent = nota;
  $('fabricante').textContent = e.fabricante;
  $('nome-equip').textContent = e.nome || 'sem nome';
  const ativas = modelo.regras.filter((r) => r.ativa).length;
  $('detalhe').textContent = [
    e.modelo,
    e.versao && `versão ${e.versao}`,
    `${modelo.regras.length} regra${modelo.regras.length === 1 ? '' : 's'} (${ativas} ativa${ativas === 1 ? '' : 's'})`,
    modelo.nat.length && `${modelo.nat.length} redirecionamento${modelo.nat.length === 1 ? '' : 's'}`,
  ].filter(Boolean).join(' · ');
  document.title = `${e.nome || e.fabricante} · Panthera Fence`;
  mostrarFiltros();
  mostrarAchados();
  prepararSimulacao();
  mostrarRegras();
  trocarAba('achados');
  window.scrollTo(0, 0);
}

function mostrarFiltros() {
  const c = contagem(resultado.achados);
  $('filtros').innerHTML = SEVERIDADES.filter((s) => c[s]).map((s) => `<button class="filtro" data-sev="${s}" aria-pressed="${filtro.has(s)}"><i class="${s}"></i>${NOME_SEVERIDADE[s]} <b>${c[s]}</b></button>`).join('');
}

$('filtros').addEventListener('click', (e) => {
  const b = e.target.closest('.filtro');
  if (!b) return;
  const s = b.dataset.sev;
  if (filtro.has(s)) filtro.delete(s);
  else filtro.add(s);
  mostrarFiltros();
  mostrarAchados();
});

function cartao(a, i) {
  const ev = a.evidencia.length
    ? `<p class="rotulo">Onde está</p><ul class="evidencia">${a.evidencia.map((x) => `<li><span>linha ${x.linha}</span><code>${esc(x.texto)}</code></li>`).join('')}</ul>`
    : '';
  const corr = a.correcao
    ? `<p class="rotulo">Como corrigir</p><div class="correcao"><pre id="corr-${i}">${esc(a.correcao)}</pre><button class="copiar" data-copiar="corr-${i}">copiar</button></div>`
    : '';
  const ref = a.referencias.length ? `<p class="ref">Referências: ${a.referencias.map(esc).join(', ')}</p>` : '';
  return `<li class="achado ${a.severidade}">
    <span class="selo ${a.severidade}">${NOME_SEVERIDADE[a.severidade]}</span>
    <h3>${esc(a.titulo)}</h3>
    <p>${esc(a.porque)}</p>
    ${ev}${corr}${ref}
    <p class="id">${esc(a.id)}</p>
  </li>`;
}

function mostrarAchados() {
  const lista = resultado.achados.filter((a) => !filtro.size || filtro.has(a.severidade));
  $('lista').innerHTML = lista.length ? lista.map(cartao).join('') : '<li class="vazio">Nada encontrado.</li>';
}

$('lista').addEventListener('click', async (e) => {
  const b = e.target.closest('.copiar');
  if (!b) return;
  try {
    await navigator.clipboard.writeText($(b.dataset.copiar).textContent);
    b.textContent = 'copiado';
  } catch {
    b.textContent = 'não deu';
  }
  setTimeout(() => { b.textContent = 'copiar'; }, 1600);
});

// --- Abas ---

function trocarAba(aba) {
  for (const b of document.querySelectorAll('.abas button')) b.setAttribute('aria-selected', String(b.dataset.aba === aba));
  for (const nome of ['achados', 'simular', 'regras']) $(`aba-${nome}`).hidden = nome !== aba;
}
document.querySelector('.abas').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-aba]');
  if (b) trocarAba(b.dataset.aba);
});

// --- Simulação ---

const ATALHOS = [
  ['tcp', 3389], ['tcp', 445], ['tcp', 22], ['tcp', 23], ['tcp', 80], ['tcp', 443], ['udp', 53], ['udp', 161], ['tcp', 8291], ['tcp', 4444],
];

function prepararSimulacao() {
  const m = resultado.modelo;
  const pontos = [...m.pontosDeEntrada];
  const ehWan = (p) => m.interfaces.some((i) => (i.nome === p || i.zona === p) && i.papel === 'wan') || /^wan$/i.test(p);
  pontos.sort((a, b) => Number(ehWan(b)) - Number(ehWan(a)));
  const rotulo = (p) => {
    const it = m.interfaces.find((i) => i.nome === p);
    const desc = it?.descricao && it.descricao !== p ? ` (${it.descricao})` : '';
    return `${p}${desc}${ehWan(p) ? ' · internet' : ''}`;
  };
  $('sim-entrada').innerHTML = pontos.map((p) => `<option value="${esc(p)}">${esc(rotulo(p))}</option>`).join('');
  $('sim-origem').value = numeroParaIp(IP_INTERNET);
  $('sim-resultado').hidden = true;
  $('atalhos').innerHTML = ATALHOS.map(([proto, porta]) => `<button class="chip" data-proto="${proto}" data-porta="${porta}">${esc(nomePorta(porta))}${proto === 'udp' ? ' udp' : ''}</button>`).join('');
}

$('sim-tipo').addEventListener('change', () => {
  $('sim-destino').hidden = $('sim-tipo').value !== 'ip';
  if (!$('sim-destino').hidden) $('sim-destino').focus();
});

$('atalhos').addEventListener('click', (e) => {
  const b = e.target.closest('.chip');
  if (!b) return;
  $('sim-protocolo').value = b.dataset.proto;
  $('sim-porta').value = b.dataset.porta;
  simular();
});

$('form-simular').addEventListener('submit', (e) => {
  e.preventDefault();
  simular();
});

function simular() {
  const caixa = $('sim-resultado');
  caixa.hidden = false;
  const origem = ipParaNumero($('sim-origem').value);
  const paraEquip = $('sim-tipo').value === 'equipamento';
  const destino = paraEquip ? 'equipamento' : ipParaNumero($('sim-destino').value);
  const protocolo = $('sim-protocolo').value;
  const porta = Number($('sim-porta').value);
  if (origem === null || destino === null || (protocolo !== 'icmp' && !(porta >= 1 && porta <= 65535))) {
    caixa.innerHTML = '<p class="aviso-incerto">Confira os endereços (IPv4, como 203.0.113.77) e a porta (1 a 65535).</p>';
    return;
  }
  const r = resultado.modelo.simular({ origem, destino, protocolo, porta, entrada: $('sim-entrada').value });
  const alvo = paraEquip ? 'o equipamento' : numeroParaIp(destino);
  const servico = protocolo === 'icmp' ? 'ping' : `${protocolo} ${nomePorta(porta)}`;
  caixa.innerHTML = `
    <p class="veredito ${r.decisao}">${r.decisao === 'passa' ? 'Passa' : 'Bloqueado'}</p>
    <p>${esc(`${numeroParaIp(origem)} → ${alvo}, ${servico}, chegando por ${$('sim-entrada').value}.`)}</p>
    <ol>${r.passos.map((p) => `<li>${esc(p)}</li>`).join('')}</ol>
    ${r.incerto ? '<p class="aviso-incerto">Alguma regra no caminho depende de algo que só se sabe com o equipamento ligado (lista dinâmica, usuário, horário ou objeto que o arquivo não define). Confirme com um teste real.</p>' : ''}`;
}

// --- Regras ---

function mostrarRegras() {
  const m = resultado.modelo;
  const cab = '<tr><th>Linha</th><th>Onde</th><th>Origem</th><th>Destino</th><th>Serviço</th><th>Ação</th><th>Descrição</th></tr>';
  const linhas = m.regras.map((r) => `<tr class="${r.ativa ? '' : 'desativada'}">
    <td class="mono">${r.linha}</td>
    <td>${esc(r.contexto)}</td>
    <td class="mono">${esc(r.textoOrigem)}</td>
    <td class="mono">${esc(r.textoDestino)}</td>
    <td class="mono">${esc(r.textoServico)}</td>
    <td class="acao-${r.acao}">${r.acao === 'aceitar' ? 'aceita' : r.acao === 'bloquear' ? 'bloqueia' : esc(r.acaoOriginal ?? 'outra')}</td>
    <td>${esc(r.descricao)}</td></tr>`).join('');
  $('tabela-regras').innerHTML = cab + (linhas || '<tr><td colspan="7" class="vazio">O arquivo não tem regras de filtro.</td></tr>');
}

// --- Relatório ---

$('baixar').addEventListener('click', () => {
  const md = relatorioMarkdown(resultado, nomeArquivo);
  const url = URL.createObjectURL(new Blob([md], { type: 'text/markdown;charset=utf-8' }));
  const a = document.createElement('a');
  const base = (resultado.modelo.equipamento.nome || resultado.fabricante).replace(/[^\w.-]+/g, '-');
  a.href = url;
  a.download = `fence-${base}.md`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
});

$('imprimir').addEventListener('click', () => {
  filtro.clear();
  mostrarFiltros();
  mostrarAchados();
  trocarAba('achados');
  window.print();
});

