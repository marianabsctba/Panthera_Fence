// Tela do Panthera Fence.

import { analisar, ErroDeLeitura } from './analisar.js';
import { abrir } from './arquivo.js';
import { relatorioMarkdown, contagem } from './relatorio.js';
import { SEVERIDADES } from './achado.js';
import { EXEMPLOS } from './exemplos.js';
import { ipParaNumero, numeroParaIp, IP_INTERNET } from './rede.js';
import { nomePorta } from './simulador.js';
import { definirLingua, lingua, LOCALE, LINGUAS } from './i18n.js';
import { t } from './textos.js';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

const COMO = [['mikrotik', 'MikroTik'], ['fortigate', 'FortiGate'], ['pfsense', 'pfSense'], ['opnsense', 'OPNsense'], ['ipfire', 'IPFire'], ['sophos', 'Sophos Firewall'], ['checkpoint', 'Check Point'], ['paloalto', 'Palo Alto Networks'], ['asa', 'Cisco ASA']];

let entradas = null; // [{ nome, texto }] do que foi aberto, para refazer a análise ao trocar de língua
let resultado = null;
let abaAtual = 'achados';
const filtro = new Set();

// --- Língua ---

function linguaInicial() {
  const guardada = localStorage.getItem('fence-lingua');
  if (LINGUAS.includes(guardada)) return guardada;
  const nav = (navigator.language || 'pt').slice(0, 2);
  return LINGUAS.includes(nav) ? nav : 'en';
}

function aplicarTextos() {
  document.documentElement.lang = LOCALE[lingua()];
  for (const el of document.querySelectorAll('[data-t]')) el.textContent = t(el.dataset.t);
  for (const el of document.querySelectorAll('[data-t-html]')) el.innerHTML = t(el.dataset.tHtml);
  for (const el of document.querySelectorAll('[data-t-placeholder]')) el.placeholder = t(el.dataset.tPlaceholder);
  for (const b of document.querySelectorAll('[data-lingua]')) b.setAttribute('aria-pressed', String(b.dataset.lingua === lingua()));
  $('como').innerHTML = COMO.map(([k, nome]) => `<dt>${nome}</dt><dd>${t(`como_${k}_html`)}</dd>`).join('');
  $('exemplos').innerHTML = EXEMPLOS.map((ex, i) => `<button class="chip" data-exemplo="${i}">${esc(t(`ex_${ex.nome.replace(/\.\w+$/, '').replace(/-/g, '_')}`))}</button>`).join('');
}

for (const b of document.querySelectorAll('[data-lingua]')) {
  b.addEventListener('click', () => {
    definirLingua(b.dataset.lingua);
    localStorage.setItem('fence-lingua', lingua());
    aplicarTextos();
    if (entradas && resultado) {
      const aba = abaAtual;
      rodar(entradas);
      trocarAba(aba);
    }
  });
}

// --- Entrada ---

function mostrarErro(msg) {
  $('erro').textContent = msg;
}

function rodar(lista) {
  mostrarErro('');
  try {
    resultado = analisar(lista);
    entradas = lista;
    mostrarResultado();
  } catch (e) {
    mostrarErro(e instanceof ErroDeLeitura ? e.message : t('erroInesperado', { m: e.message }));
    if (!(e instanceof ErroDeLeitura)) console.error(e);
  }
}

async function abrirArquivos(arquivos) {
  const lista = [...(arquivos ?? [])].slice(0, 4);
  if (!lista.length) return;
  if (lista.some((a) => a.size > 60 * 1024 * 1024)) return mostrarErro(t('erroGrande'));
  try {
    const textos = [];
    for (const a of lista) textos.push({ nome: a.name, texto: await abrir(new Uint8Array(await a.arrayBuffer())) });
    filtro.clear();
    rodar(textos);
  } catch (e) {
    mostrarErro(e.message);
  }
}

$('arquivo').addEventListener('change', (e) => abrirArquivos(e.target.files));
const soltar = $('soltar');
for (const ev of ['dragenter', 'dragover']) soltar.addEventListener(ev, (e) => { e.preventDefault(); soltar.classList.add('sobre'); });
for (const ev of ['dragleave', 'drop']) soltar.addEventListener(ev, () => soltar.classList.remove('sobre'));
document.addEventListener('dragover', (e) => e.preventDefault());
document.addEventListener('drop', (e) => {
  e.preventDefault();
  if (!$('tela-entrada').hidden) abrirArquivos(e.dataTransfer.files);
});

$('abrir-colar').addEventListener('click', () => {
  $('colar').hidden = !$('colar').hidden;
  if (!$('colar').hidden) $('texto').focus();
});
$('analisar-texto').addEventListener('click', () => {
  const texto = $('texto').value;
  if (!texto.trim()) return mostrarErro(t('erroColar'));
  filtro.clear();
  rodar([{ nome: t('textoColado'), texto }]);
});

$('exemplos').addEventListener('click', (e) => {
  const b = e.target.closest('[data-exemplo]');
  if (!b) return;
  const ex = EXEMPLOS[Number(b.dataset.exemplo)];
  filtro.clear();
  rodar(ex.partes ?? [{ nome: `${t('exemplo')}: ${ex.nome}`, texto: ex.texto }]);
});

$('outro').addEventListener('click', () => {
  resultado = null;
  entradas = null;
  $('tela-resultado').hidden = true;
  $('tela-entrada').hidden = false;
  $('outro').hidden = true;
  $('arquivo').value = '';
  document.title = 'Panthera Fence';
  window.scrollTo(0, 0);
});

// --- Resultado ---

function mostrarResultado() {
  const { modelo, nota } = resultado;
  const e = modelo.equipamento;
  $('tela-entrada').hidden = true;
  $('tela-resultado').hidden = false;
  $('outro').hidden = false;
  const caixa = $('nota');
  caixa.className = `nota ${nota >= 80 ? 'boa' : nota >= 50 ? 'meia' : 'ruim'}`;
  caixa.querySelector('b').textContent = nota;
  $('fabricante').textContent = e.fabricante;
  $('nome-equip').textContent = e.nome || t('semNome');
  const ativas = modelo.regras.filter((r) => r.ativa).length;
  $('detalhe').textContent = [
    e.modelo,
    e.versao && t('versao', { v: e.versao }),
    t('contaRegras', { n: modelo.regras.length, a: ativas }),
    modelo.nat.length && t('contaNat', { n: modelo.nat.length }),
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
  $('filtros').innerHTML = SEVERIDADES.filter((s) => c[s]).map((s) => `<button class="filtro" data-sev="${s}" aria-pressed="${filtro.has(s)}"><i class="${s}"></i>${esc(t(`sev_${s}`))} <b>${c[s]}</b></button>`).join('');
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
    ? `<p class="rotulo">${esc(t('ondeEsta'))}</p><ul class="evidencia">${a.evidencia.map((x) => `<li><span>${esc(t('linha', { n: x.linha }))}</span><code>${esc(x.texto)}</code></li>`).join('')}</ul>`
    : '';
  const corr = a.correcao
    ? `<p class="rotulo">${esc(t('comoCorrigir'))}</p><div class="correcao"><pre id="corr-${i}">${esc(a.correcao)}</pre><button class="copiar" data-copiar="corr-${i}">${esc(t('copiar'))}</button></div>`
    : '';
  const ref = a.referencias.length ? `<p class="ref">${esc(t('referencias', { r: a.referencias.join(', ') }))}</p>` : '';
  return `<li class="achado ${a.severidade}">
    <span class="selo ${a.severidade}">${esc(t(`sev_${a.severidade}`))}</span>
    <h3>${esc(a.titulo)}</h3>
    <p>${esc(a.porque)}</p>
    ${ev}${corr}${ref}
    <p class="id">${esc(a.id)}</p>
  </li>`;
}

function mostrarAchados() {
  const lista = resultado.achados.filter((a) => !filtro.size || filtro.has(a.severidade));
  $('lista').innerHTML = lista.length ? lista.map(cartao).join('') : `<li class="vazio">${esc(t('nada'))}</li>`;
}

$('lista').addEventListener('click', async (e) => {
  const b = e.target.closest('.copiar');
  if (!b) return;
  try {
    await navigator.clipboard.writeText($(b.dataset.copiar).textContent);
    b.textContent = t('copiado');
  } catch {
    b.textContent = t('naoDeu');
  }
  setTimeout(() => { b.textContent = t('copiar'); }, 1600);
});

// --- Abas ---

function trocarAba(aba) {
  abaAtual = aba;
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
  const ehWan = (p) => m.interfaces.some((i) => (i.nome === p || i.zona === p) && i.papel === 'wan') || /^(wan|untrust|outside|external)$/i.test(p);
  pontos.sort((a, b) => Number(ehWan(b)) - Number(ehWan(a)));
  const rotulo = (p) => {
    const it = m.interfaces.find((i) => i.nome === p);
    const desc = it?.descricao && it.descricao !== p ? ` (${it.descricao})` : '';
    return `${p}${desc}${ehWan(p) ? ` · ${t('internet')}` : ''}`;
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
    caixa.innerHTML = `<p class="aviso-incerto">${esc(t('confira'))}</p>`;
    return;
  }
  const r = resultado.modelo.simular({ origem, destino, protocolo, porta, entrada: $('sim-entrada').value });
  const alvo = paraEquip ? t('oEquipamento') : numeroParaIp(destino);
  const servico = protocolo === 'icmp' ? t('ping') : `${protocolo} ${nomePorta(porta)}`;
  caixa.innerHTML = `
    <p class="veredito ${r.decisao}">${esc(r.decisao === 'passa' ? t('passa') : t('bloqueado'))}</p>
    <p>${esc(t('simLinha', { o: numeroParaIp(origem), d: alvo, s: servico, e: $('sim-entrada').value }))}</p>
    <ol>${r.passos.map((p) => `<li>${esc(p)}</li>`).join('')}</ol>
    ${r.incerto ? `<p class="aviso-incerto">${esc(t('incerto'))}</p>` : ''}`;
}

// --- Regras ---

function mostrarRegras() {
  const m = resultado.modelo;
  const cab = `<tr>${['thLinha', 'thOnde', 'thOrigem', 'thDestino', 'thServico', 'thAcao', 'thDescricao'].map((k) => `<th>${esc(t(k))}</th>`).join('')}</tr>`;
  const linhas = m.regras.map((r) => `<tr class="${r.ativa ? '' : 'desativada'}">
    <td class="mono">${r.linha}</td>
    <td>${esc(r.contexto)}</td>
    <td class="mono">${esc(r.textoOrigem)}</td>
    <td class="mono">${esc(r.textoDestino)}</td>
    <td class="mono">${esc(r.textoServico)}</td>
    <td class="acao-${r.acao}">${r.acao === 'aceitar' ? esc(t('aceita')) : r.acao === 'bloquear' ? esc(t('bloqueia')) : esc(r.acaoOriginal ?? '')}</td>
    <td>${esc(r.descricao)}</td></tr>`).join('');
  $('tabela-regras').innerHTML = cab + (linhas || `<tr><td colspan="7" class="vazio">${esc(t('semRegras'))}</td></tr>`);
}

// --- Relatório ---

$('baixar').addEventListener('click', () => {
  const md = relatorioMarkdown(resultado, entradas.map((e) => e.nome).join(', '));
  const url = URL.createObjectURL(new Blob([md], { type: 'text/markdown;charset=utf-8' }));
  const a = document.createElement('a');
  const base = (resultado.modelo.equipamento.nome || resultado.fabricante).replace(/[^\w.-]+/g, '-');
  a.href = url;
  a.download = `fence-${t('relArquivoNome')}-${base}.md`;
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

definirLingua(linguaInicial());
aplicarTextos();
