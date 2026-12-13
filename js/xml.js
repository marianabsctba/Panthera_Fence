// Leitor de XML mínimo, que guarda a linha de cada elemento.
// Nó: { nome, atributos, filhos, texto, linha }.

const ENTIDADES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };

function decodificar(t) {
  return t.replace(/&(#x[0-9a-f]+|#\d+|\w+);/gi, (tudo, e) => {
    if (e[0] === '#') {
      const n = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : Number(e.slice(1));
      return Number.isFinite(n) ? String.fromCodePoint(n) : tudo;
    }
    return ENTIDADES[e] ?? tudo;
  });
}

export function lerXml(fonte) {
  const raiz = { nome: '#documento', atributos: {}, filhos: [], texto: '', linha: 1 };
  const pilha = [raiz];
  let i = 0;
  let linha = 1;
  const avancar = (ate) => {
    for (let k = i; k < ate; k++) if (fonte.charCodeAt(k) === 10) linha++;
    i = ate;
  };
  while (i < fonte.length) {
    const lt = fonte.indexOf('<', i);
    if (lt < 0) break;
    if (lt > i) {
      pilha[pilha.length - 1].texto += decodificar(fonte.slice(i, lt));
      avancar(lt);
    }
    if (fonte.startsWith('<!--', i)) {
      const fim = fonte.indexOf('-->', i);
      avancar(fim < 0 ? fonte.length : fim + 3);
      continue;
    }
    if (fonte.startsWith('<![CDATA[', i)) {
      const fim = fonte.indexOf(']]>', i);
      pilha[pilha.length - 1].texto += fonte.slice(i + 9, fim < 0 ? fonte.length : fim);
      avancar(fim < 0 ? fonte.length : fim + 3);
      continue;
    }
    if (fonte.startsWith('<?', i) || fonte.startsWith('<!', i)) {
      const fim = fonte.indexOf('>', i);
      avancar(fim < 0 ? fonte.length : fim + 1);
      continue;
    }
    const fim = fonte.indexOf('>', i);
    if (fim < 0) break;
    const dentro = fonte.slice(i + 1, fim);
    const linhaTag = linha;
    if (dentro[0] === '/') {
      const nome = dentro.slice(1).trim();
      for (let k = pilha.length - 1; k > 0; k--) {
        if (pilha[k].nome === nome) {
          pilha[k].fim = linha;
          pilha.length = k;
          break;
        }
      }
      avancar(fim + 1);
      continue;
    }
    const fechado = dentro.endsWith('/');
    const corpo = fechado ? dentro.slice(0, -1) : dentro;
    const m = corpo.match(/^\s*([^\s/>]+)/);
    if (!m) {
      avancar(fim + 1);
      continue;
    }
    const atributos = {};
    const reAtr = /([^\s=]+)\s*=\s*("([^"]*)"|'([^']*)')/g;
    let a;
    while ((a = reAtr.exec(corpo.slice(m[0].length)))) atributos[a[1]] = decodificar(a[3] ?? a[4]);
    const no = { nome: m[1], atributos, filhos: [], texto: '', linha: linhaTag, fim: linhaTag };
    pilha[pilha.length - 1].filhos.push(no);
    if (!fechado) pilha.push(no);
    avancar(fim + 1);
  }
  return raiz;
}

// Mapa linha de abertura -> linha de fechamento (o elemento mais externo de cada linha).
export function mapaDeFins(no, mapa = new Map()) {
  for (const f of no.filhos) {
    if (!mapa.has(f.linha)) mapa.set(f.linha, f.fim);
    mapaDeFins(f, mapa);
  }
  return mapa;
}

// Ajudantes de navegação.
export function filho(no, nome) {
  return no?.filhos.find((f) => f.nome === nome) ?? null;
}

export function filhos(no, nome) {
  return no ? no.filhos.filter((f) => f.nome === nome) : [];
}

export function texto(no, nome) {
  const f = nome === undefined ? no : filho(no, nome);
  return f ? f.texto.trim() : '';
}

export function existe(no, nome) {
  return !!filho(no, nome);
}

export function caminho(no, ...nomes) {
  let atual = no;
  for (const n of nomes) {
    atual = filho(atual, n);
    if (!atual) return null;
  }
  return atual;
}

// Todos os descendentes com o nome, em qualquer profundidade.
export function buscar(no, nome, saida = []) {
  if (!no) return saida;
  for (const f of no.filhos) {
    if (f.nome === nome) saida.push(f);
    buscar(f, nome, saida);
  }
  return saida;
}
