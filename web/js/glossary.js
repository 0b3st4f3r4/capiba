/* Capiba PWA — Living Self-Explanatory Glossary (Native HTML Popover API · 0 KB dependency)
 * Translates technical transparency, audit, and protection terms into Plain Language (Brazilian Law 15.263/2025).
 */

import { escapeHtml, formatMathHtml, normalizeSearchText } from "./format.js";
import { getTerritoryDivisionLabels, isRegionalVoiceEnabled } from "./regional-voice.js";
import { state } from "./state.js";

export const GLOSSARY_ENTRIES = [
  {
    id: "superficies",
    term: "As 3 Superfícies",
    shortTitle: "Vida, Educação/Memória e Governo",
    summary:
      "Cada cidade é lida em três frentes juntas: Saúde, água e clima (Vida); Escolas, cultura e transparência (Memória); e Orçamento, obras e atendimento público (Governo).",
    example: "Se o orçamento está alto mas falta saneamento, as 3 Superfícies mostram o contraste na hora.",
    keywords: "superficies s_vital s_epi s_gov vital epistemica governanca"
  },
  {
    id: "piso-leontief",
    term: "Piso de Leontief (Gargalo Real)",
    shortTitle: "A nota segue o pior problema",
    summary:
      "Em vez de esconder problemas numa média otimista, o Capiba mostra o pior gargalo real da cidade ou do órgão. Um serviço bom não compensa outro em colapso.",
    example: "Se uma escola tem prédio bom mas falta água potável, o alerta aponta a falta de água.",
    keywords: "piso leontief gargalo media anti media"
  },
  {
    id: "anti-goodhart",
    term: "Diagnóstico sem Ranking",
    shortTitle: "Sem troféu nem competição",
    summary:
      "Rankings numéricos levam órgãos a maquiar números para subir no pódio (Lei de Goodhart). Por isso o Capiba faz diagnóstico territorial, nunca competição entre bairros.",
    example: "A aba Diagnóstico aponta onde agir, sem comparar pessoas ou comunidades em placar.",
    keywords: "goodhart ranking diagnostico reputacao anti-goodhart placar"
  },
  {
    id: "omissao-verificada",
    term: "Omissão Verificada (A-mark)",
    shortTitle: "Órgão tinha dever de publicar, mas deixou vazio",
    summary:
      "Diferente de um erro de sistema, a Omissão Verificada comprova que o portal oficial funcionou, mas o dado obrigatório simplesmente não foi publicado ou não houve resposta.",
    example: "Mantemos o órgão em alerta até que a informação pública ou resposta apareça.",
    keywords: "omissao verificada a-mark codd amark sem resposta opacidade"
  },
  {
    id: "corroboration",
    term: "Confirmação Coletiva",
    shortTitle: "Vizinhos confirmam o mesmo problema",
    summary:
      "Quando outras pessoas do mesmo bairro clicam para confirmar um relato, ele ganha força coletiva e sobe mais rápido na fila de prioridade dos órgãos públicos.",
    example: "Um buraco ou falta de remédio confirmado por vários moradores vira prioridade coletiva.",
    keywords: "corroboracao eu tambem confirmacao coletiva vizinhos"
  },
  {
    id: "algedonico",
    term: "Alertas e Mudanças (Algedônia)",
    shortTitle: "Sinais de urgência que sobem da rua",
    summary:
      "Nome técnico para alertas automáticos que disparam quando vários relatos se somam, quando um prazo vence ou quando um dado oficial da cidade muda.",
    example: "Você acompanha no sino do topo sem precisar ficar procurando em portais diferentes.",
    keywords: "algedonico algedonia alertas notificacoes sino mudancas"
  },
  {
    id: "dtn",
    term: "Relatos sem Internet (DTN)",
    shortTitle: "Funciona mesmo sem sinal de celular",
    summary:
      "Você pode registrar seu relato mesmo sem Wi-Fi ou 4G. Ele fica salvo com segurança no aparelho e pode ser enviado ou exportado assim que a conexão voltar.",
    example: "Útil em áreas rurais, comunidades sem antena ou locais onde a rede caiu.",
    keywords: "dtn offline sem internet fila local indexeddb"
  },
  {
    id: "pqc",
    term: "Assinatura Pós-Quântica (PQC)",
    shortTitle: "Selo digital à prova de adulteração",
    summary:
      "Cada dossiê e comprovante do Capiba recebe duas assinaturas digitais juntas (Ed25519 + ML-DSA-65) para provar que o documento não foi alterado por ninguém.",
    example: "Mesmo anos depois, qualquer pessoa pode conferir se o documento ainda é original.",
    keywords: "pqc pos-quantica assinatura ed25519 ml-dsa-65 seguranca criptografia"
  },
  {
    id: "raci",
    term: "Responsáveis por Etapa (RACI)",
    shortTitle: "Quem resolve, quem fiscaliza e quem cobra",
    summary:
      "Mostra com clareza qual órgão executa o serviço (Prefeitura, Secretaria), quem fiscaliza (Câmara, Conselhos) e quem garante o direito na lei (Ministério Público, Defensoria).",
    example: "Evita que o cidadão seja empurrado de um guichê para outro sem saber quem responde.",
    keywords: "raci responsaveis orgaos prefeitura ministerio publico camara"
  },
  {
    id: "s3star",
    term: "Auditoria de Contratos Silenciosos (S3*)",
    shortTitle: "Checagem de obras e contratos caros sem relatos",
    summary:
      "Contratos públicos de alto valor onde não chegou nenhuma reclamação também passam por conferência aleatória para evitar pontos cegos ou silêncio forçado.",
    example: "Ajuda a conferir obras caras antes que o dinheiro acabe sem entrega.",
    keywords: "s3 s3* auditoria contratos silenciosos murphy bunching"
  },
  {
    id: "lgpd-cpf",
    term: "Proteção de Identidade (LGPD)",
    shortTitle: "1 pessoa = 1 voz, sem expor seu nome",
    summary:
      "O CPF garante que não haja robôs nem perfis falsos, mas é transformado em código irreversível (hash). Seu nome, CPF e endereço nunca aparecem nos relatos públicos.",
    example: "Você participa com segurança sem virar alvo de retaliação.",
    keywords: "lgpd cpf hash privacidade anonimato seguranca"
  },
  {
    id: "temporal-vault",
    term: "Cofre Temporal Anti-Retaliação",
    shortTitle: "Guarde prova de data no seu aparelho sem login",
    summary:
      "Gera um recibo criptográfico de uma foto, áudio ou documento direto no seu celular, provando que aquela prova já existia naquele dia e hora, sem enviar o arquivo para ninguém.",
    example: "Ideal para proteger testemunhos e provas antes de formalizar uma denúncia.",
    keywords: "cofre temporal retaliacao sha256 prova anterioridade"
  },
  {
    id: "subnotificacao-inversa",
    term: "Subnotificação Inversa (Mais registros != Pior gestão)",
    shortTitle: "Zero relatos não significa ausência de problema",
    summary:
      "Canais como Fala.BR, Conselhos Tutelares (SIPIA), acidentes formais (INSS AEAT), Lista Suja (MTE), vigilância epidemiológica e sinais do Capiba dependem de acesso digital e equipe atuante. Mais registros costumam indicar maior capacidade institucional e coragem cívica, enquanto zero registros em área de sombra digital é alerta de ponto cego.",
    example: "Uma cidade com Conselho Tutelar estruturado registra mais casos no SIPIA do que outra sem internet.",
    keywords: "subnotificacao inversa falabr sipia aeat mte srag sombra digital ponto cego"
  },
  {
    id: "falacia-ecologica",
    term: "Escala Municipal vs. Bairro (Falácia Ecológica)",
    shortTitle: "Média da cidade inteira não representa cada rua ou bairro",
    summary:
      "Quando não existe estatística própria para um bairro ou distrito, o Capiba pode mostrar o dado herdado do município com o selo 'Escala: municipal'. Nunca conclua que todo bairro rico ou pobre tem a média exata da cidade.",
    example: "Uma cidade com média alta de saneamento pode ter um bairro inteiro sem esgoto tratado.",
    keywords: "falacia ecologica escala municipal bairro fallback"
  },
  {
    id: "federalismo-fiscal",
    term: "Transferências Obrigatórias vs. Emendas Discricionárias",
    shortTitle: "FPM e FUNDEB são direitos constitucionais; Emendas Pix são discricionárias",
    summary:
      "Na Constituição de 1988, FPM e FUNDEB redistribuem recursos obrigatórios para cidades com menor arrecadação própria. Por isso, o Capiba exibe essas transferências à parte e restringe o alerta de dependência discricionária a Emendas Parlamentares e Emendas Pix.",
    example: "Município pequeno com 45% da receita vinda do FPM/FUNDEB não entra em alerta se não depender de emendas discricionárias.",
    keywords: "federalismo fiscal fpm fundeb rcl emendas pix cgu discricionario"
  },
  {
    id: "grupos-de-pares",
    term: "Grupos de Pares por Porte Populacional",
    shortTitle: "Compare cidades de tamanho parecido",
    summary:
      "Comparar um município de 5 mil habitantes com uma capital de milhões distorce custos e capacidades. O comparador exibe a mediana e os quartis de cidades do mesmo porte populacional (IBGE) e alerta quando o ano-base difere.",
    example: "Veja como uma cidade de porte '<20k' se situa diante de outras da mesma faixa na UF ou no Brasil.",
    keywords: "grupos de pares porte ibge mediana comparador comparabilidade"
  },
  {
    id: "indicadores-oficiais",
    term: "Ficha Metodológica dos Indicadores",
    shortTitle: "O que o dado mede e o que fica de fora",
    summary:
      "Todo indicador público tem denominador, periodicidade e limites de cobertura. As fichas mostram a fonte, o ano-base e evitam confundir variação estatística em cidades pequenas com mudança estrutural.",
    example: "Mortalidade infantil em cidade com menos de 100 nascidos vivos recebe selo de baixa estabilidade.",
    keywords: "ficha metodologica indicadores ideb mortalidade saneamento ano base"
  },
  {
    id: "fork-pacifico",
    term: "Fork Pacífico (Cláusula Pétrea IV)",
    shortTitle: "Qualquer coletivo pode clonar os dados públicos com soberania",
    summary:
      "Qualquer comunidade ou conselho pode subir um nó Capiba próprio usando o ForkManifest e o corpus_bundle assinado por PQC, levando apenas dados públicos e verificáveis — sem jamais ter acesso ao banco privado de CPF (IdentityVaultStore) do nó de origem.",
    example: "Um conselho estadual ou coletivo local opera seu próprio servidor independente mantendo trilha Merkle auditável.",
    keywords: "fork pacifico clausula petrea iv autonomia corpus bundle pqc manifest"
  },
  {
    id: "camada-cidada-provisorio",
    term: "Painel Regional Provisório (Offline)",
    shortTitle: "Consolidado local antes do quórum entre servidores",
    summary:
      "Quando o aplicativo agrega municípios em macrorregião, região imediata ou bacia sem confirmação FROST t-de-n da federação, o número é exibido com selo Provisório e fica fora da auditoria definitiva até sincronizar.",
    example: "Você consegue enxergar o mapa regional no celular mesmo offline, sabendo que ainda falta o carimbo da rede.",
    keywords: "provisorio offline rollup regional macrorregiao frost quorum"
  },
  {
    id: "protecao-pequeno-n",
    term: "Proteção de Cidades Pequenas (< 5 mil hab / k < 5)",
    shortTitle: "Evita que moradores ou denunciantes sejam identificados",
    summary:
      "Em municípios com menos de 5 mil moradores ou menos de 5 relatos comparáveis, o Capiba cega o território na vitrine pública e encaminha a apuração diretamente para a fila protegida de garantidores (S1/S2+S3*).",
    example: "Numa cidade pequena ou área rural, ninguém descobre quem enviou o alerta pela tela pública.",
    keywords: "pequeno-n pequeno n 5000 k<5 cegamento protecao retaliação"
  },
  {
    id: "algedonia-adaptativa",
    term: "Alarme Regional Adaptativo (Micro ao Macro)",
    shortTitle: "Capitais grandes não escondem colapso no interior",
    summary:
      "O cálculo regional lê diretamente cada município (sem média de média) e mede o pior gargalo (piso de Leontief), disparando alerta tanto por quantidade de cidades quanto pela parcela da população afetada.",
    example: "Mesmo se a capital estiver bem, um colapso de água no sertão acende o alerta regional.",
    keywords: "algedonia adaptativa micro macro leontief interior capital"
  },
  {
    id: "capacidade-vs-opacidade",
    term: "Falta de Equipe vs. Falta de Transparência",
    shortTitle: "Separa cidade sem equipe de órgão que esconde dado",
    summary:
      "O Capiba diferencia lacuna por falta de capacidade técnica (ex.: conector pendente em município pequeno) de opacidade deliberada (quando o portal existe mas nega ou omite dados obrigatórios).",
    example: "Cidades sem equipe recebem sinalização de apoio técnico; órgãos omissos seguem em cobrança.",
    keywords: "capacidade burocratica opacidade suporte tecnico omissao"
  },
  {
    id: "codd-desconhecido",
    term: "Dado Não Informado ≠ Zero (Codd 4 Estados)",
    shortTitle: "Ausência de medição nunca vira nota zero sintética",
    summary:
      "Na Camada Cidadã, distinguimos o que foi medido como zero real do que não foi publicado, não se aplica ao território ou está fora de recorte pré-emancipação.",
    example: "Município emancipado depois do Censo fica fora do denominador até ter série própria.",
    keywords: "codd 4 estados inapplicable unknown not_askable emancipacao"
  },
  {
    id: "canal-seguro-nativo",
    term: "Canal Seguro de Proteção (Sem Rastro)",
    shortTitle: "Envio cifrado ponta a ponta para aparelho próprio ou emprestado",
    summary:
      "Empacota relatos sensíveis no próprio aparelho com criptografia ECDH P-256 + AES-GCM, divide em baldes rotativos sem registro de IP ou dispositivo e limpa o rascunho em até 5 minutos em celulares emprestados.",
    example: "Você pode enviar prova sem deixar histórico nem cache no celular de outra pessoa.",
    keywords: "canal seguro dead-drop super_bucket no-store aparelho emprestado"
  },
  {
    id: "fauna-civica",
    term: "Fauna Cívica Regional (5 Papéis · Sem Gamificação)",
    shortTitle: "Funções práticas do controle social por macrorregião",
    summary:
      "Além da Capivara-mãe da plataforma, cada macrorregião dá nome a uma função cívica prática: Carcará (NE), Boto (N), Tamanduá-bandeira (CO), João-de-barro (SE) e Quero-quero (S). Pela Cláusula Pétrea II, não há pontos, medalhas ou placares; o Cofre Temporal v2 e o Canal Seguro v2 permanecem neutros e sem login.",
    example: "Cada pessoa escolhe a função prática de que precisa, com descrição neutra em Linguagem Simples.",
    keywords: "fauna civica regional capivara carcara boto tamandua joao-de-barro quero-quero papeis"
  },
  {
    id: "fauna-carcara",
    term: "Carcará — Coletor Comunitário (Nordeste)",
    shortTitle: "Coleta relatos de pessoas sem cadastro ou sem celular",
    summary:
      "Pessoa cadastrada com CPF único que aceita o Termo Carcará (consentimento verbal + LGPD/ECA) para registrar relatos coletivos em nome de vizinhos não cadastrados na sua região base ou estadia temporária. Entra na camada própria carcara_collected: 1 Carcará não fecha quórum sozinho nem dribla a Súmula 227 STJ.",
    example: "Ao concluir o registro, o Carcará entrega o protocolo CAP à pessoa relatante para acompanhamento.",
    keywords: "carcara coletor comunitario nordeste consentimento verbal carcara_collected nao cadastrado"
  },
  {
    id: "fauna-boto",
    term: "Boto — Portador Offline DTN (Norte)",
    shortTitle: "Transporta e sincroniza pacotes DTN pré-assinados mesmo sem login",
    summary:
      "Qualquer pessoa que leva um arquivo DTN (.json) de uma área sem internet até um ponto conectado pode importar e sincronizar pacotes pré-assinados sem fazer login, preservando a assinatura Ed25519 e o passe PQC originais.",
    example: "Um barco ou morador que chega à sede do município sincroniza os pacotes pré-assinados da comunidade.",
    keywords: "boto portador offline dtn norte pacote pre-assinado sem login"
  },
  {
    id: "fauna-tamandua",
    term: "Tamanduá-bandeira — Vistoriador Proativo S3* (Centro-Oeste)",
    shortTitle: "Audita obras e contratos caros sem reclamações registradas",
    summary:
      "Percorre a fila do Sistema 3* (contratos silenciosos de alto valor) para fazer vistoria independente em campo e verificar se o serviço ou obra foi entregue conforme contratado.",
    example: "Um contrato milionário sem nenhuma queixa recebe checagem aleatória em campo.",
    keywords: "tamandua bandeira vistoriador proativo s3* centro-oeste contratos silenciosos"
  },
  {
    id: "fauna-joao-de-barro",
    term: "João-de-barro — Articulador de Ofícios PQC & Verificador WASM (Sudeste)",
    shortTitle: "Monta ofícios verificáveis e confere provas criptográficas localmente",
    summary:
      "Estrutura dossiês e ofícios assinados em PQC (Ed25519 + ML-DSA-65) para protocolos oficiais (156, Fala.BR, MP, TCE) e confere a integridade Merkle e os vetores do núcleo diretamente em WebAssembly no navegador.",
    example: "Qualquer coletivo verifica a autenticidade do documento antes de protocolar no órgão.",
    keywords: "joao de barro articulador oficios pqc verificador wasm sudeste merkle"
  },
  {
    id: "fauna-quero-quero",
    term: "Quero-quero — Sentinela Anti-Maquiagem em Campo (Sul)",
    shortTitle: "Confere na rua se a resposta oficial realmente resolveu o problema",
    summary:
      "Monitora chamados em Resposta em Análise e mobiliza testemunhas independentes para confirmar ou contestar a solução em campo com quórum comunitário (delta_status_zero), impedindo encerramento de fachada.",
    example: "Se o órgão disser que tapou o buraco mas a rua segue igual, a contestação escalona automaticamente.",
    keywords: "quero-quero sentinela anti-maquiagem sul delta_status_zero contestacao"
  }
];

const GLOSSARY_BY_ID = new Map(GLOSSARY_ENTRIES.map((entry) => [entry.id, entry]));
const GLOSSARY_SEARCH_INDEX = GLOSSARY_ENTRIES.map((entry) => ({
  entry,
  hay: normalizeSearchText(`${entry.term} ${entry.shortTitle} ${entry.summary} ${entry.keywords}`)
}));

let popoverBound = false;
let lastScreenGuideTab = null;

const SCREEN_GUIDES = {
  territory: {
    title: "Território · Entenda sua cidade em 3 frentes",
    subtitle: "O que aparece nesta tela",
    bodyHtml: `
      <p>
        Aqui você acompanha a cidade em <strong>3 Superfícies</strong>
        <button type="button" class="glossary-btn" data-glossary-term="superficies" aria-label="Explicar o que são as 3 Superfícies">?</button>:
        <strong>Vida e Clima</strong> (saúde, água e saneamento), <strong>Educação e Memória</strong> (escolas e transparência) e <strong>Orçamento e Serviços</strong> (obras, contratos e atendimento).
      </p>
      <p class="u-mt-xs">
        Nunca inventamos números: quando um dado oficial falta, mostramos se o portal do órgão deixou de publicar
        <button type="button" class="glossary-btn" data-glossary-term="omissao-verificada" aria-label="Explicar Omissão Verificada">?</button>.
      </p>
    `
  },
  reputation: {
    title: "Diagnóstico · Por que não existe ranking ou troféu",
    subtitle: "Leitura protetiva (Anti-Goodhart)",
    bodyHtml: `
      <p>
        Esta tela não ranqueia nem dá medalhas
        <button type="button" class="glossary-btn" data-glossary-term="anti-goodhart" aria-label="Explicar Diagnóstico sem Ranking">?</button>:
        ela aponta o <strong>pior gargalo real</strong> de cada órgão, escola, empresa contratada ou bairro
        <button type="button" class="glossary-btn" data-glossary-term="piso-leontief" aria-label="Explicar Piso de Leontief">?</button>.
      </p>
      <p class="u-mt-xs">
        Em <strong>Sistema 3<sup class="math-sup">*</sup></strong>
        <button type="button" class="glossary-btn" data-glossary-term="s3star" aria-label="Explicar Sistema 3*">?</button>,
        conferimos contratos caros sem nenhuma reclamação registrada.
      </p>
    `
  },
  signal: {
    title: "Enviar Sinal · Da rua até os órgãos responsáveis",
    subtitle: "4 passos do seu relato",
    bodyHtml: `
      <ol class="signal-steps-bar" aria-label="Etapas do relato comunitário">
        <li><strong>1. Protegido pela LGPD</strong><span>Seu CPF não aparece em lugar nenhum <button type="button" class="glossary-btn" data-glossary-term="lgpd-cpf" aria-label="Explicar proteção do CPF">?</button></span></li>
        <li><strong>2. Soma com vizinhos</strong><span>Outros moradores confirmam o mesmo caso <button type="button" class="glossary-btn" data-glossary-term="corroboration" aria-label="Explicar Confirmação Coletiva">?</button></span></li>
        <li><strong>3. Órgão certo acionado</strong><span>Mostra quem executa e quem fiscaliza <button type="button" class="glossary-btn" data-glossary-term="raci" aria-label="Explicar Responsáveis por Etapa">?</button></span></li>
        <li><strong>4. Só fecha com a rua</strong><span>A comunidade valida se foi resolvido</span></li>
      </ol>
    `
  },
  curation: {
    title: "Curadoria · Confirmar relatos, gerar ofícios e proteger provas",
    subtitle: "Acompanhamento e proteção",
    bodyHtml: `
      <p>
        Aqui você confirma relatos da sua vizinhança
        <button type="button" class="glossary-btn" data-glossary-term="corroboration" aria-label="Explicar Confirmação Coletiva">?</button>,
        baixa dossiês com selo digital à prova de fraude
        <button type="button" class="glossary-btn" data-glossary-term="pqc" aria-label="Explicar Assinatura Pós-Quântica">?</button>
        ou usa o <strong>Cofre Temporal</strong>
        <button type="button" class="glossary-btn" data-glossary-term="temporal-vault" aria-label="Explicar Cofre Temporal">?</button>
        para provar a data de um documento sem precisar fazer login nem enviar o arquivo.
      </p>
    `
  }
};

function ensurePopoverEl() {
  let pop = document.getElementById("capiba-glossary-popover");
  if (!pop) {
    pop = document.createElement("div");
    pop.id = "capiba-glossary-popover";
    pop.className = "glossary-popover";
    pop.setAttribute("popover", "auto");
    pop.setAttribute("role", "dialog");
    pop.setAttribute("aria-label", "Explicação em Linguagem Simples");
    document.body.appendChild(pop);
  }
  return pop;
}

export function getGlossaryEntry(termId) {
  return GLOSSARY_BY_ID.get(termId) || null;
}

export function searchGlossary(query) {
  const norm = normalizeSearchText(query);
  if (!norm) return GLOSSARY_ENTRIES;
  const matches = [];
  for (let i = 0; i < GLOSSARY_SEARCH_INDEX.length; i += 1) {
    if (GLOSSARY_SEARCH_INDEX[i].hay.includes(norm)) {
      matches.push(GLOSSARY_SEARCH_INDEX[i].entry);
    }
  }
  return matches;
}

export function closeGlossaryPopover() {
  const pop = document.getElementById("capiba-glossary-popover");
  if (!pop) return;
  if (typeof pop.hidePopover === "function") {
    try {
      if (pop.matches(":popover-open")) {
        pop.hidePopover();
      }
    } catch {
      // Fallback below
    }
  }
  pop.hidden = true;
}

export function openGlossaryPopover(termId, anchorEl = null, { fromScreenGuideTab = null } = {}) {
  const entry = getGlossaryEntry(termId);
  if (!entry) return;
  const pop = ensurePopoverEl();
  const cityLabel = state.activeMunicipality?.name
    ? `Em ${escapeHtml(state.activeMunicipality.name)}: `
    : "Na prática: ";
  const backTab = fromScreenGuideTab || (pop.dataset.guideTab ? pop.dataset.guideTab : null);
  delete pop.dataset.guideTab;

  pop.innerHTML = `
    <div class="glossary-popover-header">
      <div>
        <span class="badge badge-primary">Linguagem Simples</span>
        <h3 class="glossary-popover-title">${formatMathHtml(entry.term)}</h3>
        <p class="glossary-popover-sub">${formatMathHtml(entry.shortTitle)}</p>
      </div>
      <button type="button" class="service-dock-close js-close-glossary" aria-label="Fechar explicação">
        <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
        </svg>
      </button>
    </div>
    <p class="glossary-popover-body">${escapeHtml(entry.summary)}</p>
    <p class="glossary-popover-example"><strong>${cityLabel}</strong>${escapeHtml(entry.example)}</p>
    ${
      backTab
        ? `<div class="u-mt-sm"><button type="button" class="btn btn-secondary btn-sm js-back-screen-guide" data-guide-tab="${escapeHtml(backTab)}">← Voltar ao guia da tela</button></div>`
        : ""
    }
  `;

  showPopoverSurface(pop, anchorEl);
}

function showPopoverSurface(pop, anchorEl = null) {
  pop.hidden = false;
  delete pop.dataset.fallbackOpen;
  if (typeof pop.showPopover === "function") {
    try {
      if (anchorEl && anchorEl.isConnected) {
        pop.showPopover({ source: anchorEl });
      } else {
        pop.showPopover();
      }
      return;
    } catch {
      try {
        pop.showPopover();
        return;
      } catch {
        // Manual fallback for older browsers
      }
    }
  }
  pop.dataset.fallbackOpen = "true";
}

function resolveActiveTabKey() {
  if (state.activeTab && SCREEN_GUIDES[state.activeTab]) {
    return state.activeTab;
  }
  const activePanel = document.querySelector(".tab-panel:not([hidden])");
  const panelId = activePanel?.id || "";
  const suffix = panelId.replace(/^panel-/, "");
  return SCREEN_GUIDES[suffix] ? suffix : "territory";
}

export function openScreenGuidePopover(tabName = null, anchorEl = null) {
  const key = SCREEN_GUIDES[tabName] ? tabName : resolveActiveTabKey();
  const guide = SCREEN_GUIDES[key] || SCREEN_GUIDES.territory;
  const pop = ensurePopoverEl();
  lastScreenGuideTab = key;
  pop.dataset.guideTab = key;

  pop.innerHTML = `
    <div class="glossary-popover-header">
      <div>
        <span class="badge badge-primary">Como ler esta tela</span>
        <h3 class="glossary-popover-title">${escapeHtml(guide.title)}</h3>
        <p class="glossary-popover-sub">${escapeHtml(guide.subtitle)}</p>
      </div>
      <button type="button" class="service-dock-close js-close-glossary" aria-label="Fechar guia da tela">
        <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
        </svg>
      </button>
    </div>
    <div class="glossary-popover-body">${guide.bodyHtml}</div>
  `;

  showPopoverSurface(pop, anchorEl);
}

export function bindGlossaryEvents() {
  if (popoverBound || typeof document === "undefined") return;
  popoverBound = true;

  const fabGuide = document.getElementById("fab-screen-guide");
  fabGuide?.addEventListener("click", () => {
    openScreenGuidePopover(resolveActiveTabKey(), fabGuide);
  });

  const fabTop = document.getElementById("fab-scroll-top");
  if (fabTop) {
    let scrollRaf = null;
    const syncScrollTopVisibility = () => {
      scrollRaf = null;
      fabTop.hidden = (window.scrollY || document.documentElement.scrollTop || 0) < 260;
    };
    window.addEventListener(
      "scroll",
      () => {
        if (scrollRaf === null) {
          scrollRaf = window.requestAnimationFrame(syncScrollTopVisibility);
        }
      },
      { passive: true }
    );
    syncScrollTopVisibility();

    fabTop.addEventListener("click", () => {
      const reduced =
        document.documentElement?.dataset?.a11yMotion === "reduce" ||
        window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
      window.scrollTo({ top: 0, behavior: reduced ? "auto" : "smooth" });
    });
  }

  document.addEventListener("click", (ev) => {
    const closeBtn = ev.target?.closest?.(".js-close-glossary");
    if (closeBtn) {
      closeGlossaryPopover();
      return;
    }
    const backBtn = ev.target?.closest?.(".js-back-screen-guide");
    if (backBtn) {
      ev.preventDefault();
      const tab = backBtn.getAttribute("data-guide-tab") || lastScreenGuideTab;
      openScreenGuidePopover(tab, fabGuide);
      return;
    }
    const trigger = ev.target?.closest?.("[data-glossary-term]");
    if (trigger) {
      ev.preventDefault();
      const termId = trigger.getAttribute("data-glossary-term");
      if (termId) {
        const insideGuide = Boolean(trigger.closest("#capiba-glossary-popover[data-guide-tab]"));
        openGlossaryPopover(termId, trigger, {
          fromScreenGuideTab: insideGuide ? lastScreenGuideTab : null
        });
      }
    }
  });
}

const JOURNEY_STORAGE_KEY = "capiba:civic-journey";

function describeCivicJourney(profileId) {
  const uf = state.activeMunicipality?.uf || "";
  const city = state.activeMunicipality?.name || "";
  const div = getTerritoryDivisionLabels(uf, city);
  const regionalOn = isRegionalVoiceEnabled();

  if (profileId === "osc") {
    return {
      label: "OSC / Conselho",
      tab: "reputation",
      subtab: "overview",
      glossaryTerm: "raci",
      hint: regionalOn
        ? `Jornada OSC / Conselho: acompanhe gargalos reais por ${div.unit}, conselhos setoriais paritários, matriz RACI e contratos S3* para instruir ofícios coletivos sem exposição de menores.`
        : "Jornada OSC / Conselho: analise gargalos territoriais, matriz RACI e auditorias S3* para embasar ofícios coletivos e proteção institucional."
    };
  }
  if (profileId === "fork") {
    return {
      label: "Auditor / Fork Pacífico",
      tab: "curation",
      subtab: "federation",
      glossaryTerm: "fork-pacifico",
      hint: "Jornada Auditor / Fork Pacífico: inspecione provas Merkle, épocas de chave PQC (Ed25519+ML-DSA-65) e manifestos de clonagem independente (sem cofre de CPF alheio)."
    };
  }
  return {
    label: "Morador / Território",
    tab: "territory",
    subtab: null,
    glossaryTerm: "piso-leontief",
    hint: regionalOn
      ? `Jornada Morador / Território: explore sua cidade por ${div.unit} em 3 frentes (Vida, Memória e Governo) ou registre relatos protegidos pela LGPD mesmo sem internet.`
      : "Jornada Morador / Território: acompanhe sua vizinhança em 3 frentes simples (Vida, Memória e Governo) e envie relatos protegidos pela LGPD mesmo sem internet."
  };
}

export function initCivicJourneySelector(switchTabFn, { onSelect } = {}) {
  if (typeof document === "undefined") return;
  const bar = document.getElementById("civic-journey-bar");
  const toggleBtn = document.getElementById("header-journey-btn");
  const valueEl = document.getElementById("header-journey-text");
  if (!bar) return;

  const buttons = [
    document.getElementById("journey-btn-cidadao"),
    document.getElementById("journey-btn-osc"),
    document.getElementById("journey-btn-fork")
  ].filter(Boolean);
  const hintEl = document.getElementById("civic-journey-hint");
  const glossaryBtn = document.getElementById("journey-glossary-link");

  const setExpanded = (open) => {
    bar.hidden = !open;
    if (toggleBtn) toggleBtn.setAttribute("aria-expanded", String(Boolean(open)));
  };

  toggleBtn?.addEventListener("click", () => {
    const nextOpen = bar.hidden;
    setExpanded(nextOpen);
    if (nextOpen) {
      const activePill = buttons.find((b) => b.getAttribute("aria-pressed") === "true") || buttons[0];
      activePill?.focus();
    }
  });

  const applyJourney = (profileId, { navigate = false } = {}) => {
    const valid = profileId === "osc" || profileId === "fork" ? profileId : "cidadao";
    const meta = describeCivicJourney(valid);
    for (const btn of buttons) {
      btn.setAttribute("aria-pressed", btn.dataset.journey === valid ? "true" : "false");
    }
    if (valueEl) valueEl.textContent = meta.label;
    if (hintEl) hintEl.textContent = meta.hint;
    if (glossaryBtn) glossaryBtn.setAttribute("data-glossary-term", meta.glossaryTerm);
    try {
      window.localStorage?.setItem(JOURNEY_STORAGE_KEY, valid);
    } catch {
      // ignore private storage restrictions
    }
    if (navigate && typeof switchTabFn === "function") {
      switchTabFn(meta.tab, meta.subtab ? { subtab: meta.subtab } : undefined);
      if (typeof onSelect === "function") onSelect(valid);
    }
  };

  let saved = "cidadao";
  try {
    const raw = window.localStorage?.getItem(JOURNEY_STORAGE_KEY);
    if (raw === "osc" || raw === "fork" || raw === "cidadao") saved = raw;
  } catch {
    saved = "cidadao";
  }
  applyJourney(saved, { navigate: false });

  for (const btn of buttons) {
    btn.addEventListener("click", () => {
      applyJourney(btn.dataset.journey || "cidadao", { navigate: true });
    });
  }
}
