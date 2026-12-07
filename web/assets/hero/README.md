# Banco de Imagens Hero por Cidade

Este diretório armazena a camada curada local do **Banco de Imagens Híbrido Soberano** para o painel hero dos 5.571 municípios brasileiros.

## Resolução em 4 camadas (prioridade decrescente)

1. **Curadoria local (`web/assets/hero/cities/` ou `<static_data_dir>/hero/`)** — prioridade máxima, zero rede.
   - Salve a foto otimizada (recomendado: WebP/JPEG até `1280px` ou `960px` de largura, < 300 KB) nomeada pelo código IBGE de 7 dígitos, ex.: `web/assets/hero/cities/2611606.webp` (Recife).
   - Opcionalmente registre crédito, licença e link da fonte em [`manifest.json`](manifest.json) em `cities["2611606"]` (ou em `ufs["PE"]` para padrão estadual estático):
     ```json
     {
       "version": 1,
       "cities": {
         "2611606": {
           "file": "cities/2611606.webp",
           "credit": "Portal da Copa/ME",
           "license": "CC BY 3.0 br",
           "page_url": "https://commons.wikimedia.org/wiki/File:Recife_-_In%C3%ADcio_da_Avenida_Boa_Viagem.jpg",
           "width": 960,
           "height": 640
         }
       },
       "ufs": {}
     }
     ```
2. **Cache persistente do servidor (`<dir_do_db>/hero-cache/`)** — reutilizado por 30 dias entre acessos de qualquer cidadão.
3. **Descoberta soberana em backend (`/api/territories/{id}/hero-image`)** — consulta Wikidata (`P1585`, `P18`, `P373`, `P625`), Wikipedia PT (`pageimages` e `images`) e Wikimedia Commons (categoria `P373` e `geosearch` na sede) via proxy no servidor Capiba, validando formato (`JPEG`/`PNG`/`WebP`), filtrando brasões/bandeiras/mapas/ícones e mantendo CSP `img-src 'self' data:;` sem expor o navegador a terceiros.
4. **Paisagem vetorial exclusiva por cidade (sem reutilizar foto de outra cidade/capital)** — cidades sem foto livre no Wikimedia exibem arte exclusiva do bioma real + contorno geográfico oficial IBGE da própria cidade, com opção de contribuir foto livre no Wikimedia Commons.
