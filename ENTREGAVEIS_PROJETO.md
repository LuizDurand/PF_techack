# Entregáveis do Projeto - PhishGuard
## Ferramenta para Detecção de Phishing (Opção 3)

**Data:** Novembro de 2025  
**Disciplina:** Tecnologias Hackers  
**Instituição:** Insper

---

## Entregáveis

### 1. ✅ Código-fonte Completo

Todos os arquivos do projeto estão disponíveis no repositório GitHub.

### 2. ✅ Relatório Técnico

Arquivo `RELATORIO_TECNICO.md` contém documentação técnica completa.

### 3. ✅ Dockerfile

Containerização da aplicação implementada.

---

## Funcionalidades Implementadas

### Verificação de URLs

- Verificação contra listas de phishing (PhishTank, Google Safe Browsing, VirusTotal)
- Detecção de números substituindo letras
- Uso excessivo de subdomínios
- Caracteres especiais na URL
- IP direto como domínio
- TLDs suspeitos

### Análises Heurísticas

1. **WHOIS** - Idade do domínio
2. **DNS Dinâmico** - Detecção de serviços como no-ip
3. **SSL/TLS** - Validação de certificados
4. **Redirecionamentos** - Análise de redirects suspeitos
5. **Marcas** - Similaridade com marcas conhecidas (Levenshtein)
6. **Conteúdo HTML** - Formulários, JavaScript suspeito
7. **Reputação** - Integração com 3 APIs

### Interface Web

- Dashboard interativo
- 3 tipos de gráficos (pizza, linha, barras)
- Histórico com filtros
- Exportação CSV/JSON
- Tooltips explicativos

---

## Tecnologias

- Python 3.10, FastAPI, Uvicorn
- SQLite
- Bootstrap 5, Chart.js
- PhishTank, Google Safe Browsing, VirusTotal APIs

---

## Repositório

https://github.com/LuizDurand/PF_techack
