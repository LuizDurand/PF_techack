# PhishGuard - Ferramenta de Detecção de Phishing

## Sobre o Projeto

PhishGuard é uma ferramenta avançada de detecção de phishing que analisa URLs e páginas web para identificar sinais de ataques de phishing. O projeto foi desenvolvido como parte da prova final da disciplina de TechHack do Insper, implementando a **Opção 3: Ferramenta para detecção de Phishing**.

## Funcionalidades

### Verificação Básica de URLs
- Verificação contra listas de phishing conhecidas (PhishTank, Google Safe Browsing, VirusTotal)
- Detecção de características suspeitas:
  - Presença de números substituindo letras no domínio
  - Uso excessivo de subdomínios
  - Presença de caracteres especiais na URL
- Interface web com indicadores visuais (verde/vermelho)
- Formulário para inserção e análise de URLs

### Análise Heurística Avançada
- **Análise de idade do domínio** via consultas WHOIS
- **Verificação de DNS dinâmico** (no-ip, dyndns, etc.)
- **Análise de certificados SSL**:
  - Verificação de emissor
  - Data de expiração
  - Coincidência entre domínio e certificado
- **Detecção de redirecionamentos suspeitos**
- **Verificação de similaridade com marcas conhecidas** usando distância de Levenshtein
- **Análise de conteúdo**:
  - Detecção de formulários de login
  - Identificação de solicitações de informações sensíveis
  - Análise de scripts JavaScript suspeitos

### Interface Web Interativa
- **Dashboard com visualizações detalhadas**:
  - Gráficos de distribuição de características suspeitas
  - Score de risco de 0 a 100
  - Classificação por níveis (seguro/suspeito/malicioso)
- **Histórico de URLs verificadas** com armazenamento em SQLite
- **Exportação de relatórios** em formato CSV e JSON
- **Explicações detalhadas**:
  - Cada característica analisada possui explicação do risco
  - Tooltips e informações contextuais
  - Recomendações de segurança

## Arquitetura

```
PhishGuard/
├── src/
│   ├── main.py                 # API FastAPI
│   ├── phishing_detector.py    # Orquestrador de análises
│   ├── url_features.py         # Extração de features da URL
│   ├── whois_utils.py          # Consultas WHOIS
│   ├── ssl_utils.py            # Análise de certificados SSL
│   ├── content_analyzer.py     # Análise de conteúdo HTML
│   ├── redirect_checker.py     # Detecção de redirecionamentos
│   ├── reputation.py           # Verificação em listas negras
│   ├── screenshot.py           # Captura de screenshots
│   ├── storage.py              # Banco de dados SQLite
│   ├── model.py                # Score de risco
│   ├── utils/
│   │   ├── dns_checker.py      # Verificação de DNS dinâmico
│   │   └── brand_checker.py    # Similaridade com marcas
│   ├── static/
│   │   ├── app.js              # Frontend JavaScript
│   │   ├── dashboard.js        # Visualizações e gráficos
│   │   └── app.css             # Estilos
│   └── templates/
│       └── index.html          # Interface web
├── requirements.txt
├── Dockerfile
└── README.md
```

## Como Executar

### Pré-requisitos
- Python 3.8+
- Firefox (para screenshots)
- pip

### Instalação

1. Clone o repositório:
```bash
git clone https://github.com/LuizDurand/PF_techack.git
cd PF_techack
```

2. Instale as dependências:
```bash
pip install -r requirements.txt
```

3. Configure as APIs de reputação (**Recomendado para melhor detecção**):
```bash
# Copie o arquivo de exemplo
cp .env.example .env

# Edite o arquivo .env e adicione suas chaves de API
nano .env
```

**APIs disponíveis** (todas gratuitas):
- **PhishTank**: https://www.phishtank.com/api_info.php
- **Google Safe Browsing**: https://console.cloud.google.com/
- **VirusTotal**: https://www.virustotal.com/

**Guia completo**: Veja `API_CONFIGURATION_GUIDE.md` para instruções detalhadas

**Nota**: O sistema funciona sem as APIs, mas a detecção será menos precisa (não verificará listas negras)

4. (Opcional) Configure features em `src/config.py`:
```python
ENABLE_SCREENSHOTS = False  # Desabilitado por padrão para estabilidade
# Outras configurações disponíveis no arquivo
```

5. Execute o servidor:
```bash
uvicorn src.main:app --reload
```

6. Acesse a interface web:
```
http://localhost:8000
```

## Endpoints da API

### `GET /`
Interface web principal

### `GET /analyze?url=<URL>`
Analisa uma URL e retorna score de risco, características e sinais de phishing

**Resposta exemplo:**
```json
{
  "url": "http://exemplo.com",
  "score": 45,
  "label": "suspicious",
  "features": {
    "url_len": 20,
    "has_ip_as_host": false,
    "n_subdomains": 0,
    "numbers_in_domain": 0,
    "sus_chars": 0,
    "dynamic_dns": {"is_dynamic": false},
    "brand_similarity": {"is_similar": false}
  },
  "signals": {
    "whois_age_days": 365,
    "ssl": {"issuer": "Let's Encrypt", "valid": true},
    "html": {"has_login": true, "asks_sensitive": false},
    "redirects": {"n_redirects": 0},
    "reputation": {"listed": false}
  }
}
```

### `GET /history?limit=50`
Retorna histórico de análises

### `GET /export/csv`
Exporta histórico em formato CSV

### `GET /export/json`
Exporta histórico em formato JSON

## Características Analisadas

| Característica | Descrição | Nível de Risco |
|----------------|-----------|----------------|
| IP Direto | URL usa endereço IP em vez de domínio | Alto |
| Múltiplos Subdomínios | Mais de 2 subdomínios | Médio |
| Números no Domínio | Presença de números misturados | Baixo |
| Caracteres Suspeitos | @, %, --, __ na URL | Médio |
| DNS Dinâmico | Uso de serviços como no-ip | Alto |
| Idade do Domínio | Menos de 30 dias | Alto |
| SSL Inválido | Certificado ausente ou inválido | Alto |
| Similaridade com Marcas | Similar a marcas conhecidas | Alto |
| Formulários Sensíveis | Solicita dados pessoais/financeiros | Alto |
| Redirecionamentos | Múltiplos redirecionamentos | Médio |
| Lista Negra | Presente em PhishTank/VirusTotal | Crítico |

## Tecnologias Utilizadas

- **Backend**: Python, FastAPI, Uvicorn
- **Frontend**: HTML, JavaScript, Bootstrap 5, Chart.js
- **Análise**: 
  - python-whois (consultas WHOIS)
  - ssl/cryptography (certificados SSL)
  - BeautifulSoup4 (parsing HTML)
  - Selenium (screenshots)
  - tldextract (análise de domínios)
  - Levenshtein (similaridade de strings)
- **Armazenamento**: SQLite
- **APIs**: PhishTank, Google Safe Browsing, VirusTotal
