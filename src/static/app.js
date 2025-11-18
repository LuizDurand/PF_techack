async function analyze(u) {
  try {
    const r = await fetch(`/analyze?url=${encodeURIComponent(u)}`);
    if (!r.ok) {
      const error = await r.json();
      throw new Error(error.detail?.message || 'Erro ao analisar URL');
    }
    return r.json();
  } catch (err) {
    throw new Error(err.message || 'Erro na requisição');
  }
}

async function loadHistory() {
  // Add timestamp to prevent caching
  const timestamp = new Date().getTime();
  const r = await fetch(`/history?limit=10000&_t=${timestamp}`);
  return r.json();
}

function formatDate(isoString) {
  return new Date(isoString).toLocaleString();
}

function getLabelClass(label) {
  return {
    'danger': 'table-danger',
    'malicious': 'table-danger',  // backward compatibility
    'suspicious': 'table-warning',
    'safe': 'table-success'
  }[label] || '';
}

function updateHistoryTable(rows) {
  const tbody = document.querySelector('#hist tbody');
  tbody.innerHTML = '';
  
  rows.forEach(r => {
    const tr = document.createElement('tr');
    tr.className = getLabelClass(r.label);
    
    const cells = [
      formatDate(r.ts),
      r.url,
      r.score,
      r.label
    ];
    
    cells.forEach(content => {
      const td = document.createElement('td');
      td.textContent = content;
      tr.appendChild(td);
    });
    
    tbody.appendChild(tr);
  });
}

function formatRiskDetails(result) {
    const risks = [];
    const features = result.features || {};
    const signals = result.signals || {};

    // Checagem de domínio
    if (features.has_ip_as_host) {
        risks.push({
            level: 'high', 
            message: 'URL usa IP direto em vez de domínio',
            explanation: 'Sites legítimos geralmente usam nomes de domínio registrados (ex: google.com). O uso de endereços IP (ex: 192.168.1.1) é comum em sites de phishing para evitar registro de domínio e dificultar rastreamento.'
        });
    }
    if (features.n_subdomains > 2) {
        risks.push({
            level: 'medium', 
            message: `Múltiplos subdomínios (${features.n_subdomains})`,
            explanation: 'Phishers frequentemente usam muitos subdomínios para tentar imitar URLs legítimas, como "login.seguro.paypal.site-malicioso.com". Sites legítimos raramente usam mais de 2 subdomínios.'
        });
    }
    if (features.numbers_in_domain > 0) {
        risks.push({
            level: 'low', 
            message: 'Domínio contém números',
            explanation: 'A presença de números no domínio pode indicar uma tentativa de imitar domínios legítimos usando substituições (ex: "paypa1.com" em vez de "paypal.com"). No entanto, alguns sites legítimos também usam números.'
        });
    }
    if (features.sus_chars > 0) {
        risks.push({
            level: 'medium', 
            message: 'URL contém caracteres suspeitos',
            explanation: 'Caracteres como @, %, --, __ podem ser usados para confundir usuários ou ocultar o verdadeiro destino do link. Por exemplo, "http://usuario@google.com@site-malicioso.com" leva ao site malicioso, não ao Google.'
        });
    }

    // DNS Dinâmico
    if (features.dynamic_dns && features.dynamic_dns.is_dynamic) {
        risks.push({
            level: 'high',
            message: `DNS Dinâmico detectado (${features.dynamic_dns.provider})`,
            explanation: 'Serviços de DNS dinâmico (no-ip, dyndns, etc.) permitem que qualquer pessoa crie subdomínios gratuitamente, sendo frequentemente usados por atacantes para hospedar sites de phishing temporários.'
        });
    }

    // Similaridade com marcas
    if (features.brand_similarity && features.brand_similarity.is_similar) {
        risks.push({
            level: 'high',
            message: `Similar à marca "${features.brand_similarity.brand}" (${features.brand_similarity.similarity}% similar)`,
            explanation: 'O domínio tem alta similaridade com uma marca conhecida, o que pode indicar uma tentativa de typosquatting ou phishing. Phishers registram domínios similares esperando que usuários cometam erros de digitação.'
        });
    }

    // Checagem de idade do domínio
    const age = signals.whois_age_days;
    if (age !== null && age !== undefined) {
        if (age < 30) {
            risks.push({
                level: 'high', 
                message: `Domínio muito recente (${age} dias)`,
                explanation: 'Domínios criados recentemente são mais suspeitos porque phishers geralmente criam sites temporários que são desativados rapidamente após ataques. Sites legítimos tendem a ter domínios mais antigos.'
            });
        } else if (age < 180) {
            risks.push({
                level: 'medium', 
                message: `Domínio criado há ${age} dias`,
                explanation: 'Domínios com menos de 6 meses de existência merecem atenção especial. Embora alguns sites legítimos sejam novos, muitos sites de phishing também se encaixam nesse perfil.'
            });
        }
    }

    // Checagem SSL
    const ssl = signals.ssl || {};
    if (!ssl.issuer) {
        risks.push({
            level: 'high', 
            message: 'Certificado SSL ausente ou inválido',
            explanation: 'Certificados SSL/TLS garantem que a conexão é criptografada e que o site foi verificado por uma autoridade certificadora. Sites sem SSL válido (sem HTTPS) não devem ser usados para transações ou login.'
        });
    } else if (ssl.days_left !== null && ssl.days_left !== undefined && ssl.days_left < 30) {
        risks.push({
            level: 'medium', 
            message: `Certificado SSL expira em ${ssl.days_left} dias`,
            explanation: 'Certificados SSL próximos do vencimento podem indicar negligência do administrador do site ou, em casos de phishing, certificados temporários que serão abandonados.'
        });
    }

    // Análise de conteúdo
    const html = signals.html || {};
    if (html.has_login && html.asks_sensitive) {
        risks.push({
            level: 'high', 
            message: 'Formulário solicita informações sensíveis',
            explanation: 'O site contém formulários que solicitam informações sensíveis como senhas, números de cartão ou dados pessoais. Verifique cuidadosamente se você está no site correto antes de inserir esses dados.'
        });
    }
    if (html.suspicious_js) {
        risks.push({
            level: 'high', 
            message: 'Scripts JavaScript suspeitos detectados',
            explanation: 'Scripts suspeitos foram detectados no código da página, como obfuscação de código, redirecionamentos automáticos, ou tentativas de coletar dados do navegador sem consentimento.'
        });
    }
    if (html.has_login && !html.asks_sensitive) {
        risks.push({
            level: 'medium',
            message: 'Página contém formulário de login',
            explanation: 'A presença de formulários de login requer atenção extra. Sempre verifique a URL e o certificado SSL antes de inserir credenciais.'
        });
    }

    // Redirecionamentos
    const redirects = signals.redirects || {};
    if (redirects.n_redirects && redirects.n_redirects > 2) {
        risks.push({
            level: 'high', 
            message: `${redirects.n_redirects} redirecionamentos detectados`,
            explanation: 'Múltiplos redirecionamentos podem indicar tentativa de ocultar o destino final ou rastrear usuários. Phishers usam redirecionamentos para dificultar a análise e evitar detecção.'
        });
    } else if (redirects.n_redirects && redirects.n_redirects > 0) {
        risks.push({
            level: 'medium', 
            message: `${redirects.n_redirects} redirecionamento(s) detectado(s)`,
            explanation: 'Redirecionamentos podem ser legítimos, mas também podem ser usados para ocultar URLs maliciosas ou rastrear cliques.'
        });
    }

    // Reputação
    if (signals.reputation && signals.reputation.listed) {
        risks.push({
            level: 'critical', 
            message: 'URL em lista negra de phishing',
            explanation: 'Este domínio foi reportado e confirmado como phishing por bases de dados de segurança como PhishTank, Google Safe Browsing ou VirusTotal. NÃO acesse este site.'
        });
    }

    return risks;
}

function createRiskBadge(level, text) {
    const badge = document.createElement('span');
    badge.className = `badge bg-${level === 'critical' ? 'danger' : 
                                 level === 'high' ? 'danger' : 
                                 level === 'medium' ? 'warning' : 
                                 'info'} me-2`;
    badge.textContent = text;
    return badge;
}

function createFeatureExplanations() {
    return {
        'has_ip_as_host': {
            title: 'IP Direto no URL',
            description: 'Sites legítimos normalmente usam nomes de domínio, não endereços IP.',
            risk: 'high'
        },
        'n_subdomains': {
            title: 'Múltiplos Subdomínios',
            description: 'Phishers frequentemente usam muitos subdomínios para imitar sites legítimos.',
            risk: 'medium'
        },
        'numbers_in_domain': {
            title: 'Números no Domínio',
            description: 'Números misturados com letras podem indicar tentativa de imitar domínios legítimos.',
            risk: 'low'
        },
        'sus_chars': {
            title: 'Caracteres Suspeitos',
            description: 'Caracteres como @, %, -- podem ser usados para confundir usuários.',
            risk: 'medium'
        },
        'dynamic_dns': {
            title: 'DNS Dinâmico',
            description: 'Serviços de DNS dinâmico são frequentemente usados por atacantes.',
            risk: 'high'
        },
        'whois_age_days': {
            title: 'Idade do Domínio',
            description: 'Domínios muito novos são mais suspeitos, pois phishers criam sites temporários.',
            risk: 'high'
        },
        'ssl_invalid': {
            title: 'Certificado SSL Inválido',
            description: 'Sites legítimos possuem certificados SSL válidos e confiáveis.',
            risk: 'high'
        },
        'redirects': {
            title: 'Redirecionamentos',
            description: 'Múltiplos redirecionamentos podem indicar tentativa de ocultar o destino final.',
            risk: 'medium'
        },
        'brand_similarity': {
            title: 'Similaridade com Marcas',
            description: 'Domínio similar a marcas conhecidas pode indicar tentativa de phishing.',
            risk: 'high'
        },
        'has_login': {
            title: 'Formulário de Login',
            description: 'Presença de formulários de login requer atenção especial.',
            risk: 'medium'
        },
        'asks_sensitive': {
            title: 'Solicita Dados Sensíveis',
            description: 'Sites que pedem informações sensíveis devem ser verificados cuidadosamente.',
            risk: 'high'
        }
    };
}

function createFeatureChart(features) {
    const canvas = document.createElement('canvas');
    canvas.id = 'features-chart';
    canvas.style.maxHeight = '300px';
    
    const suspiciousFeatures = [];
    const labels = [];
    const explanations = createFeatureExplanations();
    
    // Mapear features suspeitas
    if (features.has_ip_as_host) {
        suspiciousFeatures.push(1);
        labels.push('IP Direto');
    }
    if (features.n_subdomains > 2) {
        suspiciousFeatures.push(features.n_subdomains);
        labels.push(`${features.n_subdomains} Subdomínios`);
    }
    if (features.numbers_in_domain > 0) {
        suspiciousFeatures.push(features.numbers_in_domain);
        labels.push(`${features.numbers_in_domain} Números`);
    }
    if (features.sus_chars > 0) {
        suspiciousFeatures.push(features.sus_chars);
        labels.push(`${features.sus_chars} Caracteres Suspeitos`);
    }
    if (features.dynamic_dns && features.dynamic_dns.is_dynamic) {
        suspiciousFeatures.push(1);
        labels.push('DNS Dinâmico');
    }
    
    setTimeout(() => {
        new Chart(canvas.getContext('2d'), {
            type: 'bar',
            data: {
                labels: labels,
                datasets: [{
                    label: 'Características Detectadas',
                    data: suspiciousFeatures,
                    backgroundColor: [
                        '#dc3545', '#ffc107', '#17a2b8', '#6c757d', '#fd7e14'
                    ]
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        display: false
                    },
                    title: {
                        display: true,
                        text: 'Distribuição de Características Suspeitas'
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: {
                            stepSize: 1
                        }
                    }
                }
            }
        });
    }, 100);
    
    return canvas;
}

function displayAnalysisResult(result) {
    const container = document.createElement('div');
    container.className = 'analysis-result fade-in';

    // Cabeçalho com URL e score
    const header = document.createElement('div');
    header.className = 'result-header mb-3';
    const url = document.createElement('h4');
    url.textContent = result.url;
    const score = document.createElement('div');
    score.className = 'score-badge ' + (result.score > 40 ? 'score-high' : 
                                      result.score > 20 ? 'score-medium' : 
                                      'score-low');
    score.textContent = `Score de Risco: ${result.score}`;
    header.appendChild(url);
    header.appendChild(score);
    container.appendChild(header);

    // Gráfico de características (Novo para Conceito B)
    if (result.features) {
        const chartContainer = document.createElement('div');
        chartContainer.className = 'mb-4';
        chartContainer.style.height = '300px';
        const chartCanvas = createFeatureChart(result.features);
        chartContainer.appendChild(chartCanvas);
        container.appendChild(chartContainer);
    }

    // Lista de riscos encontrados com explicações (Melhorado para Conceito B)
    const risks = formatRiskDetails(result);
    if (risks.length > 0) {
        const riskList = document.createElement('div');
        riskList.className = 'risk-list mb-4';
        const riskTitle = document.createElement('h5');
        riskTitle.textContent = 'Riscos Detectados:';
        riskList.appendChild(riskTitle);

        const list = document.createElement('ul');
        list.className = 'list-unstyled';
        const explanations = createFeatureExplanations();
        
        risks.forEach(risk => {
            const item = document.createElement('li');
            item.className = 'mb-3 p-2 border-start border-3 ps-3';
            item.style.borderColor = risk.level === 'critical' || risk.level === 'high' ? '#dc3545' :
                                     risk.level === 'medium' ? '#ffc107' : '#17a2b8';
            
            const badge = createRiskBadge(risk.level, risk.level.toUpperCase());
            item.appendChild(badge);
            
            const message = document.createElement('strong');
            message.textContent = risk.message;
            item.appendChild(message);
            
            // Adicionar tooltip com explicação
            const tooltip = document.createElement('div');
            tooltip.className = 'text-muted small mt-1';
            tooltip.innerHTML = '<i class="bi bi-info-circle"></i> Clique para ver mais detalhes';
            item.appendChild(tooltip);
            
            // Adicionar explicação expansível
            item.style.cursor = 'pointer';
            item.onclick = () => {
                const existing = item.querySelector('.explanation');
                if (existing) {
                    existing.remove();
                } else {
                    const explanation = document.createElement('div');
                    explanation.className = 'explanation alert alert-info mt-2 mb-0';
                    explanation.innerHTML = `<small>${risk.explanation || 'Característica suspeita detectada no domínio ou conteúdo da página.'}</small>`;
                    item.appendChild(explanation);
                }
            };
            
            list.appendChild(item);
        });
        riskList.appendChild(list);
        container.appendChild(riskList);
    } else {
        const safe = document.createElement('div');
        safe.className = 'alert alert-success';
        safe.innerHTML = '<strong><i class="bi bi-check-circle"></i> Nenhum risco significativo detectado</strong><br><small>Esta URL passou em todas as verificações de segurança.</small>';
        container.appendChild(safe);
    }

    // Detalhes técnicos colapsáveis
    const details = document.createElement('div');
    details.className = 'technical-details mt-3';
    const detailsButton = document.createElement('button');
    detailsButton.className = 'btn btn-sm btn-outline-secondary';
    detailsButton.innerHTML = '<i class="bi bi-code-slash"></i> Mostrar Detalhes Técnicos';
    const detailsContent = document.createElement('pre');
    detailsContent.className = 'mt-2 d-none bg-dark text-light p-3 rounded';
    detailsContent.textContent = JSON.stringify(result, null, 2);
    detailsButton.onclick = () => {
        detailsContent.classList.toggle('d-none');
        detailsButton.innerHTML = detailsContent.classList.contains('d-none') ? 
            '<i class="bi bi-code-slash"></i> Mostrar Detalhes Técnicos' : 
            '<i class="bi bi-x-circle"></i> Ocultar Detalhes Técnicos';
    };
    details.appendChild(detailsButton);
    details.appendChild(detailsContent);
    container.appendChild(details);

    return container;
}

document.getElementById('f').addEventListener('submit', async (e) => {
    e.preventDefault();
    const form = e.target;
    const button = form.querySelector('button');
    const originalText = button.textContent;
    const loadingSpinner = document.createElement('span');
    loadingSpinner.className = 'loading ms-2';
    
    try {
        button.disabled = true;
        button.textContent = 'Analisando';
        button.appendChild(loadingSpinner);
        
        const u = document.getElementById('u').value.trim();
        const res = await analyze(u);
        
        // Mostra resultado formatado
        const out = document.getElementById('out');
        out.innerHTML = ''; // Limpa conteúdo anterior
        out.appendChild(displayAnalysisResult(res));
        
        // Atualiza dashboard e tabela
        await Promise.all([
            loadDashboardData(),
            updateHistoryTable(await loadHistory())
        ]);
        
        button.classList.remove('btn-primary');
        button.classList.add('btn-success');
        setTimeout(() => {
            button.classList.remove('btn-success');
            button.classList.add('btn-primary');
        }, 2000);
        
    } catch (err) {
        const out = document.getElementById('out');
        out.innerHTML = `
            <div class="alert alert-danger">
                <h5>Erro na análise</h5>
                <p>${err.message}</p>
            </div>
        `;
        
        button.classList.remove('btn-primary');
        button.classList.add('btn-danger');
        setTimeout(() => {
            button.classList.remove('btn-danger');
            button.classList.add('btn-primary');
        }, 2000);
        
    } finally {
        button.disabled = false;
        button.textContent = originalText;
    }
});

document.getElementById('refresh').addEventListener('click', async () => {
  const rows = await loadHistory();
  updateHistoryTable(rows);
});
