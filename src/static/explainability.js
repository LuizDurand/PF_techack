/**
 * Explainability component for phishing detection results
 */

function updateExplainability(result) {
    const explanationDiv = document.getElementById('explanation-details');
    if (!explanationDiv) return;

    let html = '<div class="explanation-container">';
    
    // Overall score
    html += `<div class="score-section">
        <h3>Score Final: ${result.score.toFixed(2)}</h3>
        <div class="score-bar">
            <div class="score-fill" style="width: ${result.score}%"></div>
        </div>
    </div>`;

    // Feature explanations
    html += '<div class="features-grid">';
    
    // URL Features
    if (result.features) {
        html += `<div class="feature-card ${result.features.dynamic_dns?.is_dynamic_dns ? 'warning' : 'safe'}">
            <h4>DNS Dinâmico</h4>
            <p>${result.features.dynamic_dns?.is_dynamic_dns ? 
                `Detectado: ${result.features.dynamic_dns.provider}` : 
                'Não detectado'}</p>
        </div>`;

        // Brand similarity
        if (result.features.brand_similarity?.is_typosquatting) {
            html += `<div class="feature-card warning">
                <h4>Similaridade de Marca</h4>
                <p>Similar a: ${result.features.brand_similarity.matched_brand}</p>
                <p>Similaridade: ${(result.features.brand_similarity.highest_similarity * 100).toFixed(1)}%</p>
            </div>`;
        }
    }

    // SSL Info
    if (result.signals?.ssl) {
        html += `<div class="feature-card ${result.signals.ssl.days_left < 30 ? 'warning' : 'safe'}">
            <h4>Certificado SSL</h4>
            <p>Emissor: ${result.signals.ssl.issuer}</p>
            <p>Dias restantes: ${result.signals.ssl.days_left}</p>
        </div>`;
    }

    // WHOIS Age
    if (result.signals?.whois_age_days !== undefined) {
        html += `<div class="feature-card ${result.signals.whois_age_days < 30 ? 'warning' : 'safe'}">
            <h4>Idade do Domínio</h4>
            <p>${result.signals.whois_age_days} dias</p>
        </div>`;
    }

    // Reputation
    if (result.reputation) {
        html += `<div class="feature-card ${result.reputation.listed ? 'danger' : 'safe'}">
            <h4>Reputação</h4>
            <p>${result.reputation.listed ? 'Listado como malicioso' : 'Não listado'}</p>
            ${result.reputation.sources?.length ? 
                `<p>Fontes: ${result.reputation.sources.join(', ')}</p>` : ''}
        </div>`;
    }

    html += '</div></div>';
    
    explanationDiv.innerHTML = html;
}