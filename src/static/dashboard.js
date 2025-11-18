// Variáveis globais para os gráficos
let statsChart = null;
let timelineChart = null;

// Função para animar contadores
function animateCounter(elementId, targetValue) {
    const element = document.getElementById(elementId);
    const startValue = parseInt(element.textContent.replace(/[^0-9]/g, '')) || 0;
    const duration = 1000; // Duração da animação em ms
    const steps = 60;
    const increment = (targetValue - startValue) / steps;
    let currentStep = 0;

    const animation = setInterval(() => {
        currentStep++;
        const currentValue = Math.round(startValue + (increment * currentStep));
        element.textContent = currentValue;

        if (currentStep >= steps) {
            element.textContent = targetValue;
            clearInterval(animation);
        }
    }, duration / steps);
}

async function loadDashboardData() {
    const history = await loadHistory();
    
    // Estatísticas gerais
    const totalScans = history.length;
    const danger = history.filter(r => r.label === 'danger').length;
    const suspicious = history.filter(r => r.label === 'suspicious').length;
    const safe = history.filter(r => r.label === 'safe').length;
    
    // Atualiza contadores com animação
    animateCounter('total-scans', totalScans);
    animateCounter('malicious-count', danger);
    animateCounter('suspicious-count', suspicious);
    animateCounter('safe-count', safe);
    
    // Atualiza ou cria gráfico de distribuição
    const statsCtx = document.getElementById('stats').getContext('2d');
    if (statsChart) {
        statsChart.destroy();
    }
    statsChart = new Chart(statsCtx, {
        type: 'doughnut',
        data: {
            labels: ['Perigoso', 'Suspeito', 'Seguro'],
            datasets: [{
                data: [danger, suspicious, safe],
                backgroundColor: ['#dc3545', '#ffc107', '#28a745'],
                borderWidth: 2,
                borderColor: '#1e293b'
            }]
        },
        options: {
            responsive: true,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        font: {
                            size: 12
                        }
                    }
                },
                title: {
                    display: true,
                    text: 'Distribuição de Análises',
                    font: {
                        size: 16,
                        weight: 'bold'
                    }
                }
            }
        }
    });

    // Atualiza ou cria timeline
    const timelineCtx = document.getElementById('timeline').getContext('2d');
    const timeData = history.slice(-50).map(h => ({
        x: new Date(h.ts),
        y: h.score
    }));

    if (timelineChart) {
        timelineChart.destroy();
    }
    timelineChart = new Chart(timelineCtx, {
        type: 'line',
        data: {
            datasets: [{
                label: 'Score de Risco',
                data: timeData,
                borderColor: '#3b82f6',
                borderWidth: 2,
                fill: true,
                backgroundColor: 'rgba(59, 130, 246, 0.1)',
                tension: 0.4
            }]
        },
        options: {
            responsive: true,
            interaction: {
                intersect: false,
                mode: 'index'
            },
            plugins: {
                legend: {
                    display: true
                }
            },
            scales: {
                x: {
                    type: 'time',
                    time: {
                        unit: 'minute',
                        displayFormats: {
                            minute: 'HH:mm'
                        }
                    },
                    grid: {
                        color: 'rgba(0, 0, 0, 0.1)'
                    },
                    ticks: {
                        color: '#1e293b'
                    }
                },
                y: {
                    beginAtZero: true,
                    max: 100,
                    grid: {
                        color: 'rgba(0, 0, 0, 0.1)'
                    },
                    ticks: {
                        color: '#1e293b'
                    }
                }
            }
        }
    });
}



// Função de busca e filtros
function filterResults() {
  const searchTerm = document.getElementById('search').value.toLowerCase();
  const riskLevel = document.getElementById('risk-filter').value;
  const rows = document.querySelectorAll('#hist tr:not(:first-child)');
  
  rows.forEach(row => {
    const url = row.cells[1].textContent.toLowerCase();
    const label = row.cells[3].textContent.toLowerCase();
    const matchesSearch = url.includes(searchTerm);
    const matchesRisk = riskLevel === 'all' || label === riskLevel;
    
    row.style.display = matchesSearch && matchesRisk ? '' : 'none';
  });
}

// Inicialização
document.addEventListener('DOMContentLoaded', () => {
  loadDashboardData();
  
  // Event listeners para filtros
  document.getElementById('search').addEventListener('input', filterResults);
  document.getElementById('risk-filter').addEventListener('change', filterResults);
  
  // Atualização automática
  setInterval(loadDashboardData, 30000);
});