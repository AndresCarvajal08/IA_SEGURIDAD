/* ─────────────────────────────────────────────
   AI SEC — Frontend JavaScript
   Conecta con la API Flask y maneja toda la UI
──────────────────────────────────────────────── */

// ── NAVEGACIÓN POR TABS ──────────────────────
document.querySelectorAll('.nav-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        const tab = btn.dataset.tab;
        document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById('tab-' + tab).classList.add('active');
    });
});

// ── STATS DEL DASHBOARD ──────────────────────
async function loadGlobalStats() {
    try {
        const res = await fetch('/api/stats');
        const data = await res.json();
        document.getElementById('stat-acc').textContent = data.model_accuracy + '%';
        document.getElementById('stat-pkts').textContent = data.total_packets_today.toLocaleString();
        document.getElementById('stat-atk').textContent = data.attacks_blocked_today.toLocaleString();
        document.getElementById('stat-db').textContent = (data.malware_samples_db / 1e6).toFixed(1) + 'M';
    } catch (e) {
        console.error('Error cargando stats:', e);
    }
}
loadGlobalStats();

// ════════════════════════════════════════════════
//  MÓDULO 1: DETECCIÓN DE INTRUSIONES (IDS)
// ════════════════════════════════════════════════

let idsRunning = false;
let idsInterval = null;
let totalPackets = 0;
let totalNormal = 0;
let totalAttacks = 0;
const attackCounts = { DoS: 0, Probe: 0, R2L: 0, U2R: 0 };

const btnStart = document.getElementById('btn-start-ids');
const btnReset = document.getElementById('btn-reset-ids');
const trafficLog = document.getElementById('traffic-log');

btnStart.addEventListener('click', toggleIDS);
btnReset.addEventListener('click', resetIDS);

function toggleIDS() {
    if (idsRunning) {
        clearInterval(idsInterval);
        idsRunning = false;
        btnStart.textContent = '▶ Continuar';
        btnStart.style.background = '';
    } else {
        idsRunning = true;
        btnStart.textContent = '⏸ Pausar';
        btnStart.style.background = '#ef4444';
        idsInterval = setInterval(fetchPacket, 700);
    }
}

function resetIDS() {
    if (idsRunning) { clearInterval(idsInterval); idsRunning = false; }
    totalPackets = 0; totalNormal = 0; totalAttacks = 0;
    Object.keys(attackCounts).forEach(k => attackCounts[k] = 0);
    btnStart.textContent = '▶ Iniciar';
    btnStart.style.background = '';
    trafficLog.innerHTML = '<div class="log-placeholder">Presiona "Iniciar" para comenzar la simulación...</div>';
    updateIDSCounters();
    updateAttackBars();
    document.getElementById('last-packet-detail').innerHTML = '<p class="no-data">Sin datos aún</p>';
}

async function fetchPacket() {
    try {
        const res = await fetch('/api/ids/packet');
        const pkt = await res.json();
        totalPackets++;

        if (pkt.type === 'normal') {
            totalNormal++;
            appendLogLine(pkt, false);
        } else {
            totalAttacks++;
            attackCounts[pkt.attack_type] = (attackCounts[pkt.attack_type] || 0) + 1;
            appendLogLine(pkt, true);
            updateLastPacket(pkt);
        }

        updateIDSCounters();
        updateAttackBars();
    } catch (e) {
        console.error('Error fetching packet:', e);
    }
}

function appendLogLine(pkt, isAttack) {
    // Eliminar placeholder
    const placeholder = trafficLog.querySelector('.log-placeholder');
    if (placeholder) placeholder.remove();

    const line = document.createElement('div');
    line.className = 'log-line';

    if (isAttack) {
        line.innerHTML = `
      <span class="log-time">${pkt.timestamp}</span>
      <span class="log-type-atk">[ATAQUE]</span>
      <span class="log-ip">${pkt.src_ip}</span>
      <span class="log-port">:${pkt.port}</span>
      <span class="log-details">${pkt.attack_type} — ${pkt.description || ''}</span>
      <span class="log-confidence">${pkt.confidence}%</span>`;
    } else {
        line.innerHTML = `
      <span class="log-time">${pkt.timestamp}</span>
      <span class="log-type-ok">[OK]    </span>
      <span class="log-ip">${pkt.src_ip}</span>
      <span class="log-port">:${pkt.port}</span>
      <span class="log-details">${pkt.protocol} — ${pkt.bytes} bytes</span>
      <span class="log-confidence" style="color:var(--green)">${pkt.confidence}%</span>`;
    }

    trafficLog.insertBefore(line, trafficLog.firstChild);

    // Mantener máximo 50 líneas
    while (trafficLog.children.length > 50) {
        trafficLog.removeChild(trafficLog.lastChild);
    }
}

function updateIDSCounters() {
    document.getElementById('pkt-counter').textContent = totalPackets.toLocaleString() + ' paquetes';
    document.getElementById('count-normal').textContent = totalNormal;
    document.getElementById('count-attack').textContent = totalAttacks;
    const rate = totalPackets > 0 ? ((totalAttacks / totalPackets) * 100).toFixed(1) : '0.0';
    document.getElementById('attack-rate').textContent = rate + '%';
}

function updateAttackBars() {
    const maxVal = Math.max(...Object.values(attackCounts), 1);
    const types = { DoS: 'dos', Probe: 'probe', R2L: 'r2l', U2R: 'u2r' };
    Object.entries(types).forEach(([type, id]) => {
        const count = attackCounts[type] || 0;
        const pct = (count / maxVal * 100).toFixed(1);
        document.getElementById('bar-' + id).style.width = pct + '%';
        document.getElementById('num-' + id).textContent = count;
    });
}

function updateLastPacket(pkt) {
    const container = document.getElementById('last-packet-detail');
    const rows = [
        ['Tipo', `<span class="detail-val red">${pkt.attack_type}</span>`],
        ['IP origen', `<span class="detail-val">${pkt.src_ip}</span>`],
        ['Puerto destino', `<span class="detail-val">:${pkt.port}</span>`],
        ['Protocolo', `<span class="detail-val">${pkt.protocol}</span>`],
        ['Confianza', `<span class="detail-val" style="color:var(--yellow)">${pkt.confidence}%</span>`],
        ['Bytes', `<span class="detail-val">${pkt.bytes}</span>`],
    ];
    container.innerHTML = rows.map(([k, v]) =>
        `<div class="detail-row"><span class="detail-key">${k}</span>${v}</div>`
    ).join('');
}


// ════════════════════════════════════════════════
//  MÓDULO 2: ANÁLISIS DE MALWARE
// ════════════════════════════════════════════════

document.querySelectorAll('.sample-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        document.querySelectorAll('.sample-btn').forEach(b => b.classList.remove('selected'));
        btn.classList.add('selected');
        analyzeSample(btn.dataset.sample);
    });
});

async function analyzeSample(sampleId) {
    try {
        const res = await fetch('/api/malware/' + sampleId);
        const data = await res.json();

        document.getElementById('malware-placeholder').style.display = 'none';
        const resultPanel = document.getElementById('result-panel');
        resultPanel.style.display = 'block';
        const pePanel = document.getElementById('pe-panel');
        pePanel.style.display = 'block';

        // Header
        document.getElementById('result-filename').textContent = data.filename;
        document.getElementById('result-family').textContent = 'Familia: ' + data.family;

        const badge = document.getElementById('verdict-badge');
        badge.textContent = data.verdict;
        badge.className = 'verdict-badge ' + data.risk;

        // Probabilidad
        const pct = Math.round(data.malicious_prob * 100);
        document.getElementById('prob-pct').textContent = pct + '%';
        const bar = document.getElementById('prob-bar');
        const barColor = pct > 70 ? 'var(--red)' : pct > 40 ? 'var(--orange)' : 'var(--green)';
        bar.style.background = barColor;
        setTimeout(() => { bar.style.width = pct + '%'; }, 50);

        // PE Features
        const pe = data.pe_features;
        document.getElementById('pe-features').innerHTML = `
      <div class="pe-item"><span class="pe-key">Secciones</span><span class="pe-val">${pe.sections}</span></div>
      <div class="pe-item"><span class="pe-key">Imports</span><span class="pe-val">${pe.imports}</span></div>
      <div class="pe-item"><span class="pe-key">Tamaño</span><span class="pe-val">${pe.file_size_kb} KB</span></div>
      <div class="pe-item"><span class="pe-key">Entropía</span><span class="pe-val ${pe.entropy > 7 ? 'danger' : ''}">${pe.entropy}</span></div>
      <div class="pe-item"><span class="pe-key">Compilado</span><span class="pe-val">${pe.compile_timestamp.split(' ')[0]}</span></div>
      <div class="pe-item"><span class="pe-key">Firma digital</span><span class="pe-val ${pe.has_digital_signature ? 'success' : 'danger'}">${pe.has_digital_signature ? '✓ Válida' : '✗ Ninguna'}</span></div>`;

        // Features del modelo
        const featureList = document.getElementById('feature-list');
        featureList.innerHTML = data.suspicious_features.map(f => {
            const w = Math.round(f.weight * 100);
            const color = w > 70 ? 'var(--red)' : w > 40 ? 'var(--orange)' : 'var(--green)';
            return `
        <div class="feature-item">
          <div class="feature-top">
            <span class="feature-name">${f.name}</span>
            <div style="display:flex;gap:8px;align-items:center">
              <span class="feature-cat">${f.category}</span>
              <span class="feature-score" style="color:${color}">${w}%</span>
            </div>
          </div>
          <div class="feature-bar-wrap">
            <div class="feature-bar-fill" style="width:${w}%;background:${color};"></div>
          </div>
        </div>`;
        }).join('');

        // MITRE ATT&CK
        const mitreList = document.getElementById('mitre-list');
        if (data.mitre_techniques.length > 0) {
            mitreList.innerHTML = data.mitre_techniques.map(t =>
                `<span class="mitre-tag">${t}</span>`
            ).join('');
        } else {
            mitreList.innerHTML = '<span class="yara-clean">Sin técnicas maliciosas detectadas</span>';
        }

        // YARA
        const yaraList = document.getElementById('yara-list');
        if (data.yara_matches[0] === 'No matches found') {
            yaraList.innerHTML = '<span class="yara-clean">Sin matches en base de datos</span>';
        } else {
            yaraList.innerHTML = data.yara_matches.map(y =>
                `<span class="yara-tag">${y}</span>`
            ).join('');
        }

    } catch (e) {
        console.error('Error analizando muestra:', e);
    }
}


// ════════════════════════════════════════════════
//  MÓDULO 3: IA ADVERSARIAL
// ════════════════════════════════════════════════

let currentTech = 'fgsm';
let adversarialTimeout = null;

document.querySelectorAll('.tech-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        document.querySelectorAll('.tech-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        currentTech = btn.dataset.tech;
        triggerAdversarialUpdate();
    });
});

document.getElementById('eps-slider').addEventListener('input', function () {
    const eps = (this.value / 100).toFixed(2);
    document.getElementById('eps-display').textContent = eps;
    triggerAdversarialUpdate();
});

function triggerAdversarialUpdate() {
    clearTimeout(adversarialTimeout);
    adversarialTimeout = setTimeout(fetchAdversarial, 200);
}

async function fetchAdversarial() {
    const eps = (document.getElementById('eps-slider').value / 100).toFixed(3);
    try {
        const res = await fetch(`/api/adversarial?epsilon=${eps}&technique=${currentTech}`);
        const data = await res.json();

        document.getElementById('attacked-acc').textContent = data.attacked_accuracy + '%';
        document.getElementById('fn-rate').textContent = data.false_negative_rate + '%';
        document.getElementById('robust-acc').textContent = data.robust_accuracy + '%';

        // Color dinámico
        const atkEl = document.getElementById('attacked-acc');
        if (data.attacked_accuracy < 50) atkEl.className = 'big-metric red';
        else if (data.attacked_accuracy < 80) atkEl.style.color = 'var(--orange)';
        else atkEl.className = 'big-metric green';

        // Barra de defensa
        document.getElementById('defense-bar').style.width = data.robust_accuracy + '%';

        // Perturbaciones
        document.getElementById('linf-val').textContent = data.perturbation_linf.toFixed(3);
        document.getElementById('l2-val').textContent = data.perturbation_l2.toFixed(3);

        // Descripción técnica
        document.getElementById('tech-desc').textContent = data.description || 'Mueve el slider para simular';

        // Defensas efectivas
        const defList = document.getElementById('defense-list');
        defList.innerHTML = data.effective_defenses.map(d =>
            `<span class="defense-tag">&#10003; ${d}</span>`
        ).join('');

    } catch (e) {
        console.error('Error en adversarial:', e);
    }
}

// Inicializar con epsilon=0
fetchAdversarial();