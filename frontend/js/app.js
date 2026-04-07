const API_URL = 'http://localhost:8001';

let liveStreamInterval = null;
let isStreamPaused = false;
let maxLogId = 0;

document.addEventListener('DOMContentLoaded', () => {
    // Navigation Logic
    const navItems = document.querySelectorAll('.nav-item');
    const views = document.querySelectorAll('.view');

    navItems.forEach(item => {
        item.addEventListener('click', (e) => {
            e.preventDefault();
            const targetId = item.getAttribute('data-target');

            // Switch active nav
            navItems.forEach(nav => nav.classList.remove('active'));
            item.classList.add('active');

            // Switch view
            views.forEach(view => {
                view.classList.add('hidden');
                view.classList.remove('active');
                if (view.id === targetId) {
                    view.classList.remove('hidden');
                    view.classList.add('active');
                }
            });

            // Load data if needed
            if (targetId === 'dashboard') refreshStats();
            if (targetId === 'alerts') loadAlerts();
            if (targetId === 'live-logs') {
                startLiveStream();
            } else {
                stopLiveStream();
            }
        });
    });

    // File Upload Logic
    const dropZone = document.getElementById('drop-zone');
    const fileInput = document.getElementById('file-input');

    dropZone.addEventListener('click', () => fileInput.click());

    dropZone.addEventListener('dragover', (e) => {
        e.preventDefault();
        dropZone.classList.add('dragover');
    });

    dropZone.addEventListener('dragleave', () => {
        dropZone.classList.remove('dragover');
    });

    dropZone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
        if (e.dataTransfer.files.length) {
            handleUpload(e.dataTransfer.files[0]);
        }
    });

    fileInput.addEventListener('change', () => {
        if (fileInput.files.length) {
            handleUpload(fileInput.files[0]);
        }
    });

    // Initial Load
    refreshStats();

    // Auto-refresh stats every 30 seconds
    setInterval(refreshStats, 30000);
});

async function handleUpload(file) {
    const statusDiv = document.getElementById('upload-status');
    const sourceType = document.getElementById('log-source-type').value;

    statusDiv.textContent = `Uploading ${file.name} as ${sourceType} logs...`;
    statusDiv.className = 'status-message info';

    const formData = new FormData();
    formData.append('file', file);

    try {
        // Determine endpoint based on source type
        let endpoint = `${API_URL}/logs/upload`;
        if (sourceType !== 'generic') {
            endpoint = `${API_URL}/logs/upload/${sourceType}`;
        }

        const response = await fetch(endpoint, {
            method: 'POST',
            body: formData
        });

        if (!response.ok) {
            let errorMsg = 'Upload failed';
            try {
                const errData = await response.json();
                if (errData.detail) errorMsg = errData.detail;
            } catch (e) {
                // Ignore json parse error
            }
            throw new Error(errorMsg);
        }

        const result = await response.json();
        statusDiv.textContent = `Success! Processed ${result.total_logs} ${sourceType} logs. Generated ${result.alerts_generated} alerts.`;
        statusDiv.className = 'status-message success';

        // Refresh data
        refreshStats();

    } catch (error) {
        statusDiv.textContent = `Error: ${error.message}`;
        statusDiv.className = 'status-message error';
    }
}

async function refreshStats() {
    try {
        const response = await fetch(`${API_URL}/alerts/stats`);
        const data = await response.json();

        document.getElementById('total-logs').textContent = data.total_logs;
        document.getElementById('total-alerts').textContent = data.total_alerts;
        document.getElementById('high-sev').textContent = data.severity_breakdown.High;

        // Load recent alerts for dashboard
        loadDashboardAlerts();
    } catch (e) {
        console.error("Failed to fetch stats", e);
    }
}

async function loadDashboardAlerts() {
    try {
        const response = await fetch(`${API_URL}/alerts/?limit=5`);
        const alerts = await response.json();
        const list = document.getElementById('recent-alerts-list');
        list.innerHTML = alerts.map(alert => `
            <li class="alert-item ${alert.severity.toLowerCase()}">
                <span class="alert-time">${new Date(alert.timestamp).toLocaleTimeString()}</span>
                <strong>${alert.rule_name}</strong>
                <span class="badge ${alert.severity.toLowerCase()}">${alert.severity}</span>
            </li>
        `).join('');
    } catch (e) {
        console.error(e);
    }
}

async function performSearch() {
    const query = document.getElementById('search-input').value;
    const tbody = document.getElementById('search-results');
    tbody.innerHTML = '<tr><td colspan="8">Loading...</td></tr>';

    try {
        let url = `${API_URL}/logs/`;
        if (query) {
            url = `${API_URL}/logs/search?q=${encodeURIComponent(query)}`;
        }

        const response = await fetch(url);
        const logs = await response.json();

        if (logs.length === 0) {
            tbody.innerHTML = '<tr><td colspan="8">No logs found.</td></tr>';
            return;
        }

        tbody.innerHTML = logs.map(log => renderLogTableRow(log)).join('');
    } catch (e) {
        tbody.innerHTML = '<tr><td colspan="8">Search failed.</td></tr>';
    }
}

async function filterBySource() {
    const sourceType = document.getElementById('source-filter').value;
    const tbody = document.getElementById('search-results');
    tbody.innerHTML = '<tr><td colspan="8">Loading...</td></tr>';

    try {
        let url = `${API_URL}/logs/`;
        if (sourceType !== 'all') {
            url = `${API_URL}/logs/by-source/${sourceType}`;
        }

        const response = await fetch(url);
        const logs = await response.json();

        if (logs.length === 0) {
            tbody.innerHTML = '<tr><td colspan="8">No logs found for this source type.</td></tr>';
            return;
        }

        tbody.innerHTML = logs.map(log => renderLogTableRow(log)).join('');
    } catch (e) {
        tbody.innerHTML = '<tr><td colspan="8">Filter failed.</td></tr>';
    }
}

// Helper: Render a clean table row
function renderLogTableRow(log) {
    const time = formatTimestamp(log.timestamp);
    const source = formatLogSource(log.source_type);
    const user = formatUser(log.user);
    const severityClass = (log.severity || 'info').toLowerCase();

    // Process details only if they exist
    let pidTid = '-';
    if (log.pid && log.pid !== 'Unknown') {
        pidTid = `P:${log.pid}`;
        if (log.tid && log.tid !== 'Unknown') pidTid += ` T:${log.tid}`;
    }

    // Truncate overly long messages for the table view
    let shortMsg = log.message || '';
    // if (shortMsg.length > 200) shortMsg = shortMsg.substring(0, 200) + '...';

    const jsonStr = encodeURIComponent(JSON.stringify(log));

    return `
        <tr>
            <td class="col-time">${time}</td>
            <td class="col-level"><span class="badge ${severityClass}">${log.severity || 'INFO'}</span></td>
            <td class="col-source">
                <div class="source-wrapper" title="${log.source_type}">
                    ${source}
                </div>
            </td>
            <td class="col-user">${user}</td>
            <td class="col-meta"><small>${pidTid}</small></td>
            <td class="col-msg" title="${log.message}">${shortMsg}</td>
            <td class="col-act">
                <button class="btn-icon" onclick="showLogDetails('${jsonStr}')">
                    <i class="fas fa-info-circle"></i>
                </button>
            </td>
        </tr>
    `;
}

// Helper: Clean up long Windows source names
function formatLogSource(source) {
    if (!source) return 'Unknown';
    let clean = source.replace('Microsoft-Windows-', '');
    clean = clean.replace('/Operational', '');
    clean = clean.replace('/Admin', '');
    return clean;
}

// Helper: Format User (handle SIDs)
function formatUser(user) {
    if (!user || user === 'Unknown') return '-';
    if (user === 'S-1-5-18') return 'SYSTEM';
    if (user === 'S-1-5-19') return 'LOCAL SERVICE';
    if (user === 'S-1-5-20') return 'NETWORK SERVICE';
    return user;
}

// Helper: Format Date to DD-MM-YYYY HH:mm:ss
function formatTimestamp(isoString) {
    if (!isoString) return '-';
    const date = new Date(isoString);
    const day = String(date.getDate()).padStart(2, '0');
    const month = String(date.getMonth() + 1).padStart(2, '0');
    const year = date.getFullYear();
    const hours = String(date.getHours()).padStart(2, '0');
    const minutes = String(date.getMinutes()).padStart(2, '0');
    const seconds = String(date.getSeconds()).padStart(2, '0');
    return `${day}-${month}-${year} ${hours}:${minutes}:${seconds}`;
}

async function loadAlerts() {
    const tbody = document.getElementById('all-alerts-list');
    tbody.innerHTML = '<tr><td colspan="4">Loading...</td></tr>';

    try {
        const response = await fetch(`${API_URL}/alerts/`);
        const alerts = await response.json();

        tbody.innerHTML = alerts.map(alert => `
            <tr>
                <td>${formatTimestamp(alert.timestamp)}</td>
                <td>${alert.rule_name}</td>
                <td>${alert.mitre_tactic || '-'}</td>
                <td><span class="badge ${alert.severity}">${alert.severity}</span></td>
                <td>${alert.description}</td>
            </tr>
        `).join('');
    } catch (e) {
        tbody.innerHTML = '<tr><td colspan="4">Failed to load alerts.</td></tr>';
    }
}

// Live Stream Logic with WebSocket
let liveSocket = null;
let liveFilters = {
    severity: 'all',
    source: 'all'
};

function startLiveStream() {
    if (liveSocket || isStreamPaused) return;

    // Connect to WebSocket
    // Use window.location.host to match the current access point (localhost or IP)
    const wsHost = window.location.host || '127.0.0.1:8001';
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    liveSocket = new WebSocket(`${protocol}//${wsHost}/ws/logs`);

    liveSocket.onopen = () => {
        console.log("🟢 Connected to Live Stream");
        const streamContainer = document.getElementById('live-log-stream');

        // Update Filter Header to show status
        const filterGroup = document.querySelector('.filter-group');
        let statusBadge = document.getElementById('ws-status-badge');
        if (!statusBadge) {
            statusBadge = document.createElement('span');
            statusBadge.id = 'ws-status-badge';
            statusBadge.className = 'badge info';
            statusBadge.style.marginLeft = '10px';
            filterGroup.appendChild(statusBadge);
        }
        statusBadge.textContent = '● Live';
        statusBadge.style.color = '#00d09c';
        statusBadge.style.background = '#e6fffa';

        // Remove placeholder if it exists
        const placeholder = streamContainer.querySelector('.log-entry-placeholder');
        if (placeholder) {
            placeholder.textContent = "Stream connected! Listening for events...";
            placeholder.style.color = "#00d09c";
        }
    };

    liveSocket.onmessage = (event) => {
        if (isStreamPaused) return;

        const msg = JSON.parse(event.data);
        if (msg.type === 'log') {
            addLiveLogEntry(msg.data);
        }
    };

    liveSocket.onclose = (event) => {
        console.log("🔴 Stream Disconnected", event);

        // Update Status Badge
        const statusBadge = document.getElementById('ws-status-badge');
        if (statusBadge) {
            statusBadge.textContent = '● Disconnected';
            statusBadge.style.color = '#ef4444';
            statusBadge.style.background = '#fef2f2';
        }

        const streamContainer = document.getElementById('live-log-stream');
        const placeholder = streamContainer.querySelector('.log-entry-placeholder');
        if (placeholder) {
            placeholder.textContent = "Connection lost. Reconnecting...";
            placeholder.style.color = "#ef4444";
        }
        liveSocket = null;
        // Auto-reconnect after 3s
        setTimeout(startLiveStream, 3000);
    };

    liveSocket.onerror = (error) => {
        console.error("WebSocket Error:", error);
    };
}

function stopLiveStream() {
    if (liveSocket) {
        liveSocket.close();
        liveSocket = null;
    }
}

function toggleLiveStream() {
    isStreamPaused = !isStreamPaused;
    const btn = document.getElementById('toggle-stream');
    if (isStreamPaused) {
        btn.innerHTML = '<span class="icon"><i class="fas fa-play"></i></span> Resume';
        btn.classList.replace('btn-primary', 'btn-secondary');
        // We don't close the socket, just ignore messages, 
        // OR we close to save bandwidth. Let's close.
        stopLiveStream();
    } else {
        btn.innerHTML = '<span class="icon"><i class="fas fa-pause"></i></span> Pause';
        btn.classList.replace('btn-secondary', 'btn-primary');
        startLiveStream();
    }
}

function clearLiveLogs() {
    const container = document.getElementById('live-log-stream');
    container.innerHTML = '<div class="log-entry-placeholder">Waiting for real-time telemetry...</div>';
}

function addLiveLogEntry(log) {
    const streamContainer = document.getElementById('live-log-stream');
    const placeholder = streamContainer.querySelector('.log-entry-placeholder');
    if (placeholder) placeholder.remove();

    const div = document.createElement('div');
    div.className = `log-stream-entry ${log.severity}`;
    div.dataset.severity = log.severity || 'INFO';
    div.dataset.source = log.source_type || 'generic';

    // Apply current filters immediately
    if (!shouldShowLog(div.dataset.severity, div.dataset.source)) {
        div.style.display = 'none';
    }

    const source = formatLogSource(log.source_type);
    const time = formatTimestamp(log.timestamp).split(' ')[1]; // Just time for live view

    // Prepare JSON for details
    const jsonStr = encodeURIComponent(JSON.stringify(log));

    div.innerHTML = `
        <span class="col-ts">${time}</span>
        <span class="col-sev"><span class="badge ${log.severity?.toLowerCase() || 'info'}">${log.severity || 'INFO'}</span></span>
        <span class="col-src" title="${log.source_type}">${source}</span>
        <span class="col-msg" title="${log.message}">${log.message}</span>
        <span class="col-act">
            <button class="btn-icon" onclick="showLogDetails('${jsonStr}')">
                <i class="fas fa-info-circle"></i>
            </button>
        </span>
     `;

    streamContainer.prepend(div);

    // Limit buffer
    while (streamContainer.children.length > 100) {
        streamContainer.removeChild(streamContainer.lastChild);
    }
}

function applyLiveFilters() {
    liveFilters.severity = document.getElementById('live-severity-filter').value;
    liveFilters.source = document.getElementById('live-source-filter').value;

    const entries = document.querySelectorAll('.log-stream-entry');
    entries.forEach(entry => {
        if (shouldShowLog(entry.dataset.severity, entry.dataset.source)) {
            entry.style.display = 'flex';
        } else {
            entry.style.display = 'none';
        }
    });
}

function shouldShowLog(severity, source) {
    if (liveFilters.severity !== 'all' && severity !== liveFilters.severity) return false;
    if (liveFilters.source !== 'all' && source !== liveFilters.source) return false;
    return true;
}

// Modal Logic
function showLogDetails(jsonStr) {
    const log = JSON.parse(decodeURIComponent(jsonStr));
    const modal = document.getElementById('log-details-modal');
    const container = document.getElementById('log-details-json');

    const formattedTime = formatTimestamp(log.timestamp);
    const eventId = log.event_id || (log.normalized_data && log.normalized_data.event_id) || '-';
    const severity = log.severity || 'INFO';
    const source = formatLogSource(log.source_type);
    const user = formatUser(log.user);
    const contextualData = log.normalized_data || {};

    container.innerHTML = `
        <div class="log-detail-grid">
            <div class="detail-row">
                <span class="detail-label">Timestamp:</span>
                <span class="detail-value">${formattedTime}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">Event ID/Type:</span>
                <span class="detail-value">${eventId}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">Severity Level:</span>
                <span class="detail-value"><span class="badge ${severity.toLowerCase()}">${severity}</span></span>
            </div>
            <div class="detail-row">
                <span class="detail-label">Event Source:</span>
                <span class="detail-value">${source}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">User Information:</span>
                <span class="detail-value">${user}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">Description/Message:</span>
                <span class="detail-value message-box">${log.message || '-'}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">Contextual Data:</span>
                <span class="detail-value"><pre class="context-data">${JSON.stringify(contextualData, null, 2)}</pre></span>
            </div>
        </div>
    `;

    modal.classList.remove('hidden');
    modal.classList.add('flex');
}

function closeLogDetails() {
    const modal = document.getElementById('log-details-modal');
    modal.classList.add('hidden');
    modal.classList.remove('flex');
}

/* Original purgeDatabase function remains relevant */
async function purgeDatabase() {
    if (!confirm("Are you sure you want to DELETE ALL logs and alerts from the database? This cannot be undone.")) {
        return;
    }

    try {
        const response = await fetch(`${API_URL}/logs/purge`, {
            method: 'DELETE'
        });

        if (response.ok) {
            alert("Database Purged Successfully.");
            clearLiveLogs();
            refreshStats(); // Update dashboard counts to 0
        } else {
            alert("Failed to purge database.");
        }
    } catch (e) {
        console.error(e);
        alert("Error purging database.");
    }
}
