const alerts = [
  { severity:"Critical", category:"Possible brute-force login", username:"alex", ip:"203.0.113.77", time:"23:39", score:95, detail:"5 failed login attempts reached the configured threshold (5). Source IP matches a locally configured test indicator. Event occurred during the configured unusual-hour window." },
  { severity:"High", category:"Failed authentication", username:"alex", ip:"203.0.113.77", time:"23:38", score:55, detail:"A failed authentication event was recorded. Source IP matches a locally configured test indicator. Event occurred during the configured unusual-hour window." },
  { severity:"High", category:"Failed authentication", username:"alex", ip:"203.0.113.77", time:"23:37", score:55, detail:"A failed authentication event was recorded. Source IP matches a locally configured test indicator. Event occurred during the configured unusual-hour window." },
  { severity:"High", category:"Failed authentication", username:"alex", ip:"203.0.113.77", time:"23:36", score:55, detail:"A failed authentication event was recorded. Source IP matches a locally configured test indicator. Event occurred during the configured unusual-hour window." },
  { severity:"High", category:"Failed authentication", username:"alex", ip:"203.0.113.77", time:"23:35", score:55, detail:"A failed authentication event was recorded. Source IP matches a locally configured test indicator. Event occurred during the configured unusual-hour window." },
  { severity:"Medium", category:"Privilege-change activity", username:"sam", ip:"192.0.2.25", time:"14:05", score:30, detail:"Event contains a privilege or permission change indicator." }
];

const table = document.querySelector("#alertsTable");
function renderTable(items) {
  table.innerHTML = items.map((alert, index) => `
    <tr data-index="${alerts.indexOf(alert)}" class="${index === 0 ? "selected" : ""}">
      <td><span class="severity ${alert.severity.toLowerCase()}">${alert.severity}</span></td>
      <td><span class="threat-name">${alert.category}</span></td>
      <td>${alert.username}</td>
      <td><span class="mono">${alert.ip}</span></td>
      <td><span class="mono">${alert.time}</span></td>
      <td><button class="row-button" aria-label="Open threat">›</button></td>
    </tr>
  `).join("");
  table.querySelectorAll("tr").forEach(row => row.addEventListener("click", () => selectAlert(Number(row.dataset.index))));
}

function selectAlert(index) {
  const alert = alerts[index];
  table.querySelectorAll("tr").forEach(row => row.classList.toggle("selected", Number(row.dataset.index) === index));
  document.querySelector("#detailContent").innerHTML = `
    <div class="detail-severity">
      <span class="critical-badge">${alert.severity}</span>
      <div class="score-ring"><span>${alert.score}</span></div>
    </div>
    <h3 class="detail-title">${alert.category}</h3>
    <p class="detail-subtitle">Detected 18 December 2026 · ${alert.time} UTC</p>
    <div class="detail-section">
      <h3>Event details</h3>
      <div class="detail-row"><span>User</span><strong>${alert.username}</strong></div>
      <div class="detail-row"><span>Source IP</span><strong>${alert.ip}</strong></div>
      <div class="detail-row"><span>Rule</span><strong>AUTH-THRESHOLD</strong></div>
    </div>
    <div class="detail-section">
      <h3>Detection reasoning</h3>
      <ul class="reason-list"><li>${alert.detail}</li></ul>
    </div>
    <div class="detail-section">
      <h3>Recommended action</h3>
      <div class="recommendation">Escalate for human analyst review; preserve relevant logs and follow the approved incident-response playbook. Do not auto-isolate.</div>
    </div>
    <div class="detail-section detail-actions">
      <button class="resolve-button" id="resolveAlert">Mark for review</button>
      <button class="more-button" aria-label="More actions">•••</button>
    </div>
  `;
  document.querySelector("#resolveAlert").addEventListener("click", showToast);
}

function showToast() {
  const toast = document.querySelector("#toast");
  toast.classList.add("show");
  window.setTimeout(() => toast.classList.remove("show"), 2600);
}

document.querySelector("#runScan").addEventListener("click", function() {
  this.classList.add("loading");
  this.innerHTML = `<svg viewBox="0 0 24 24"><path d="M4 12a8 8 0 0114.8-4M20 12a8 8 0 01-14.8 4"/><path d="M19 4v4h-4M5 20v-4h4"/></svg>Analyzing`;
  window.setTimeout(() => {
    this.classList.remove("loading");
    this.innerHTML = `<svg viewBox="0 0 24 24"><path d="M4 12a8 8 0 0114.8-4M20 12a8 8 0 01-14.8 4"/><path d="M19 4v4h-4M5 20v-4h4"/></svg>Run analysis`;
    showToast();
  }, 900);
});

document.querySelectorAll(".nav-item[data-view]").forEach(item => item.addEventListener("click", function() {
  document.querySelectorAll(".nav-item").forEach(nav => nav.classList.remove("active"));
  this.classList.add("active");
  if (this.dataset.view !== "Overview") {
    document.querySelector(".topbar h1").textContent = this.dataset.view;
  } else {
    document.querySelector(".topbar h1").textContent = "Overview";
  }
}));

document.querySelector("#viewAll").addEventListener("click", () => renderTable(alerts));
document.querySelector("#chartRange").addEventListener("change", showToast);

renderTable(alerts);
selectAlert(0);
