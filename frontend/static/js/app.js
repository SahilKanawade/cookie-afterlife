/* COOKIE LABS — CookieVault Client Scripts */

document.addEventListener("DOMContentLoaded", () => {
  // Copy-to-clipboard buttons in Cookie Inspector
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const el = document.getElementById(targetId);
      if (!el) return;
      const text = el.textContent.trim();
      try {
        await navigator.clipboard.writeText(text);
        const orig = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => {
          btn.textContent = orig;
        }, 1500);
      } catch {
        // Fallback ignored if clipboard blocked
      }
    });
  });

  // Live refresh button on Session Diagnostics page
  const refreshBtn = document.getElementById("refresh-diagnostics-btn");
  const jsonOutput = document.getElementById("diagnostics-json");
  if (refreshBtn && jsonOutput) {
    refreshBtn.addEventListener("click", async () => {
      refreshBtn.disabled = true;
      refreshBtn.textContent = "Probing...";
      try {
        const res = await fetch("/session/status?format=json", {
          headers: { Accept: "application/json" },
        });
        const data = await res.json();
        jsonOutput.textContent = JSON.stringify(data, null, 2);
      } catch (err) {
        jsonOutput.textContent = JSON.stringify({ error: "Failed to reach /session/status" }, null, 2);
      } finally {
        refreshBtn.disabled = false;
        refreshBtn.textContent = "Refresh Live JSON";
      }
    });
  }

  // Dynamic archive loader on /employee/archive
  const archiveContainer = document.getElementById("archive-records-container");
  if (archiveContainer) {
    loadArchiveRecords(archiveContainer);
  }
});

async function loadArchiveRecords(container) {
  try {
    const res = await fetch("/api/archive/records", {
      headers: { Accept: "application/json" },
    });
    const data = await res.json();
    if (!res.ok) {
      container.innerHTML = `<div class="alert alert-error">${escapeHtml(data.error || "Access denied.")}</div>`;
      return;
    }

    const flagHtml = data.flag
      ? `<div class="glass-panel" style="margin-bottom: 1.5rem;">
           <div class="stat-label">Classified Vault Recovery Key</div>
           <div class="flag-box">${escapeHtml(data.flag)}</div>
         </div>`
      : "";

    const rowsHtml = (data.records || [])
      .map(
        (rec) => `
        <tr>
          <td class="mono">${escapeHtml(rec.record_code)}</td>
          <td><strong>${escapeHtml(rec.title)}</strong><br><span style="color: var(--text-muted); font-size: 0.85rem;">${escapeHtml(rec.summary)}</span></td>
          <td>${escapeHtml(rec.department)}</td>
          <td><span class="pill pill-danger">${escapeHtml(rec.classification)}</span></td>
        </tr>`
      )
      .join("");

    container.innerHTML = `
      ${flagHtml}
      <div class="glass-panel">
        <div class="badge-row">
          <span class="pill pill-status">Authorized: ${escapeHtml(data.authenticated_as)}</span>
          <span class="pill">${escapeHtml(data.auth_mechanism)}</span>
        </div>
        <h3 style="margin-bottom: 1rem;">Restricted Archive Index</h3>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Record ID</th>
                <th>Subject &amp; Summary</th>
                <th>Department</th>
                <th>Classification</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      </div>
    `;
  } catch {
    container.innerHTML = `<div class="alert alert-error">Unable to load archive records from backend API.</div>`;
  }
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
