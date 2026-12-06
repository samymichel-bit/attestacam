(() => {
  "use strict";

  const CRL_STORAGE_KEY = "attestacam_crl_cache_v1";
  let currentRevokeId = null;

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/static/sw.js").catch(() => {});
  }

  function updateNetworkPill() {
    const el = document.getElementById("network-status");
    const online = navigator.onLine;
    el.textContent = online ? "En ligne · Cache CRL actif" : "Hors-ligne · Cache local actif";
  }
  window.addEventListener("online", updateNetworkPill);
  window.addEventListener("offline", updateNetworkPill);
  updateNetworkPill();

  async function refreshStatsAndCrl() {
    try {
      const [crlRes, auditRes] = await Promise.all([
        fetch("/v1/crl"),
        fetch("/v1/credentials/audit?limit=100"),
      ]);
      if (crlRes.ok) {
        const crl = await crlRes.json();
        localStorage.setItem(CRL_STORAGE_KEY, JSON.stringify(crl));
        document.getElementById("kpi-issuers").textContent = Object.keys(crl.public_keys || {}).length;
        document.getElementById("kpi-revoked").textContent = Object.keys(crl.revoked_ids || {}).length;
      }
      if (auditRes.ok) {
        const audit = await auditRes.json();
        const activeCount = (audit.items || []).filter((x) => x.status === "ACTIVE").length;
        document.getElementById("kpi-active").textContent = activeCount;
      }
    } catch {
      // Mode hors-ligne
    }
  }

  // Tabs switching
  const tabs = document.querySelectorAll(".tab-btn");
  const panels = document.querySelectorAll(".panel");
  tabs.forEach((btn) => {
    btn.addEventListener("click", () => {
      tabs.forEach((t) => {
        t.classList.remove("active");
        t.setAttribute("aria-selected", "false");
      });
      panels.forEach((p) => p.classList.add("hidden"));
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      const target = document.getElementById(btn.getAttribute("aria-controls"));
      target.classList.remove("hidden");
      if (btn.id === "tab-issue") loadDrafts();
      if (btn.id === "tab-audit") {
        loadIssuers();
        loadAudit();
      }
    });
  });

  async function loadDemoSamples() {
    const container = document.getElementById("demo-samples-buttons");
    try {
      const res = await fetch("/v1/demo/samples");
      const data = await res.json();
      container.innerHTML = "";
      if (!data.samples || data.samples.length === 0) {
        document.getElementById("demo-samples-bar").classList.add("hidden");
        return;
      }
      data.samples.forEach((s) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "btn btn-ghost btn-sm";
        b.textContent = s.label;
        b.addEventListener("click", () => {
          document.getElementById("verify-token").value = s.token;
          runVerify(s.token);
        });
        container.appendChild(b);
      });
    } catch {
      // Ignore
    }
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  async function runVerify(token) {
    const box = document.getElementById("verify-result");
    const btn = document.getElementById("btn-verify-submit");
    btn.disabled = true;
    try {
      const res = await fetch("/v1/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
      });
      const data = await res.json();
      box.className = data.valid ? "cert-frame" : "cert-frame cert-invalid";
      if (data.valid) {
        const p = data.payload;
        box.innerHTML = `
          <div class="cert-top-stripe"></div>
          <div class="cert-header">
            <div>
              <div class="eyebrow" style="color:var(--primary);">Certificat scellé vérifié</div>
              <strong>${escapeHtml(data.issuer_name)}</strong>
            </div>
            <span class="cert-stamp stamp-ok">AUTHENTIQUE · ${escapeHtml(data.status)}</span>
          </div>
          <div class="holder-spotlight">${escapeHtml(p.holder_name)}</div>
          <p style="margin:0;"><strong>${escapeHtml(p.program)}</strong> · Mention : <strong>${escapeHtml(p.mention)}</strong></p>
          <div class="cert-meta-grid">
            <div><small>Date de naissance</small><strong>${escapeHtml(p.birth_date)}</strong></div>
            <div><small>Promotion &amp; Émission</small><strong>${escapeHtml(p.graduation_year)} (${escapeHtml(p.issued_at.slice(0, 10))})</strong></div>
            <div><small>Agrément officiel</small><strong>${escapeHtml(data.accreditation_ref)}</strong></div>
            <div><small>Tutelle académique</small><strong>${escapeHtml(data.academic_tutor)}</strong></div>
            <div><small>Identifiant du titre</small><code>${escapeHtml(p.credential_id)}</code></div>
            <div><small>Empreinte SHA-256</small><code>${escapeHtml((data.payload_sha256 || "").slice(0, 20))}...</code></div>
          </div>
          <p class="hint" style="margin-bottom:0;">${escapeHtml(data.message)}</p>
        `;
      } else {
        const holder = data.payload ? `<div class="holder-spotlight" style="color:var(--red);">${escapeHtml(data.payload.holder_name)}</div>` : "";
        const reason = data.revocation_reason ? `<p><strong>Motif officiel :</strong> ${escapeHtml(data.revocation_reason)}</p>` : "";
        box.innerHTML = `
          <div class="cert-top-stripe"></div>
          <div class="cert-header">
            <div>
              <div class="eyebrow" style="color:var(--red);">Contrôle cryptographique</div>
              <strong>${escapeHtml(data.issuer_name || "Signature non reconnue")}</strong>
            </div>
            <span class="cert-stamp stamp-ko">REJETÉ · ${escapeHtml(data.status || "ERREUR")}</span>
          </div>
          ${holder}
          <p style="margin-top:0.75rem;"><strong>${escapeHtml(data.message || data.error?.message)}</strong></p>
          ${reason}
        `;
      }
    } catch {
      box.className = "cert-frame cert-invalid";
      box.innerHTML = `<span class="cert-stamp stamp-ko">ERREUR RÉSEAU</span><p>Serveur injoignable.</p>`;
    } finally {
      btn.disabled = false;
    }
  }

  document.getElementById("verify-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const ta = document.getElementById("verify-token");
    if (!ta.checkValidity()) {
      ta.classList.add("user-invalid-fallback");
      ta.focus();
      return;
    }
    ta.classList.remove("user-invalid-fallback");
    runVerify(ta.value.trim());
  });

  document.getElementById("btn-tamper").addEventListener("click", () => {
    const ta = document.getElementById("verify-token");
    const val = ta.value.trim();
    if (val.length < 12) return;
    const mid = Math.floor(val.length / 2);
    const ch = val[mid] === "A" ? "B" : "A";
    const tampered = val.slice(0, mid) + ch + val.slice(mid + 1);
    ta.value = tampered;
    runVerify(tampered);
  });

  document.getElementById("btn-download-pdf").addEventListener("click", async () => {
    const token = document.getElementById("verify-token").value.trim();
    if (!token) return;
    const res = await fetch("/v1/credentials/render-pdf", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
    if (!res.ok) {
      const err = await res.json();
      alert(err.error?.message || "Impossible de générer le PDF pour ce sceau.");
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "attestation-attestacam.pdf";
    a.click();
    URL.revokeObjectURL(url);
  });

  document.getElementById("draft-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const form = e.target;
    const fb = document.getElementById("draft-feedback");
    if (!form.checkValidity()) {
      form.reportValidity();
      return;
    }
    const apiKey = document.getElementById("draft-scol-key").value;
    const issuerId = apiKey === "demo-cfp-scol-key" ? "cfp-dla-demo" : "isp-yde-demo";
    const payload = {
      issuer_id: issuerId,
      document_type: document.getElementById("draft-doc-type").value,
      holder_name: document.getElementById("draft-holder").value.trim(),
      birth_date: document.getElementById("draft-birth").value,
      program: document.getElementById("draft-program").value.trim(),
      mention: document.getElementById("draft-mention").value.trim(),
      graduation_year: parseInt(document.getElementById("draft-year").value, 10),
    };
    const res = await fetch("/v1/credentials/draft", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": apiKey },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      fb.style.color = "var(--red)";
      fb.textContent = data.error?.message || "Erreur lors de la création du brouillon.";
      return;
    }
    fb.style.color = "var(--primary)";
    fb.textContent = `Brouillon ${data.credential_id} créé. En attente de validation Directeur.`;
    loadDrafts();
  });

  async function loadDrafts() {
    const tbody = document.getElementById("drafts-tbody");
    const res = await fetch("/v1/credentials/drafts?limit=25", {
      headers: { "X-API-Key": "demo-admin-key" },
    });
    const data = await res.json();
    if (!data.items || data.items.length === 0) {
      tbody.innerHTML = `<tr><td colspan="4">Aucun brouillon en attente.</td></tr>`;
      return;
    }
    tbody.innerHTML = "";
    data.items.forEach((d) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><code>${escapeHtml(d.credential_id)}</code></td>
        <td><strong>${escapeHtml(d.holder_name)}</strong><br/><span class="hint">${escapeHtml(d.birth_date)}</span></td>
        <td>${escapeHtml(d.program)}</td>
        <td></td>
      `;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-primary btn-sm";
      btn.textContent = "Signer & Sceller";
      btn.addEventListener("click", () => approveDraft(d.credential_id));
      tr.lastElementChild.appendChild(btn);
      tbody.appendChild(tr);
    });
  }

  async function approveDraft(credentialId) {
    const dirKey = document.getElementById("approve-dir-key").value;
    const out = document.getElementById("sealed-output");
    const res = await fetch(`/v1/credentials/${credentialId}/approve`, {
      method: "POST",
      headers: { "X-API-Key": dirKey },
    });
    const data = await res.json();
    out.classList.remove("hidden");
    if (!res.ok) {
      out.style.background = "var(--red-soft)";
      out.style.borderColor = "var(--red)";
      out.innerHTML = `<span class="badge badge-ko">${escapeHtml(data.error?.code)}</span> <p>${escapeHtml(data.error?.message)}</p>`;
      return;
    }
    out.style.background = "var(--primary-soft)";
    out.style.borderColor = "#b8decb";
    out.innerHTML = `
      <span class="badge badge-ok">SCELLÉ Ed25519 · ${escapeHtml(data.credential_id)}</span>
      <p class="hint">${escapeHtml(data.privacy_notice)}</p>
      <div class="qr-wrap">
        <div>${data.qr_svg}</div>
        <div style="flex:1;min-width:220px;">
          <label for="sealed-token-ro">Sceau généré</label>
          <textarea id="sealed-token-ro" rows="3" readonly>${escapeHtml(data.token)}</textarea>
          <div class="btn-row" style="margin-top:0.5rem;">
            <button type="button" class="btn btn-primary btn-sm" id="btn-send-to-verify">Tester dans l'onglet Vérifier</button>
          </div>
        </div>
      </div>
    `;
    document.getElementById("btn-send-to-verify").addEventListener("click", () => {
      document.getElementById("verify-token").value = data.token;
      document.getElementById("tab-verify").click();
      runVerify(data.token);
    });
    loadDrafts();
    refreshStatsAndCrl();
  }

  async function loadIssuers() {
    const tbody = document.getElementById("issuers-tbody");
    const res = await fetch("/v1/issuers?limit=50");
    const data = await res.json();
    tbody.innerHTML = "";
    data.items.forEach((i) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><strong>${escapeHtml(i.name)}</strong><br/><span class="hint">${escapeHtml(i.city)}</span></td>
        <td>${escapeHtml(i.category)}<br/><code>${escapeHtml(i.accreditation_ref)}</code></td>
        <td>${escapeHtml(i.academic_tutor)}</td>
        <td><code>${escapeHtml(i.key_id)}</code></td>
        <td><span class="badge ${i.active ? "badge-ok" : "badge-ko"}">${i.active ? "Habilité" : "Suspendu"}</span></td>
      `;
      tbody.appendChild(tr);
    });
  }

  async function loadAudit() {
    const tbody = document.getElementById("audit-tbody");
    const res = await fetch("/v1/credentials/audit?limit=50");
    const data = await res.json();
    tbody.innerHTML = "";
    data.items.forEach((a) => {
      const tr = document.createElement("tr");
      const active = a.status === "ACTIVE";
      tr.innerHTML = `
        <td><code>${escapeHtml(a.credential_id)}</code></td>
        <td>${escapeHtml(a.issuer_id)}</td>
        <td><code>${escapeHtml(a.payload_sha256.slice(0, 16))}...</code></td>
        <td>${escapeHtml(a.created_by)} &rarr; ${escapeHtml(a.approved_by)}</td>
        <td><span class="badge ${active ? "badge-ok" : "badge-ko"}">${escapeHtml(a.status)}</span></td>
        <td></td>
      `;
      if (active) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn btn-danger btn-sm";
        btn.textContent = "Révoquer";
        btn.addEventListener("click", () => openRevokeDialog(a.credential_id));
        tr.lastElementChild.appendChild(btn);
      } else {
        tr.lastElementChild.textContent = a.revocation_reason || "Révoqué";
      }
      tbody.appendChild(tr);
    });
  }

  const revokeDialog = document.getElementById("revoke-dialog");
  function openRevokeDialog(cid) {
    currentRevokeId = cid;
    document.getElementById("revoke-target-id").textContent = cid;
    document.getElementById("revoke-reason").value = "";
    revokeDialog.showModal();
  }
  document.getElementById("btn-revoke-cancel").addEventListener("click", () => revokeDialog.close());
  document.getElementById("revoke-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!currentRevokeId) return;
    const reason = document.getElementById("revoke-reason").value.trim();
    if (reason.length < 5) return;
    const res = await fetch(`/v1/credentials/${currentRevokeId}/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": "demo-admin-key" },
      body: JSON.stringify({ reason }),
    });
    if (res.ok) {
      revokeDialog.close();
      loadAudit();
      refreshStatsAndCrl();
    }
  });

  document.getElementById("btn-refresh-audit").addEventListener("click", loadAudit);

  loadDemoSamples();
  refreshStatsAndCrl();
})();
