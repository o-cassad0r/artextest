(function () {
  "use strict";

  const state = {
    activeProject: "Projeto_Alpha",
    projects: [],
    evidenceFiles: [],
    boxes: [],
    rawImg: null,
    dragStart: null,
  };

  function showToast(msg) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    setTimeout(() => el.classList.add("hidden"), 3200);
  }

  async function apiJson(url, options = {}) {
    const resp = await fetch(url, options);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.detail || `Erro HTTP ${resp.status}`);
    }
    return data;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function makeCell(text, className = "") {
    const td = document.createElement("td");
    if (className) td.className = className;
    td.textContent = text ?? "";
    return td;
  }

  function switchTab(tabId) {
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tabId);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${tabId}`);
    });
    const titles = {
      projects: "Projetos & Escopo (SoW Guardrails)",
      ingest: "Ingestão de Evidências & Achados",
      redact: "Redator Visual de PII (Tarja Sólida)",
      cvss: "Calculadora CVSS v3.1",
      reports: "Relatório Consolidado & Pacote de Entrega",
      audit: "Trilha de Auditoria Imutável",
    };
    document.getElementById("page-title").textContent = titles[tabId] || "Artextest";
  }

  function setActiveProject(name) {
    if (!name) return;
    state.activeProject = name;
    document.getElementById("scope-project-label").textContent = name;
    document.getElementById("report-project-name").textContent = name;
    const sel = document.getElementById("active-project-select");
    if (sel.value !== name) sel.value = name;
    loadScope();
    loadFindings();
    loadScreenshots();
  }

  async function loadHealth() {
    const dot = document.getElementById("health-dot");
    const lbl = document.getElementById("health-label");
    try {
      const h = await apiJson("/health");
      dot.className = "dot-ok";
      lbl.textContent = "Core Online";
      document.getElementById("core-version").textContent = `Core v${h.version}`;
    } catch (_e) {
      dot.className = "dot-err";
      lbl.textContent = "Core Offline";
    }
  }

  async function loadProjects() {
    const projects = await apiJson("/projects");
    const ingestions = await apiJson("/history/ingestions");
    const names = new Set(["default", "Projeto_Alpha"]);
    projects.forEach((p) => names.add(p.name));
    ingestions.forEach((i) => names.add(i.project_name));
    state.projects = Array.from(names);

    const sel = document.getElementById("active-project-select");
    clearNode(sel);
    state.projects.forEach((n) => {
      const opt = document.createElement("option");
      opt.value = n;
      opt.textContent = n;
      sel.appendChild(opt);
    });
    if (!names.has(state.activeProject)) {
      state.activeProject = state.projects[0] || "default";
    }
    sel.value = state.activeProject;
    document.getElementById("scope-project-label").textContent = state.activeProject;
    document.getElementById("report-project-name").textContent = state.activeProject;

    const tbody = document.getElementById("projects-tbody");
    clearNode(tbody);
    if (projects.length === 0) {
      const tr = document.createElement("tr");
      const td = makeCell("Nenhum projeto formal cadastrado ainda. Crie acima.", "muted");
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    projects.forEach((p) => {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(String(p.id), "mono"));
      tr.appendChild(makeCell(p.name));
      tr.appendChild(makeCell(p.client || "—"));
      tr.appendChild(makeCell(p.description || "—"));
      tr.appendChild(makeCell(p.created_at, "mono"));
      const tdAct = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary btn-xs";
      btn.textContent = "Selecionar";
      btn.addEventListener("click", () => setActiveProject(p.name));
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  async function loadScope() {
    const data = await apiJson(`/scope?project_name=${encodeURIComponent(state.activeProject)}`);
    document.getElementById("scope-cidrs").value = (data.scope.allowed_cidrs || []).join("\n");
    document.getElementById("scope-domains").value = (data.scope.allowed_domains || []).join("\n");
  }

  async function loadEvidenceFiles() {
    const files = await apiJson("/evidence-files");
    state.evidenceFiles = files;

    const ingestSel = document.getElementById("ingest-file-select");
    const redactSel = document.getElementById("redact-img-select");
    clearNode(ingestSel);
    clearNode(redactSel);

    const scanFiles = files.filter((f) => [".jsonl", ".json", ".xml"].includes(f.ext));
    const imgFiles = files.filter((f) => [".png", ".jpg", ".jpeg", ".webp"].includes(f.ext));

    if (scanFiles.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "Nenhum scan em evidence_drop";
      ingestSel.appendChild(opt);
    } else {
      scanFiles.forEach((f) => {
        const opt = document.createElement("option");
        opt.value = f.filename;
        opt.textContent = `${f.filename} (${f.size_bytes} B)`;
        ingestSel.appendChild(opt);
      });
    }

    if (imgFiles.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "Nenhuma imagem em evidence_drop";
      redactSel.appendChild(opt);
    } else {
      imgFiles.forEach((f) => {
        const opt = document.createElement("option");
        opt.value = f.filename;
        opt.textContent = f.filename;
        redactSel.appendChild(opt);
      });
      loadImageToCanvas(imgFiles[0].filename);
    }
  }

  async function loadFindings() {
    const sevFilter = document.getElementById("findings-sev-filter").value;
    const rows = await apiJson(`/history/findings?project_name=${encodeURIComponent(state.activeProject)}`);
    const filtered = sevFilter ? rows.filter((r) => r.severity === sevFilter) : rows;

    const tbody = document.getElementById("findings-tbody");
    clearNode(tbody);
    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = makeCell("Nenhum achado para este filtro/projeto.", "muted");
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    filtered.forEach((f) => {
      const tr = document.createElement("tr");
      const tdSev = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `sev-badge sev-${f.severity}`;
      badge.textContent = f.severity;
      tdSev.appendChild(badge);
      tr.appendChild(tdSev);
      tr.appendChild(makeCell(f.project_name));
      tr.appendChild(makeCell(f.source_tool, "mono"));
      tr.appendChild(makeCell(f.title));
      tr.appendChild(makeCell(f.target, "mono"));
      tr.appendChild(makeCell(f.cwe || "—", "mono"));
      tbody.appendChild(tr);
    });
  }

  async function loadIngestions() {
    const rows = await apiJson("/history/ingestions");
    const tbody = document.getElementById("ingestions-tbody");
    clearNode(tbody);
    rows.forEach((r) => {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(String(r.id), "mono"));
      tr.appendChild(makeCell(r.project_name));
      tr.appendChild(makeCell(r.source_tool, "mono"));
      tr.appendChild(makeCell(r.filename, "mono"));
      tr.appendChild(makeCell((r.sha256 || "").slice(0, 16) + "...", "mono"));
      tr.appendChild(makeCell(String(r.out_of_scope_skipped || 0)));

      const tdLinks = document.createElement("td");
      if (r.pdf_report) {
        const aPdf = document.createElement("a");
        aPdf.href = `/reports/${encodeURIComponent(r.pdf_report)}`;
        aPdf.className = "btn btn-secondary btn-xs";
        aPdf.textContent = "PDF";
        tdLinks.appendChild(aPdf);
      }
      if (r.docx_report) {
        const aDoc = document.createElement("a");
        aDoc.href = `/reports/${encodeURIComponent(r.docx_report)}`;
        aDoc.className = "btn btn-secondary btn-xs";
        aDoc.style.marginLeft = "6px";
        aDoc.textContent = "DOCX";
        tdLinks.appendChild(aDoc);
      }
      tr.appendChild(tdLinks);
      tbody.appendChild(tr);
    });
  }

  /* ===== REDATOR VISUAL PII (CANVAS) ===== */
  function loadImageToCanvas(filename) {
    if (!filename) return;
    const img = new Image();
    img.onload = () => {
      state.rawImg = img;
      state.boxes = [];
      renderBoxesList();
      drawCanvas();
    };
    img.src = `/evidences/raw/${encodeURIComponent(filename)}/image`;
  }

  function drawCanvas(previewBox = null) {
    const canvas = document.getElementById("redact-canvas");
    const ctx = canvas.getContext("2d");
    if (!state.rawImg) return;
    canvas.width = state.rawImg.naturalWidth;
    canvas.height = state.rawImg.naturalHeight;
    ctx.drawImage(state.rawImg, 0, 0);

    const drawBox = (b, isPreview) => {
      ctx.fillStyle = isPreview ? "rgba(6, 182, 212, 0.35)" : "rgba(15, 23, 42, 0.92)";
      ctx.fillRect(b.x, b.y, b.w, b.h);
      ctx.strokeStyle = "#06b6d4";
      ctx.lineWidth = 2;
      ctx.strokeRect(b.x, b.y, b.w, b.h);
      if (!isPreview && b.w >= 48 && b.h >= 16) {
        ctx.fillStyle = "#f8fafc";
        ctx.font = "bold 12px monospace";
        ctx.fillText(`[${b.label}]`, b.x + 4, b.y + 14);
      }
    };
    state.boxes.forEach((b) => drawBox(b, false));
    if (previewBox) drawBox(previewBox, true);
  }

  function renderBoxesList() {
    const ul = document.getElementById("boxes-list");
    clearNode(ul);
    document.getElementById("box-count").textContent = String(state.boxes.length);
    state.boxes.forEach((b, idx) => {
      const li = document.createElement("li");
      const span = document.createElement("span");
      span.className = "mono";
      span.textContent = `[${b.label}] x=${b.x} y=${b.y} (${b.w}x${b.h})`;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary btn-xs";
      btn.textContent = "Remover";
      btn.addEventListener("click", () => {
        state.boxes.splice(idx, 1);
        renderBoxesList();
        drawCanvas();
      });
      li.appendChild(span);
      li.appendChild(btn);
      ul.appendChild(li);
    });
  }

  function setupCanvasEvents() {
    const canvas = document.getElementById("redact-canvas");
    const getPos = (evt) => {
      const rect = canvas.getBoundingClientRect();
      const scaleX = canvas.width / rect.width;
      const scaleY = canvas.height / rect.height;
      return {
        x: Math.max(0, Math.round((evt.clientX - rect.left) * scaleX)),
        y: Math.max(0, Math.round((evt.clientY - rect.top) * scaleY)),
      };
    };

    canvas.addEventListener("mousedown", (e) => {
      if (!state.rawImg) return;
      state.dragStart = getPos(e);
    });

    canvas.addEventListener("mousemove", (e) => {
      if (!state.dragStart) return;
      const cur = getPos(e);
      const preview = {
        x: Math.min(state.dragStart.x, cur.x),
        y: Math.min(state.dragStart.y, cur.y),
        w: Math.abs(cur.x - state.dragStart.x),
        h: Math.abs(cur.y - state.dragStart.y),
        label: document.getElementById("redact-label-input").value.trim() || "REDACTED",
      };
      drawCanvas(preview);
    });

    canvas.addEventListener("mouseup", (e) => {
      if (!state.dragStart) return;
      const cur = getPos(e);
      const box = {
        x: Math.min(state.dragStart.x, cur.x),
        y: Math.min(state.dragStart.y, cur.y),
        w: Math.abs(cur.x - state.dragStart.x),
        h: Math.abs(cur.y - state.dragStart.y),
        label: document.getElementById("redact-label-input").value.trim() || "REDACTED",
      };
      state.dragStart = null;
      if (box.w >= 4 && box.h >= 4) {
        state.boxes.push(box);
        renderBoxesList();
      }
      drawCanvas();
    });
  }

  async function loadScreenshots() {
    const rows = await apiJson(`/evidences/screenshots?project_name=${encodeURIComponent(state.activeProject)}`);
    const gallery = document.getElementById("screenshots-gallery");
    clearNode(gallery);
    if (rows.length === 0) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "Nenhum screenshot sanitizado para este projeto.";
      gallery.appendChild(p);
      return;
    }
    rows.forEach((sc) => {
      const card = document.createElement("div");
      card.className = "gallery-item";
      const img = document.createElement("img");
      img.src = `/evidences/screenshots/${encodeURIComponent(sc.redacted_filename)}/image`;
      img.alt = sc.caption || sc.raw_filename;
      const title = document.createElement("div");
      title.textContent = sc.caption || sc.raw_filename;
      const meta = document.createElement("div");
      meta.className = "mono muted";
      meta.textContent = `SHA-256: ${(sc.redacted_sha256 || "").slice(0, 16)}...`;
      card.appendChild(img);
      card.appendChild(title);
      card.appendChild(meta);
      gallery.appendChild(card);
    });
  }

  /* ===== CVSS 3.1 ===== */
  function calculateCVSS() {
    const av = parseFloat(document.getElementById("cvss-av").value);
    const ac = parseFloat(document.getElementById("cvss-ac").value);
    const pr = parseFloat(document.getElementById("cvss-pr").value);
    const ui = parseFloat(document.getElementById("cvss-ui").value);
    const c = parseFloat(document.getElementById("cvss-c").value);
    const i = parseFloat(document.getElementById("cvss-i").value);
    const a = parseFloat(document.getElementById("cvss-a").value);
    const scope = document.getElementById("cvss-scope").value;

    const iss = 1 - (1 - c) * (1 - i) * (1 - a);
    const impact = scope === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
    const exploit = 8.22 * av * ac * pr * ui;
    let score = 0;
    if (impact > 0) {
      score = scope === "U"
        ? Math.min(Math.ceil((impact + exploit) * 10) / 10, 10.0)
        : Math.min(Math.ceil(1.08 * (impact + exploit) * 10) / 10, 10.0);
    }

    let sev = "LOW";
    let label = "BAIXA";
    if (score >= 9.0) { sev = "CRITICAL"; label = "CRÍTICA"; }
    else if (score >= 7.0) { sev = "HIGH"; label = "ALTA"; }
    else if (score >= 4.0) { sev = "MEDIUM"; label = "MÉDIA"; }

    const badge = document.getElementById("cvss-badge");
    badge.className = `sev-badge sev-${sev}`;
    badge.textContent = `${score.toFixed(1)} · ${label}`;

    const avMap = { "0.85": "N", "0.62": "A", "0.55": "L", "0.2": "P" };
    const acMap = { "0.77": "L", "0.44": "H" };
    const prMap = { "0.85": "N", "0.62": "L", "0.27": "H" };
    const uiMap = { "0.85": "N", "0.62": "R" };
    const cMap = { "0.56": "H", "0.22": "L", "0": "N" };
    const vector = `CVSS:3.1/AV:${avMap[av] || "N"}/AC:${acMap[ac] || "L"}/PR:${prMap[pr] || "N"}/UI:${uiMap[ui] || "N"}/S:${scope}/C:${cMap[c] || "N"}/I:${cMap[i] || "N"}/A:${cMap[a] || "N"}`;
    document.getElementById("cvss-vector").textContent = vector;
  }

  async function loadAuditLog() {
    const rows = await apiJson("/history/audit?limit=100");
    const tbody = document.getElementById("audit-tbody");
    clearNode(tbody);
    rows.forEach((r) => {
      const tr = document.createElement("tr");
      tr.appendChild(makeCell(String(r.id), "mono"));
      tr.appendChild(makeCell(r.at_utc, "mono"));
      tr.appendChild(makeCell(r.actor, "mono"));
      tr.appendChild(makeCell(r.action, "mono"));
      tr.appendChild(makeCell(`${r.entity}#${r.entity_id || ""}`, "mono"));
      tr.appendChild(makeCell(r.details_json, "mono"));
      tbody.appendChild(tr);
    });
  }

  async function refreshAll() {
    await Promise.all([
      loadHealth(),
      loadProjects(),
      loadEvidenceFiles(),
      loadIngestions(),
      loadAuditLog(),
    ]);
    await Promise.all([loadScope(), loadFindings(), loadScreenshots()]);
  }

  function bindEvents() {
    document.getElementById("nav-list").addEventListener("click", (e) => {
      const btn = e.target.closest(".nav-btn");
      if (btn) switchTab(btn.dataset.tab);
    });

    document.getElementById("active-project-select").addEventListener("change", (e) => {
      setActiveProject(e.target.value);
    });

    document.getElementById("btn-refresh-all").addEventListener("click", () => {
      refreshAll().then(() => showToast("Dados atualizados.")).catch((err) => showToast(err.message));
    });

    document.getElementById("form-project").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const name = document.getElementById("proj-name").value.trim();
        await apiJson("/projects", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name,
            client: document.getElementById("proj-client").value.trim(),
            description: document.getElementById("proj-desc").value.trim(),
          }),
        });
        await loadProjects();
        setActiveProject(name);
        showToast(`Projeto '${name}' salvo.`);
      } catch (err) {
        showToast(err.message);
      }
    });

    document.getElementById("form-scope").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const cidrs = document.getElementById("scope-cidrs").value.split("\n").map((s) => s.trim()).filter(Boolean);
        const domains = document.getElementById("scope-domains").value.split("\n").map((s) => s.trim()).filter(Boolean);
        await apiJson(`/scope?project_name=${encodeURIComponent(state.activeProject)}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ allowed_cidrs: cidrs, allowed_domains: domains }),
        });
        showToast("Escopo persistido no SQLite.");
        loadAuditLog();
      } catch (err) {
        showToast(err.message);
      }
    });

    document.getElementById("btn-run-ingest").addEventListener("click", async () => {
      const filename = document.getElementById("ingest-file-select").value;
      const tool = document.getElementById("ingest-tool-select").value;
      if (!filename) return showToast("Selecione um arquivo em evidence_drop.");
      try {
        const res = await apiJson(
          `/ingest/${encodeURIComponent(tool)}/${encodeURIComponent(filename)}?project_name=${encodeURIComponent(state.activeProject)}`,
          { method: "POST" }
        );
        const banner = document.getElementById("ingest-result");
        clearNode(banner);
        const info = document.createElement("span");
        info.textContent = `Ingestão #${res.ingestion_id} OK · In-scope: ${res.in_scope_findings} · Filtrados: ${res.out_of_scope_skipped} · SHA-256: ${res.sha256.slice(0, 16)}...`;
        const links = document.createElement("div");
        const aPdf = document.createElement("a");
        aPdf.href = `/reports/${encodeURIComponent(res.pdf_report)}`;
        aPdf.className = "btn btn-secondary btn-xs";
        aPdf.textContent = "Baixar PDF";
        const aDoc = document.createElement("a");
        aDoc.href = `/reports/${encodeURIComponent(res.docx_report)}`;
        aDoc.className = "btn btn-secondary btn-xs";
        aDoc.style.marginLeft = "6px";
        aDoc.textContent = "Baixar DOCX";
        links.appendChild(aPdf);
        links.appendChild(aDoc);
        banner.appendChild(info);
        banner.appendChild(links);
        banner.classList.remove("hidden");

        await Promise.all([loadFindings(), loadIngestions(), loadAuditLog()]);
        showToast("Ingestão concluída e relatórios gerados.");
      } catch (err) {
        showToast(err.message);
      }
    });

    document.getElementById("findings-sev-filter").addEventListener("change", loadFindings);

    document.getElementById("redact-img-select").addEventListener("change", (e) => {
      loadImageToCanvas(e.target.value);
    });
    document.getElementById("btn-clear-boxes").addEventListener("click", () => {
      state.boxes = [];
      renderBoxesList();
      drawCanvas();
    });
    document.getElementById("btn-apply-redaction").addEventListener("click", async () => {
      const filename = document.getElementById("redact-img-select").value;
      if (!filename) return showToast("Nenhuma imagem selecionada.");
      try {
        const res = await apiJson("/evidences/screenshot/redact", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            filename,
            project_name: state.activeProject,
            caption: document.getElementById("redact-caption").value.trim(),
            boxes: state.boxes,
          }),
        });
        showToast(`Screenshot sanitizado (${res.redacted_filename}).`);
        await Promise.all([loadScreenshots(), loadAuditLog()]);
      } catch (err) {
        showToast(err.message);
      }
    });

    ["cvss-av", "cvss-ac", "cvss-pr", "cvss-ui", "cvss-scope", "cvss-c", "cvss-i", "cvss-a"].forEach((id) => {
      document.getElementById(id).addEventListener("change", calculateCVSS);
    });
    document.getElementById("btn-copy-cvss").addEventListener("click", () => {
      navigator.clipboard.writeText(document.getElementById("cvss-vector").textContent);
      showToast("Vetor CVSS copiado.");
    });

    document.getElementById("btn-compile-project").addEventListener("click", async () => {
      try {
        const res = await apiJson(`/reports/project/${encodeURIComponent(state.activeProject)}`, { method: "POST" });
        const banner = document.getElementById("consolidated-result");
        clearNode(banner);
        const span = document.createElement("span");
        span.textContent = `Relatório compilado · Achados: ${res.findings_count} · Screenshots: ${res.screenshots_count}`;
        const links = document.createElement("div");
        const aPdf = document.createElement("a");
        aPdf.href = `/reports/${encodeURIComponent(res.pdf_report)}`;
        aPdf.className = "btn btn-secondary btn-xs";
        aPdf.textContent = "PDF";
        const aDoc = document.createElement("a");
        aDoc.href = `/reports/${encodeURIComponent(res.docx_report)}`;
        aDoc.className = "btn btn-secondary btn-xs";
        aDoc.style.marginLeft = "6px";
        aDoc.textContent = "DOCX";
        links.appendChild(aPdf);
        links.appendChild(aDoc);
        banner.appendChild(span);
        banner.appendChild(links);
        banner.classList.remove("hidden");
        loadAuditLog();
        showToast("Relatório consolidado gerado.");
      } catch (err) {
        showToast(err.message);
      }
    });

    document.getElementById("btn-download-bundle").addEventListener("click", () => {
      window.location.href = `/reports/project/${encodeURIComponent(state.activeProject)}/bundle`;
      setTimeout(loadAuditLog, 1200);
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    setupCanvasEvents();
    calculateCVSS();
    refreshAll().catch((err) => showToast(err.message));
  });
})();
