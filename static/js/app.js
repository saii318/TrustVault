document.addEventListener("alpine:init", () => {
  Alpine.data("vaultLayout", () => ({
    sidebarOpen: false,
    open() {
      this.sidebarOpen = true;
    },
    close() {
      this.sidebarOpen = false;
    },
    sidebarClass() {
      return this.sidebarOpen ? "translate-x-0" : "-translate-x-full";
    },
  }));

  Alpine.data("passwordField", () => ({
    visible: false,
    toggle() {
      this.visible = !this.visible;
    },
    inputType() {
      return this.visible ? "text" : "password";
    },
    toggleLabel() {
      return this.visible ? "Hide" : "Show";
    },
  }));

  Alpine.data("authForm", () => ({
    submitting: false,
    onSubmit() {
      this.submitting = true;
    },
  }));

  Alpine.data("vaultUpload", () => ({
    dragging: false,
    submitting: false,
    fileName: "",
    fileSizeText: "",
    fileTypeText: "",
    hasFile: false,
    setDragging(val) {
      this.dragging = val;
    },
    onFileChange(event) {
      const files = event.target && event.target.files;
      if (files && files.length > 0) {
        this.applyFile(files[0]);
      } else {
        this.clearFile();
      }
    },
    onDrop(event) {
      this.dragging = false;
      const files = event.dataTransfer && event.dataTransfer.files;
      if (files && files.length > 0 && this.$refs.fileInput) {
        this.$refs.fileInput.files = files;
        this.applyFile(files[0]);
      }
    },
    applyFile(file) {
      this.hasFile = true;
      this.fileName = file.name || "selected-file";
      const bytes = file.size || 0;
      if (bytes >= 1024 * 1024) {
        this.fileSizeText = (bytes / (1024 * 1024)).toFixed(2) + " MB";
      } else if (bytes >= 1024) {
        this.fileSizeText = (bytes / 1024).toFixed(1) + " KB";
      } else {
        this.fileSizeText = bytes + " bytes";
      }
      this.fileTypeText = file.type || "unknown";
    },
    clearFile() {
      this.hasFile = false;
      this.fileName = "";
      this.fileSizeText = "";
      this.fileTypeText = "";
    },
    onSubmit() {
      this.submitting = true;
    },
    dropZoneClass() {
      return this.dragging
        ? "border-[#50E3B5] bg-[#162236]/60"
        : "border-slate-700 bg-[#0B1120]/60";
    },
  }));

  Alpine.data("docViewer", () => ({
    currentPage: 1,
    totalPages: 1,
    zoom: 100,
    loading: false,
    errorMsg: "",
    baseUrl: "",
    init() {
      const el = this.$el;
      this.totalPages = parseInt(el.dataset.totalPages || "1", 10) || 1;
      this.baseUrl = el.dataset.pageBaseUrl || "";
    },
    prevPage() {
      if (this.currentPage > 1) {
        this.currentPage -= 1;
        this.loading = true;
        this.errorMsg = "";
      }
    },
    nextPage() {
      if (this.currentPage < this.totalPages) {
        this.currentPage += 1;
        this.loading = true;
        this.errorMsg = "";
      }
    },
    zoomIn() {
      if (this.zoom < 150) {
        this.zoom += 25;
      }
    },
    zoomOut() {
      if (this.zoom > 75) {
        this.zoom -= 25;
      }
    },
    pageUrl() {
      return this.baseUrl.replace("/0/", "/" + this.currentPage + "/");
    },
    pageLabel() {
      return "Page " + this.currentPage + " of " + this.totalPages;
    },
    zoomLabel() {
      return this.zoom + "%";
    },
    imageStyle() {
      return "width: " + this.zoom + "%;";
    },
    onImageLoad() {
      this.loading = false;
      this.errorMsg = "";
    },
    onImageError() {
      this.loading = false;
      this.errorMsg = "Unable to load page. Your access may have been revoked or expired.";
    },
  }));

  Alpine.data("shareForm", () => ({
    preset: "never",
    isCustom() {
      return this.preset === "custom";
    },
  }));

  Alpine.data("themeSwitcher", () => ({
    pref: "dark",
    init() {
      if (window.TrustVaultTheme) {
        this.pref = window.TrustVaultTheme.getPreference();
      }
    },
    choose(nextPref) {
      this.pref = nextPref === "light" ? "light" : "dark";
      if (window.TrustVaultTheme) {
        window.TrustVaultTheme.setPreference(this.pref);
      }
    },
    isLight() {
      return this.pref === "light";
    },
    isDark() {
      return this.pref === "dark";
    },
    btnClass(target) {
      return this.pref === target
        ? "bg-[#162236] text-[#50E3B5] border-[#50E3B5]/40"
        : "text-[#94A3B8] border-transparent hover:text-[#F8FAFC]";
    },
  }));
});

document.addEventListener("DOMContentLoaded", () => {
  const dataEl = document.getElementById("dashboard-chart-data");
  const canvas = document.getElementById("uploadActivityChart");
  if (dataEl && canvas && typeof Chart !== "undefined") {
    try {
      const parsed = JSON.parse(dataEl.textContent || "{}");
      const isoLabels = parsed.labels || [];
      const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
      const shortLabels = isoLabels.map((iso) => {
        const parts = String(iso).split("-");
        if (parts.length !== 3) return iso;
        const mIdx = parseInt(parts[1], 10) - 1;
        const day = parseInt(parts[2], 10);
        return (MONTHS[mIdx] || parts[1]) + " " + day;
      });
      const compact = window.innerWidth < 640;
      const isLight = document.documentElement.dataset.theme === "light";
      const tickColor = isLight ? "#334155" : "#CBD5E1";
      const gridColor = isLight ? "rgba(51, 65, 85, 0.12)" : "rgba(148, 163, 184, 0.1)";
      const accentColor = isLight ? "#0F766E" : "#50E3B5";
      const sharedScales = {
        y: {
          beginAtZero: true,
          ticks: {
            stepSize: 1,
            precision: 0,
            color: tickColor,
            font: { size: compact ? 10 : 11 },
            callback: (v) => (Number.isInteger(v) ? v : null),
          },
          grid: { color: gridColor },
        },
        x: {
          ticks: {
            minRotation: 0,
            maxRotation: 0,
            autoSkip: true,
            maxTicksLimit: compact ? 4 : 7,
            color: tickColor,
            font: { size: compact ? 10 : 11 },
          },
          grid: { display: false },
        },
      };
      const sharedTooltip = {
        callbacks: {
          title: (items) => (items && items.length ? isoLabels[items[0].dataIndex] || "" : ""),
        },
      };

      const uploadValues = parsed.values || [];
      const uploadEmpty = document.getElementById("upload-empty-state");
      if (uploadValues.every((v) => v === 0) && uploadEmpty && canvas.parentElement) {
        canvas.parentElement.classList.add("hidden");
        uploadEmpty.classList.remove("hidden");
      } else {
        new Chart(canvas.getContext("2d"), {
          type: "bar",
          data: {
            labels: shortLabels,
            datasets: [{ label: "Uploads", data: uploadValues, backgroundColor: "rgba(80, 227, 181, 0.35)", borderColor: "#50E3B5", borderWidth: 1, borderRadius: 4 }],
          },
          options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: sharedTooltip }, scales: sharedScales },
        });
      }

      const accessCanvas = document.getElementById("accessOutcomeChart");
      if (accessCanvas) {
        new Chart(accessCanvas.getContext("2d"), {
          type: "bar",
          data: {
            labels: shortLabels,
            datasets: [
              { label: "Success", data: parsed.access_success || [], backgroundColor: "rgba(80, 227, 181, 0.45)", borderRadius: 3 },
              { label: "Denied", data: parsed.access_denied || [], backgroundColor: "rgba(245, 158, 11, 0.55)", borderRadius: 3 },
            ],
          },
          options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { labels: { color: "#CBD5E1" } }, tooltip: sharedTooltip }, scales: sharedScales },
        });
      }

      const grantCanvas = document.getElementById("grantDistributionChart");
      const grantDist = parsed.grant_distribution || [0, 0, 0];
      const grantEmpty = document.getElementById("grant-empty-state");
      if (grantCanvas) {
        if (grantDist.every((v) => v === 0) && grantEmpty && grantCanvas.parentElement) {
          grantCanvas.parentElement.classList.add("hidden");
          grantEmpty.classList.remove("hidden");
        } else {
          new Chart(grantCanvas.getContext("2d"), {
            type: "doughnut",
            data: {
              labels: ["Active", "Revoked", "Expired"],
              datasets: [{ data: grantDist, backgroundColor: ["#50E3B5", "#EF4444", "#F59E0B"], borderColor: "#111827", borderWidth: 2 }],
            },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "bottom", labels: { color: "#CBD5E1" } } } },
          });
        }
      }
    } catch (e) {}
  }

  // Safe SVG Live Access Map renderer (DOM createElementNS + textContent only; no innerHTML)
  const mapDataEl = document.getElementById("access-map-data");
  const svg = document.getElementById("access-map-svg");
  if (mapDataEl && svg) {
    try {
      const payload = JSON.parse(mapDataEl.textContent || "{}");
      const grants = payload.grants || [];
      if (grants.length > 0) {
        const svgNS = "http://www.w3.org/2000/svg";
        const docs = [];
        const docSeen = new Set();
        const recs = [];
        const recSeen = new Set();
        grants.forEach((g) => {
          if (!docSeen.has(g.document_id)) { docSeen.add(g.document_id); docs.push({ id: g.document_id, title: g.document_title }); }
          if (!recSeen.has(g.recipient_email)) { recSeen.add(g.recipient_email); recs.push(g.recipient_email); }
        });

        const rowCount = Math.max(docs.length, recs.length, 1);
        const height = Math.max(300, rowCount * 70 + 40);
        svg.setAttribute("height", String(height));
        svg.setAttribute("viewBox", "0 0 860 " + height);

        const addEl = (tag, attrs, text) => {
          const el = document.createElementNS(svgNS, tag);
          Object.keys(attrs).forEach((k) => el.setAttribute(k, String(attrs[k])));
          if (text !== undefined) el.textContent = String(text);
          svg.appendChild(el);
          return el;
        };

        const ownerY = height / 2;
        const docPos = {};
        docs.forEach((d, i) => { docPos[d.id] = { x: 340, y: ((i + 1) * height) / (docs.length + 1) }; });
        const recPos = {};
        recs.forEach((r, i) => { recPos[r] = { x: 640, y: ((i + 1) * height) / (recs.length + 1) }; });

        docs.forEach((d) => {
          addEl("line", { x1: 170, y1: ownerY, x2: docPos[d.id].x, y2: docPos[d.id].y, stroke: "#334155", "stroke-width": 1.5 });
        });

        grants.forEach((g) => {
          const p1 = docPos[g.document_id];
          const p2 = recPos[g.recipient_email];
          if (!p1 || !p2) return;
          const color = g.status === "active" ? "#50E3B5" : (g.status === "expired" ? "#F59E0B" : "#EF4444");
          const attrs = { x1: p1.x + 150, y1: p1.y, x2: p2.x, y2: p2.y, stroke: color, "stroke-width": 2 };
          if (g.status === "revoked") attrs["stroke-dasharray"] = "5,4";
          addEl("line", attrs);
        });

        // Owner node
        addEl("rect", { x: 20, y: ownerY - 22, width: 150, height: 44, rx: 8, fill: "#162236", stroke: "#50E3B5", "stroke-width": 1.5 });
        addEl("text", { x: 95, y: ownerY + 4, fill: "#F8FAFC", "font-size": 11, "text-anchor": "middle" }, (payload.owner_email || "Owner").slice(0, 20));

        // Document nodes
        docs.forEach((d) => {
          const pos = docPos[d.id];
          addEl("rect", { x: pos.x, y: pos.y - 20, width: 150, height: 40, rx: 8, fill: "#0B1120", stroke: "#334155", "stroke-width": 1.5 });
          addEl("text", { x: pos.x + 75, y: pos.y + 4, fill: "#F8FAFC", "font-size": 11, "text-anchor": "middle" }, d.title.slice(0, 20));
        });

        // Recipient nodes
        recs.forEach((r) => {
          const pos = recPos[r];
          addEl("rect", { x: pos.x, y: pos.y - 20, width: 190, height: 40, rx: 8, fill: "#0B1120", stroke: "#334155", "stroke-width": 1.5 });
          addEl("text", { x: pos.x + 95, y: pos.y + 4, fill: "#94A3B8", "font-size": 11, "text-anchor": "middle" }, r.slice(0, 26));
        });
      }
    } catch (e) {}
  }
});
