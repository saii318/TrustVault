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
});

document.addEventListener("DOMContentLoaded", () => {
  const dataEl = document.getElementById("dashboard-chart-data");
  const canvas = document.getElementById("uploadActivityChart");
  if (!dataEl || !canvas || typeof Chart === "undefined") {
    return;
  }
  try {
    const parsed = JSON.parse(dataEl.textContent || "{}");
    new Chart(canvas.getContext("2d"), {
      type: "bar",
      data: {
        labels: parsed.labels || [],
        datasets: [
          {
            label: "Uploads",
            data: parsed.values || [],
            backgroundColor: "rgba(80, 227, 181, 0.35)",
            borderColor: "#50E3B5",
            borderWidth: 1,
            borderRadius: 4,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          y: {
            beginAtZero: true,
            ticks: { precision: 0, color: "#94A3B8" },
            grid: { color: "rgba(148, 163, 184, 0.1)" },
          },
          x: {
            ticks: { color: "#94A3B8" },
            grid: { display: false },
          },
        },
      },
    });
  } catch (e) {
    // Fail gracefully if chart JSON is absent
  }
});
