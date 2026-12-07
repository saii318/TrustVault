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
    buttonLabel(idleText, busyText) {
      return this.submitting ? (busyText || "Processing...") : idleText;
    },
  }));
});
