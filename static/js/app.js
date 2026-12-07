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
});
