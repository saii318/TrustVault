(function () {
  var STORAGE_KEY = "trustvault_theme";

  function normalizeTheme(pref) {
    return pref === "light" ? "light" : "dark";
  }

  function applyTheme(pref) {
    var effective = normalizeTheme(pref);
    var root = document.documentElement;
    root.dataset.themePref = effective;
    root.dataset.theme = effective;
    root.style.colorScheme = effective;
  }

  var saved = "dark";
  try {
    var raw = localStorage.getItem(STORAGE_KEY);
    if (raw === "light" || raw === "dark") {
      saved = raw;
    } else if (raw === "system") {
      saved = "dark";
      localStorage.setItem(STORAGE_KEY, "dark");
    }
  } catch (e) {}

  applyTheme(saved);

  window.TrustVaultTheme = {
    STORAGE_KEY: STORAGE_KEY,
    getPreference: function () {
      return normalizeTheme(document.documentElement.dataset.themePref);
    },
    setPreference: function (pref) {
      var next = normalizeTheme(pref);
      try {
        localStorage.setItem(STORAGE_KEY, next);
      } catch (e) {}
      applyTheme(next);
    },
  };
})();
