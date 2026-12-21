(function () {
  var theme = "light";
  var density = "comfortable";
  var motion = "system";
  try {
    var prefs = JSON.parse(localStorage.getItem("riftavyr.frontend.prefs") || "{}");
    var choice = prefs.theme || "system";
    if (choice === "dark" || choice === "light") theme = choice;
    else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) theme = "dark";
    if (prefs.density === "compact") density = "compact";
    if (prefs.reducedMotion === true) motion = "reduce";
  } catch (e) {
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) theme = "dark";
  }
  var root = document.documentElement;
  root.setAttribute("data-theme", theme);
  root.setAttribute("data-density", density);
  root.setAttribute("data-motion", motion);
})();
