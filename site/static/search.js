// A query from the header box (?q=...) is searched on arrival.
window.addEventListener("DOMContentLoaded", function () {
  var q = new URLSearchParams(location.search).get("q");
  if (!q) return;
  customElements.whenDefined("pagefind-input").then(function () {
    var inst = window.PagefindComponents.getInstanceManager().getInstance("default");
    var box = document.querySelector("pagefind-input input");
    if (box) box.value = q;
    inst.triggerSearch(q);
  });
});
