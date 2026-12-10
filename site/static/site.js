// Small enhancements; every page works without them.
(function () {
  var side = document.getElementById("side");
  var btn = document.querySelector(".navbtn");
  if (btn && side) {
    btn.addEventListener("click", function () {
      var open = document.body.classList.toggle("navopen");
      btn.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }
  var box = document.getElementById("tree-filter");
  if (!box || !side) return;
  box.hidden = false;
  var items = Array.prototype.slice.call(side.querySelectorAll(".tree li"));
  var groups = Array.prototype.slice.call(side.querySelectorAll(".tree details"));
  groups.forEach(function (d) { d._open = d.open; });
  function key(li) {
    var a = li.querySelector("a");
    return a ? a.getAttribute("data-k") : "";
  }
  box.addEventListener("input", function () {
    var q = box.value.trim().toLowerCase();
    items.forEach(function (li) { li._show = !q || key(li).indexOf(q) >= 0; });
    for (var i = items.length - 1; i >= 0; i--) {
      if (items[i]._show) {
        var p = items[i].parentElement.closest("li");
        if (p) p._show = true;
      }
    }
    items.forEach(function (li) { li.hidden = !li._show; });
    groups.forEach(function (d) { d.open = q ? true : d._open; });
  });
})();
