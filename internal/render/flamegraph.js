"use strict";
// Embedded in the SVG by svg.go. Variables injected from outside: width, xpad, fontSize, minWidth, total.
// Each frame is <g class="f" data-n=name data-s=start offset data-v=value data-d=depth>.
var frames, details, unzoomBtn, searchBtn, matchedTxt, curTerm = "";

function init() {
  frames = Array.prototype.slice.call(document.querySelectorAll("g.f"));
  details = document.getElementById("details");
  unzoomBtn = document.getElementById("unzoom");
  searchBtn = document.getElementById("search");
  matchedTxt = document.getElementById("matched");
  frames.forEach(function (g) {
    g.addEventListener("click", function () { zoom(g); });
    g.addEventListener("mouseover", function () {
      details.textContent = g.querySelector("title").textContent;
    });
    g.addEventListener("mouseout", function () { details.textContent = " "; });
  });
  unzoomBtn.addEventListener("click", unzoom);
  searchBtn.addEventListener("click", function () {
    if (curTerm) resetSearch(); else search();
  });
  window.addEventListener("keydown", function (e) {
    if (e.key === "Escape") { unzoom(); resetSearch(); }
    else if ((e.ctrlKey || e.metaKey) && e.key === "f") { e.preventDefault(); search(); }
  });
}

function num(g, k) { return +g.getAttribute("data-" + k); }

// The same truncation as fitText in svg.go.
function fit(g) {
  var r = g.querySelector("rect"), t = g.querySelector("text");
  var w = +r.getAttribute("width"), name = g.getAttribute("data-n");
  var m = Math.floor((w - 6) / (fontSize * 0.59));
  t.setAttribute("x", (+r.getAttribute("x") + 3).toFixed(2));
  t.textContent = m < 3 ? "" : (name.length <= m ? name : name.substring(0, m - 2) + "..");
}

// Lay out again with the value range [s0, s0+v0) as the view; frames shallower than d0 are ancestors
// of the zoomed node and drawn translucent.
function layout(s0, v0, d0) {
  var scale = (width - 2 * xpad) / v0;
  frames.forEach(function (g) {
    var s = num(g, "s"), v = num(g, "v");
    var a = Math.max(s, s0), b = Math.min(s + v, s0 + v0);
    if (b <= a || (b - a) * scale < minWidth) { g.style.display = "none"; return; }
    g.style.display = "";
    var r = g.querySelector("rect");
    r.setAttribute("x", (xpad + (a - s0) * scale).toFixed(2));
    r.setAttribute("width", ((b - a) * scale).toFixed(2));
    if (num(g, "d") < d0) g.classList.add("parent"); else g.classList.remove("parent");
    fit(g);
  });
}

function zoom(g) {
  layout(num(g, "s"), num(g, "v"), num(g, "d"));
  unzoomBtn.classList.remove("hide");
}

function unzoom() {
  layout(0, total, 0);
  unzoomBtn.classList.add("hide");
}

function resetSearch() {
  frames.forEach(function (g) {
    var r = g.querySelector("rect");
    r.setAttribute("fill", r.getAttribute("data-c"));
  });
  curTerm = "";
  searchBtn.textContent = "Search";
  matchedTxt.textContent = " ";
}

function search() {
  var term = prompt("Search (regular expression):", curTerm);
  if (term === null) return;
  resetSearch();
  if (!term) return;
  var re;
  try { re = new RegExp(term); } catch (e) { alert("Invalid regex: " + e.message); return; }
  var iv = [];
  frames.forEach(function (g) {
    if (!re.test(g.getAttribute("data-n"))) return;
    g.querySelector("rect").setAttribute("fill", "rgb(230,0,230)");
    iv.push([num(g, "s"), num(g, "s") + num(g, "v")]);
  });
  // Merge overlapping ranges, so a match in both an ancestor and a descendant is not counted twice.
  iv.sort(function (a, b) { return a[0] - b[0]; });
  var sum = 0, end = -1;
  iv.forEach(function (x) {
    if (x[0] >= end) { sum += x[1] - x[0]; end = x[1]; }
    else if (x[1] > end) { sum += x[1] - end; end = x[1]; }
  });
  curTerm = term;
  searchBtn.textContent = "Reset Search";
  matchedTxt.textContent = "Matched: " + (100 * sum / total).toFixed(2) + "%";
}
