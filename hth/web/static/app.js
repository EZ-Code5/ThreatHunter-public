/* Small UI helpers: findings drawer, sortable tables, copy buttons. No build step. */

(function () {
  "use strict";

  function openDrawer() {
    var drawer = document.getElementById("drawer");
    var overlay = document.getElementById("drawer-overlay");
    if (!drawer || !overlay) return;
    drawer.classList.add("open");
    overlay.classList.add("open");
    drawer.setAttribute("aria-hidden", "false");
    document.body.classList.add("drawer-open");
    var close = drawer.querySelector(".drawer-close");
    if (close) close.focus();
  }

  function closeDrawer() {
    var drawer = document.getElementById("drawer");
    var overlay = document.getElementById("drawer-overlay");
    if (!drawer || !overlay) return;
    drawer.classList.remove("open");
    overlay.classList.remove("open");
    drawer.setAttribute("aria-hidden", "true");
    document.body.classList.remove("drawer-open");
  }

  window.hthOpenDrawer = openDrawer;
  window.hthCloseDrawer = closeDrawer;

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") closeDrawer();
  });

  function valueOf(cell) {
    if (!cell) return "";
    if (cell.dataset && cell.dataset.sort !== undefined) return cell.dataset.sort;
    return (cell.textContent || "").trim();
  }

  function sortTable(table, index, header) {
    var tbody = table.tBodies[0];
    if (!tbody) return;
    var direction = header.dataset.dir === "asc" ? "desc" : "asc";
    header.dataset.dir = direction;
    table.querySelectorAll("thead th").forEach(function (th) {
      if (th !== header) {
        delete th.dataset.dir;
        th.removeAttribute("aria-sort");
      }
    });
    header.setAttribute("aria-sort", direction === "asc" ? "ascending" : "descending");

    var rows = Array.prototype.slice.call(tbody.rows);
    rows.sort(function (a, b) {
      var av = valueOf(a.cells[index]);
      var bv = valueOf(b.cells[index]);
      var an = Number(String(av).replace(/[,%]/g, ""));
      var bn = Number(String(bv).replace(/[,%]/g, ""));
      var result;
      if (String(av).trim() !== "" && String(bv).trim() !== "" && !isNaN(an) && !isNaN(bn)) {
        result = an - bn;
      } else {
        result = String(av).toLowerCase().localeCompare(String(bv).toLowerCase());
      }
      return direction === "asc" ? result : -result;
    });
    rows.forEach(function (row) { tbody.appendChild(row); });
  }

  function addCopyButtons(root) {
    root.querySelectorAll("[data-copy]").forEach(function (button) {
      if (button.dataset.copyReady) return;
      button.dataset.copyReady = "1";
      var original = button.textContent;
      button.addEventListener("click", function () {
        var text = button.dataset.copy || "";
        function done() {
          button.textContent = "Copied";
          window.setTimeout(function () { button.textContent = original; }, 1200);
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done, function () {});
          return;
        }
        var area = document.createElement("textarea");
        area.value = text;
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        try { document.execCommand("copy"); done(); } catch (err) { /* ignore */ }
        document.body.removeChild(area);
      });
    });
    root.querySelectorAll("pre.guide-command").forEach(function (pre) {
      if (pre.closest(".copy-wrap")) return;
      var wrap = document.createElement("div");
      wrap.className = "copy-wrap";
      pre.parentNode.insertBefore(wrap, pre);
      wrap.appendChild(pre);
      var button = document.createElement("button");
      button.type = "button";
      button.className = "ghost small copy-btn";
      button.textContent = "Copy";
      button.addEventListener("click", function () {
        var text = pre.textContent || "";
        function done() {
          button.textContent = "Copied";
          window.setTimeout(function () { button.textContent = "Copy"; }, 1200);
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done, function () {});
          return;
        }
        var area = document.createElement("textarea");
        area.value = text;
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        try { document.execCommand("copy"); done(); } catch (err) { /* ignore */ }
        document.body.removeChild(area);
      });
      wrap.appendChild(button);
    });
  }

  function enhance(root) {
    root.querySelectorAll("table.sortable").forEach(function (table) {      if (table.dataset.sortReady) return;
      table.dataset.sortReady = "1";
      table.querySelectorAll("thead th").forEach(function (th, index) {
        th.tabIndex = 0;
        th.setAttribute("role", "button");
        th.title = "Sort by this column";
        th.addEventListener("click", function () { sortTable(table, index, th); });
        th.addEventListener("keydown", function (event) {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            sortTable(table, index, th);
          }
        });
      });
    });
    addCopyButtons(root);
  }

  document.addEventListener("DOMContentLoaded", function () {
    enhance(document);
    var filter = document.getElementById("glossary-filter");
    if (filter) {
      filter.addEventListener("input", function () {
        var query = filter.value.trim().toLowerCase();
        document.querySelectorAll(".glossary-term").forEach(function (item) {
          var haystack = item.dataset.term || "";
          item.style.display = !query || haystack.indexOf(query) !== -1 ? "" : "none";
        });
        document.querySelectorAll(".glossary-group").forEach(function (group) {
          var visible = Array.prototype.some.call(
            group.querySelectorAll(".glossary-term"),
            function (item) { return item.style.display !== "none"; }
          );
          group.style.display = visible ? "" : "none";
        });
      });
    }
  });
  document.body.addEventListener("htmx:afterSwap", function (event) {
    if (event.target) enhance(event.target);
  });
})();
