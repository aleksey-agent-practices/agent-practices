/* Report cards renderer v1. Data in, DOM out. Never uses innerHTML on spec data. */
(function () {
  "use strict";
  var ST = { ok: 1, wait: 1, block: 1, info: 1 };
  function st(s) { return ST[s] ? s : "info"; }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = String(text);
    return e;
  }
  function add(p) { for (var i = 1; i < arguments.length; i++) if (arguments[i]) p.appendChild(arguments[i]); return p; }
  // The builder emits canonical URLs. Refuse ambiguous raw input even when called separately.
  function safeUrl(u) {
    try {
      var parsed = new URL(u);
      return parsed.protocol === "https:" && !parsed.username && !parsed.password && parsed.href === u ? u : null;
    } catch { return null; }
  }
  function link(label, url) {
    var u = safeUrl(url); if (!u) return el("span", null, label);
    var a = el("a", null, label); a.href = u; a.target = "_blank"; a.rel = "noopener noreferrer"; return a;
  }
  function pill(label, s) { return el("span", "pill s-" + st(s), label); }
  function box(title) { var b = el("div", "nc-b"); if (title) add(b, el("div", "nc-t", title)); return b; }
  function copyText(t, btn) {
    function ok() { btn.textContent = "Copied"; setTimeout(function () { btn.textContent = "Copy"; }, 1500); }
    function legacy() {
      var ta = el("textarea"); ta.value = t; ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.select();
      try { document.execCommand("copy") ? ok() : (btn.textContent = "Tap text"); } catch (e) { btn.textContent = "Tap text"; }
      ta.remove();
    }
    try { navigator.clipboard.writeText(t).then(ok, legacy); } catch (e) { legacy(); }
  }
  function cmd(text) {
    var w = el("div", "cmd"), pre = el("pre", null, text), b = el("button", null, "Copy");
    b.type = "button"; b.addEventListener("click", function () { copyText(text, b); });
    return add(w, pre, b);
  }
  function list(items, cls) { var u = el("ul", cls || "plain"); (items || []).forEach(function (t) { add(u, el("li", null, t)); }); return u; }

  var R = {};
  R.verdict = function (b) {
    var d = el("div", "nc-b verdict s-" + st(b.status));
    add(d, el("div", "vl", b.label), el("div", "vt", b.text));
    if (b.counts && b.counts.length) {
      var c = el("div", "counts");
      b.counts.forEach(function (x) { var s = el("span", "count s-" + st(x.status)); add(s, el("b", null, x.n), el("span", null, x.label)); add(c, s); });
      add(d, c);
    }
    return d;
  };
  R.pills = function (b) { var d = el("div", "pills"); b.items.forEach(function (p) { add(d, pill(p.label, p.status)); }); return d; };
  R.checklist = function (b) {
    var d = box(b.title);
    if (!b.items.length) { add(d, pill(b.empty || "Nothing needs you", "ok")); return d; }
    var ol = el("ol", "steps");
    b.items.forEach(function (it) {
      var li = el("li", it.done ? "done" : null), body = el("div");
      add(body, el("div", null, it.text));
      if (it.machine || it.dir) {
        var w = el("div", "where", it.machine ? "Runs on " + it.machine + (it.dir ? " in " : "") : "In ");
        if (it.dir) add(w, el("code", null, it.dir));
        add(body, w);
      }
      if (it.cmd) add(body, cmd(it.cmd));
      if (it.link) add(body, add(el("div", "where"), link(it.link.label + " ↗", it.link.url)));
      add(li, body); add(ol, li);
    });
    return add(d, ol);
  };
  R.decision = function (b) {
    var d = box(b.n + ". " + b.question);
    b.options.forEach(function (o) {
      var r = el("div", "opt" + (o.rec ? " rec" : "")), k = el("div", "key", b.n + o.key), t = el("div");
      var line = el("div", null, o.text); if (o.rec) add(line, el("span", "rectag", "RECOMMENDED"));
      add(t, line); if (o.effect) add(t, el("div", "eff", o.effect));
      add(d, add(r, k, t));
    });
    var f = [b.default && "Default: " + b.default, b.deadline && "By " + b.deadline].filter(Boolean).join(" · ");
    return add(d, f && el("div", "foot", f));
  };
  var PRV = { safe: ["SAFE TO MERGE", "ok"], look: ["NEEDS YOUR LOOK", "wait"], dont: ["DO NOT MERGE", "block"] };
  var RISK = { low: "ok", medium: "wait", high: "block" };
  R.pr_review = function (b) {
    var d = el("div", "nc-b"), v = PRV[b.verdict] || ["?", "info"];
    var h = el("div", "pr-head");
    add(h, pill(v[0], v[1]), pill("risk " + b.risk, RISK[b.risk]), el("span", "where", b.repo + " #" + b.number));
    add(d, h, safeUrl(b.url) ? add(el("div"), link(b.title, b.url)) : el("div", "nc-t", b.title));
    if (b.risk_why) add(d, el("div", "eff", "Why " + b.risk + ": " + b.risk_why));
    if (b.check) { var c = el("div", "check"); add(c, el("b", null, "The one thing to check: ")); c.appendChild(document.createTextNode(b.check)); add(d, c); }
    if (b.changed && b.changed.length) add(d, el("div", "lbl", "What changed"), list(b.changed));
    if (b.verified && b.verified.length) add(d, el("div", "lbl", "Verified"), list(b.verified));
    if (b.not_verified && b.not_verified.length) add(d, el("div", "lbl", "Not verified"), list(b.not_verified));
    if (b.files) {
      var g = el("div", "grid3");
      [["read", "Read", "block"], ["skim", "Skim", "wait"], ["skip", "Skip", "info"]].forEach(function (k) {
        var fl = b.files[k[0]]; if (!fl || !fl.length) return;
        var col = el("div", "col s-" + k[2]), h4 = el("h4", null, k[1] + " (" + fl.length + ")"); h4.style.color = "var(--s)";
        add(col, h4, list(fl.map(function (f) { return f.path + (f.lines ? " " + f.lines : ""); }), " "));
        add(g, col);
      });
      add(d, g);
    }
    return d;
  };
  R.funnel = function (b) {
    var d = box(b.title), f = el("div", "funnel");
    var max = Math.max.apply(null, b.stages.map(function (s) { return s.n; }).concat([1]));
    b.stages.forEach(function (s) {
      var row = el("div", "fr"), lab = el("div", null, s.label), bar = el("div", "bar s-" + st(s.status || (s.stuck ? "wait" : "info")));
      var fill = el("i"); fill.style.width = Math.max(2, Math.round(100 * s.n / max)) + "%";
      add(bar, fill, el("span", null, s.n + (s.stuck ? " · " + s.stuck + " stuck" : "") + (s.note ? " · " + s.note : "")));
      add(f, add(row, lab, bar));
    });
    return add(d, f);
  };
  R.table = function (b) {
    var d = box(b.title), w = el("div", "tw"), t = el("table", "t"), tr = el("tr");
    b.columns.forEach(function (c) { add(tr, el("th", null, c)); }); add(t, add(el("thead"), tr));
    var tb = el("tbody");
    b.rows.forEach(function (r) {
      var row = el("tr");
      r.forEach(function (c) { var td = el("td"); if (c && typeof c === "object") add(td, pill(c.text, c.status)); else td.textContent = String(c); add(row, td); });
      add(tb, row);
    });
    return add(d, add(w, add(t, tb)));
  };
  R.gauges = function (b) {
    var d = box(b.title || "Limits");
    b.items.forEach(function (g) {
      var row = el("div", "gauge"), lab = el("div"); add(lab, el("div", null, g.label));
      var meta = [g.window, g.resets ? "resets " + g.resets : null].filter(Boolean).join(" · "); if (meta) add(lab, el("div", "meta", meta));
      var has = typeof g.pct === "number" && !g.unknown;
      var s = !has ? "info" : g.pct < 60 ? "ok" : g.pct < 85 ? "wait" : "block";
      var bar = el("div", "bar s-" + s), fill = el("i"); fill.style.width = (has ? Math.max(2, g.pct) : 0) + "%";
      add(bar, fill, el("span", null, has ? Math.round(g.pct) + "% used" : "no data: " + (g.unknown || "unknown")));
      add(d, add(row, lab, bar));
    });
    return d;
  };
  R.timeline = function (b) {
    var d = box(b.title), u = el("ul", "tl");
    b.events.forEach(function (e) { var li = el("li", "s-" + st(e.status)); add(li, el("div", "at", e.at), el("div", null, e.text)); add(u, li); });
    return add(d, u);
  };
  R.diff = function (b) {
    var tot = b.files.reduce(function (a, f) { return [a[0] + f.add, a[1] + f.del]; }, [0, 0]);
    var d = box((b.title || "Diff") + " · " + b.files.length + " files · +" + tot[0] + " −" + tot[1]), g = el("div", "df");
    b.files.forEach(function (f) {
      var p = el("span", null, f.path); if (f.kind) { p.appendChild(document.createTextNode(" ")); add(p, pill(f.kind, { read: "block", skim: "wait", skip: "info" }[f.kind])); }
      add(g, p, el("span", "add", "+" + f.add), el("span", "del", "−" + f.del));
    });
    return add(d, g);
  };
  R.evidence = function (b) {
    var d = el("details", "nc-b"); if (b.open) d.open = true;
    var v = b.items.filter(function (i) { return i.verified; }).length;
    add(d, el("summary", null, (b.title || "Evidence") + " · " + v + " verified, " + (b.items.length - v) + " unverified"));
    b.items.forEach(function (i) {
      var r = el("div", "ev"); add(r, pill(i.verified ? "verified" : "unverified", i.verified ? "ok" : "wait"), el("div", null, i.claim));
      if (i.source) add(r, el("div", "src", i.source));
      add(d, r);
    });
    return d;
  };
  R.owner_action = function (b) {
    return add(box(b.title), b.text && el("div", null, b.text),
      el("div", "where", "You do it" + (b.machine ? " on " + b.machine : "")),
      b.link && add(el("div", "where"), link(b.link.label + " ↗", b.link.url)));
  };
  R.text = function (b) { return el("div", null, b.text); };
  R.section = function (b) {
    var d = el("details", "nc-b"); if (!b.collapsed) d.open = true;
    add(d, el("summary", null, b.title));
    var s = el("div", "sec"); b.blocks.forEach(function (x) { add(s, block(x)); }); return add(d, s);
  };
  function block(b) {
    try { var f = R[b && b.type]; return f ? f(b) : el("div", "err", "Unknown component: " + (b && b.type)); }
    catch (e) { return el("div", "err", "Could not draw " + (b && b.type) + ": " + e.message); }
  }
  function render(spec, mount) {
    var root = el("div", "nc");
    if (spec.title || spec.generated || spec.source) {
      var h = el("div", "nc-h"); add(h, el("span", null, spec.title || ""), el("span", null, [spec.generated, spec.source].filter(Boolean).join(" · ")));
      add(root, h);
    }
    (spec.blocks || []).forEach(function (b) { add(root, block(b)); });
    mount.appendChild(root);
  }
  window.ReportCards = { render: render };
  document.querySelectorAll('script[type="application/json"][data-report-card]').forEach(function (s) {
    var m = el("div"); s.parentNode.insertBefore(m, s);
    try { render(JSON.parse(s.textContent), m); } catch (e) { add(m, el("div", "err", "Bad card JSON: " + e.message)); }
  });
})();
