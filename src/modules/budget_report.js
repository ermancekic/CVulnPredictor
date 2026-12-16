{
  const B = JSON.parse(document.getElementById("budget-data").textContent);
  const $ = (id) => document.getElementById(id);
  const metrics = Object.keys(B.families);
  const projects = Object.keys(B.projects);
  const state = { i: B.budgets.indexOf(B.start), unit: "functions", metric: document.querySelector(".metric").value };
  const UNIT = { functions: "functions", lines: "lines of code" };
  const curve = (metric) => B.units[state.unit][metric];
  const budget = () => B.budgets[state.i];
  const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
  const esc = (s) => s.replace(/[&<>"]/g, (c) => "&#" + c.charCodeAt(0) + ";");
  const round = (v, digits) => Number(v.toPrecision(digits)).toLocaleString("en");
  const pct = (v, digits = 2) => (v > 0.995 && v < 1 ? ">99" : round(v * 100, digits)) + "%";
  const points = (v) => (v > 0 ? "+" : v < 0 ? "−" : "±") + Math.abs(v * 100).toFixed(1);
  const verdict = (c) => (c.gain_low[state.i] > 0 ? "win" : c.gain_high[state.i] < 0 ? "lose" : "");
  const nice = (v) => [0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.25, 0.5].find((step) => step >= v) ?? 1;
  const calm = matchMedia("(prefers-reduced-motion: reduce)");

  // summary: the budget as a share of 1,024 squares, the vulnerabilities found as a share of 100
  $("spent").innerHTML = "<i></i>".repeat(1024);
  $("reached").innerHTML = "<i></i>".repeat(100);
  const fill = (id, share) => {
    const cells = $(id).children;
    const n = share > 0 ? Math.max(1, Math.round(share * cells.length)) : 0;
    for (let k = 0; k < cells.length; k++) cells[k].classList.toggle("full", k < n);
  };
  let shown = 0;
  let frame = 0;
  const count = (target) => {  // the large number runs to its new value
    cancelAnimationFrame(frame);
    const from = shown;
    const start = performance.now();
    const step = (now) => {
      const t = calm.matches ? 1 : clamp((now - start) / 350, 0, 1);
      shown = from + (target - from) * (1 - (1 - t) ** 3);
      $("hero").textContent = pct(t < 1 ? shown : target);
      if (t < 1) frame = requestAnimationFrame(step);
    };
    frame = requestAnimationFrame(step);
  };
  const summary = () => {
    const c = curve(state.metric);
    const found = c.found[state.i];
    const unit = UNIT[state.unit];
    const amount = Math.round(budget() * B.typical[state.unit]);
    fill("spent", budget());
    fill("reached", found);
    $("spent-label").textContent = pct(budget()) + " of the " + unit
      + (amount ? ", " + amount.toLocaleString("en") + " in a typical case" : "");
    $("reached-label").textContent = pct(found) + " of the vulnerabilities";
    count(found);
    $("sentence").innerHTML = "of the vulnerabilities lie in the " + pct(budget()) + " of the " + unit
      + " with the highest <b>" + esc(state.metric) + "</b>.";
    const chips = [round(found / budget(), 2) + "× random choice",
      "95% interval " + pct(c.found_low[state.i]) + " to " + pct(c.found_high[state.i])];
    if (state.metric !== B.baseline) {
      const v = verdict(c);
      const sign = { win: "▲", lose: "▼", "": "≈" }[v];
      const gain = points(c.gain[state.i]) + " points vs. lines of code";
      chips.push('<b class="' + v + '">' + sign + " " + gain + "</b>" + (v ? "" : ", may be chance"));
    }
    $("chips").innerHTML = chips.map((chip) => "<span>" + chip + "</span>").join("");
  };

  // ranking: one row per metric that moves to its rank
  const ROW = 28;
  $("rows").style.height = metrics.length * ROW + "px";
  const rows = Object.fromEntries(metrics.map((metric) => {
    const row = document.createElement("button");
    row.type = "button";
    row.dataset.pick = metric;
    row.innerHTML = '<span class="rank"></span><span class="name"></span><span class="plot"><i class="bar"></i>'
      + '<i class="random"></i><i class="locline"></i><i class="ci"></i></span><span class="num"></span>'
      + '<span class="plot diff"><i class="zero"></i><i class="ci"></i><i class="dot"></i></span><span class="gain"></span>';
    row.querySelector(".name").textContent = metric;
    $("rows").append(row);
    return [metric, row];
  }));
  const span = (el, low, high) => {
    el.style.left = low * 100 + "%";
    el.style.width = (high - low) * 100 + "%";
  };
  const race = () => {
    const order = [...metrics].sort((a, b) => curve(b).found[state.i] - curve(a).found[state.i]);
    const top = Math.max(...metrics.map((m) => curve(m).found_high[state.i]), budget());
    const step = nice(top / 5);
    const max = Math.min(1, Math.ceil(top / step - 1e-9) * step);
    const lowest = Math.min(...metrics.map((m) => curve(m).gain_low[state.i]), -0.005);
    const highest = Math.max(...metrics.map((m) => curve(m).gain_high[state.i]), 0.005);
    const stride = nice((highest - lowest) / 4);
    const from = Math.floor(lowest / stride) * stride;
    const to = Math.ceil(highest / stride) * stride;
    const at = (v) => v / max;
    const side = (v) => (v - from) / (to - from);
    order.forEach((metric, rank) => {
      const c = curve(metric);
      const row = rows[metric];
      const isBaseline = metric === B.baseline;
      const classes = ["racerow", verdict(c), metric === state.metric ? "sel" : "", isBaseline ? "loc" : ""];
      row.className = classes.filter(Boolean).join(" ");
      row.setAttribute("aria-pressed", metric === state.metric);
      row.style.transform = "translateY(" + rank * ROW + "px)";
      row.querySelector(".rank").textContent = rank + 1;
      row.querySelector(".num").textContent = pct(c.found[state.i]);
      row.querySelector(".bar").style.width = at(c.found[state.i]) * 100 + "%";
      row.querySelector(".random").style.left = at(budget()) * 100 + "%";
      row.querySelector(".locline").style.left = at(curve(B.baseline).found[state.i]) * 100 + "%";
      span(row.querySelector(".ci"), at(c.found_low[state.i]), at(c.found_high[state.i]));
      span(row.querySelector(".diff .ci"), side(c.gain_low[state.i]), side(c.gain_high[state.i]));
      row.querySelector(".dot").style.left = side(c.gain[state.i]) * 100 + "%";
      row.querySelector(".zero").style.left = side(0) * 100 + "%";
      row.querySelector(".dot").style.display = isBaseline ? "none" : "";
      row.querySelector(".gain").textContent = isBaseline ? "" : points(c.gain[state.i]);
      row.dataset.tip = metric + "\n" + B.definitions[metric] + "\nFinds " + pct(c.found[state.i]) + " ("
        + pct(c.found_low[state.i]) + " to " + pct(c.found_high[state.i]) + ")" + (isBaseline ? "" : "\n"
        + points(c.gain[state.i]) + " points vs. lines of code (" + points(c.gain_low[state.i]) + " to "
        + points(c.gain_high[state.i]) + ")");
    });
    const range = (low, high, by) => Array.from({ length: Math.round((high - low) / by) + 1 }, (_, k) => low + k * by);
    const tick = (left, text) => '<span style="left:' + left * 100 + '%">' + text + "</span>";
    $("race-axis").innerHTML = "<b>Vulnerabilities found</b>" + range(0, max, step).map((v) => tick(at(v), pct(v))).join("");
    $("gain-axis").innerHTML = "<b>Points vs. lines of code</b>" + range(from, to, stride).map((v) =>
      tick(side(v), (v > 1e-9 ? "+" : v < -1e-9 ? "−" : "") + round(Math.abs(v) * 100, 2))).join("");
  };

  // curves and projects share the budget axis
  const W = 880;
  const LEFT = 56;
  const RIGHT = 24;
  const lo = Math.log10(B.budgets[0]);
  const sx = (b) => LEFT + (1 - Math.log10(Math.max(b, B.budgets[0])) / lo) * (W - LEFT - RIGHT);
  const axis = (top, bottom) => [0.0001, 0.001, 0.01, 0.1, 1].map((b) =>
    '<line class="grid" x1="' + sx(b) + '" x2="' + sx(b) + '" y1="' + top + '" y2="' + bottom + '"/><text x="' + sx(b)
    + '" y="' + (bottom + 18) + '" text-anchor="middle">' + pct(b) + "</text>").join("")
    + '<text class="axisname" x="' + (LEFT + W - RIGHT) / 2 + '" y="' + (bottom + 38) + '" text-anchor="middle"></text>';
  const nearest = (x) => B.budgets.reduce((best, b, k) =>
    (Math.abs(sx(b) - x) < Math.abs(sx(B.budgets[best]) - x) ? k : best), 0);

  const TOP = 14;
  const BOTTOM = 390;
  const sy = (v) => BOTTOM - v * (BOTTOM - TOP);
  const path = (values) => "M" + values.map((v, k) => sx(B.budgets[k]).toFixed(1) + "," + sy(v).toFixed(1)).join("L");
  $("curve").innerHTML = axis(TOP, BOTTOM) + [0, 0.25, 0.5, 0.75, 1].map((v) =>
    '<line class="grid" x1="' + LEFT + '" x2="' + (W - RIGHT) + '" y1="' + sy(v) + '" y2="' + sy(v) + '"/><text x="'
    + (LEFT - 8) + '" y="' + (sy(v) + 4) + '" text-anchor="end">' + v * 100 + "%</text>").join("")
    + '<text transform="translate(12 ' + (TOP + BOTTOM) / 2 + ') rotate(-90)" text-anchor="middle">Vulnerabilities found'
    + "</text>" + metrics.map(() => '<path class="ctx"/>').join("") + '<path class="band"/><path class="random" d="'
    + path(B.budgets) + '"/><path class="loc"/><path class="sel"/><g id="line"><line class="budgetline" y1="' + TOP
    + '" y2="' + BOTTOM + '"/><circle class="handle" cy="' + BOTTOM + '" r="6"/></g>'
    + '<circle class="marker" id="dot-loc" r="6"/><circle class="marker" id="dot-sel" r="6"/>'
    + '<text class="value" id="value-loc"></text><text class="value" id="value-sel"></text>';
  const contexts = $("curve").querySelectorAll(".ctx");
  const place = (name, value, above, color) => {
    const x = sx(budget());
    const right = x > W - 120;
    $("dot-" + name).setAttribute("cx", x);
    $("dot-" + name).setAttribute("cy", sy(value));
    $("dot-" + name).style.fill = color;
    const label = $("value-" + name);
    label.setAttribute("x", x + (right ? -12 : 12));
    label.setAttribute("y", clamp(sy(value) + (above ? -8 : 18), TOP + 10, BOTTOM - 6));
    label.setAttribute("text-anchor", right ? "end" : "start");
    label.textContent = pct(value);
  };
  const curves = () => {
    const c = curve(state.metric);
    const base = curve(B.baseline);
    const svg = $("curve");
    metrics.forEach((m, k) => contexts[k].setAttribute("d", path(curve(m).found)));
    svg.querySelector(".loc").setAttribute("d", path(base.found));
    svg.querySelector(".sel").setAttribute("d", path(c.found));
    const back = B.budgets.map((b, k) => sx(b).toFixed(1) + "," + sy(c.found_low[k]).toFixed(1)).reverse();
    svg.querySelector(".band").setAttribute("d", path(c.found_high) + "L" + back.join("L") + "Z");
    for (const el of $("line").children) for (const a of ["x1", "x2", "cx"]) el.setAttribute(a, sx(budget()));
    const same = state.metric === B.baseline;
    const above = c.found[state.i] >= base.found[state.i];
    place("sel", c.found[state.i], above, "var(--sel)");
    place("loc", base.found[state.i], !above, "var(--loc)");
    $("value-loc").style.display = $("dot-loc").style.display = same ? "none" : "";
    document.querySelector("[data-name]").textContent = state.metric;
    document.querySelector("[data-name]").previousSibling.className = same ? "key loc" : "key accent";
    document.querySelector("[data-baseline]").style.display = same ? "none" : "";
    for (const name of document.querySelectorAll(".axisname")) {
      name.textContent = "Budget: share of the " + UNIT[state.unit] + " (log scale)";
    }
  };
  $("curve").tipAt = (p) => {
    const k = nearest(p.x);
    const line = (name, v) => name + ": " + pct(v);
    return [pct(B.budgets[k]) + " of the " + UNIT[state.unit], line(state.metric, curve(state.metric).found[k]),
      ...(state.metric === B.baseline ? [] : [line(B.baseline, curve(B.baseline).found[k])]),
      line("random choice", B.budgets[k])].join("\n");
  };

  // projects: one dot per project and lane, packed around the middle of the lane without overlaps
  const LANES = [130, 320];
  const END = 420;
  const largest = Math.max(...Object.values(B.projects));
  const radius = projects.map((p) => 3 + 9 * Math.sqrt(B.projects[p] / largest));
  const named = projects.map((_, k) => k).sort((a, b) => radius[b] - radius[a]).slice(0, 4);  // the largest ones
  $("swarm").innerHTML = '<g id="swarm-axis">' + axis(30, END) + '<line class="budgetline" id="swarm-line" y1="30" y2="'
    + END + '"/></g>' + LANES.map((y, lane) => '<g class="lane" style="--lane: var(--' + (lane ? "loc" : "sel") + ')">' + radius.map((r, k) =>
      '<circle r="' + r.toFixed(1) + '"/>').join("") + named.map((k) => '<text class="dotname" text-anchor="middle">'
      + esc(projects[k]) + "</text>").join("") + '</g><text class="lanename" id="lane-' + lane + '" x="' + (LEFT + 6)
      + '" y="' + (y - 88) + '"></text>').join("");
  const dots = [...$("swarm").querySelectorAll(".lane")].map((lane) => [...lane.querySelectorAll("circle")]);
  const names = [...$("swarm").querySelectorAll(".lane")].map((lane) => [...lane.querySelectorAll("text")]);
  const spots = [[], []];
  const pack = (needed, lane) => {
    const placed = [];
    const order = projects.map((_, k) => k).sort((a, b) => radius[b] - radius[a] || needed[a] - needed[b]);
    for (const k of order) {
      const x = sx(needed[k]);
      const r = radius[k];
      const near = placed.filter((q) => Math.abs(q.x - x) < q.r + r + 1);
      const free = (y) => near.every((q) => (q.x - x) ** 2 + (q.y - y) ** 2 >= (q.r + r + 0.5) ** 2);
      let y = 0;
      for (let d = 0; d < 80 && !free(y); d++) y = (d % 2 ? -1 : 1) * Math.ceil((d + 1) / 2) * 2;
      placed.push({ x, y, r });
      spots[lane][k] = { x, y: LANES[lane] + y };
      dots[lane][k].style.transform = "translate(" + x.toFixed(1) + "px," + (LANES[lane] + y).toFixed(1) + "px)";
    }
  };
  const lanes = () => (state.metric === B.baseline ? [state.metric] : [state.metric, B.baseline]);
  const arrange = () => {
    const unused = lanes().length > 1 ? 0 : LANES[1] - LANES[0];  // the lines of code need no second lane to compare with
    dots[1].forEach((dot) => { dot.style.display = unused ? "none" : ""; });
    $("swarm").setAttribute("viewBox", "0 0 " + W + " " + (END + 50 - unused));
    $("swarm-axis").setAttribute("transform", "translate(0 " + -unused + ")");
    lanes().forEach((metric, lane) => pack(curve(metric).needed, lane));
    names.forEach((texts, lane) => {
      const taken = [];
      texts.forEach((text, n) => {
        const spot = spots[lane][named[n]];
        const free = lane < lanes().length && taken.every((q) => Math.abs(q.x - spot.x) > 90 || Math.abs(q.y - spot.y) > 24);
        text.style.display = free ? "" : "none";
        if (!free) return;
        taken.push(spot);
        text.style.transform = "translate(" + spot.x + "px," + (spot.y - radius[named[n]] - 4) + "px)";
      });
    });
    const body = projects.map((p, k) => [p, k]).sort((a, b) => B.projects[b[0]] - B.projects[a[0]]).map(([p, k]) =>
      "<tr><td>" + esc(p) + "</td><td>" + B.projects[p] + "</td>"
      + lanes().map((m) => "<td>" + pct(curve(m).needed[k]) + "</td>").join("") + "</tr>").join("");
    $("project-table").innerHTML = '<table class="nums"><thead><tr><th>Project</th><th>Cases</th>'
      + lanes().map((m) => "<th>" + esc(m) + "</th>").join("") + "</tr></thead><tbody>" + body + "</tbody></table>";
  };
  const reach = () => {
    for (const lane of [0, 1]) {
      const metric = lanes()[lane];
      const needed = metric ? curve(metric).needed : [];
      dots[lane].forEach((dot, k) => dot.classList.toggle("in", needed[k] <= budget()));
      const inside = needed.filter((v) => v <= budget()).length;
      $("lane-" + lane).textContent = metric ? metric + ": " + inside.toLocaleString("en") + " of "
        + projects.length.toLocaleString("en") + " projects within " + pct(budget()) : "";
    }
    for (const a of ["x1", "x2"]) $("swarm-line").setAttribute(a, sx(budget()));
  };
  const heat = (k) => dots.forEach((lane) => lane.forEach((dot, i) => dot.classList.toggle("hot", i === k)));
  $("swarm").addEventListener("pointerleave", () => heat(-1));
  $("swarm").tipAt = (p) => {
    let best = 400;
    let k = -1;
    lanes().forEach((_, lane) => spots[lane].forEach((spot, i) => {
      const d = (spot.x - p.x) ** 2 + (spot.y - p.y) ** 2;
      if (d < best) [best, k] = [d, i];
    }));
    heat(k);
    if (k < 0) return null;
    const cases = B.projects[projects[k]];
    return [projects[k] + ", " + cases + (cases > 1 ? " cases" : " case"),
      ...lanes().map((m) => m + ": " + pct(curve(m).needed[k]))].join("\n");
  };

  const slider = $("budget");
  slider.max = B.budgets.length - 1;
  const setBudget = (i) => {
    state.i = i;
    slider.value = i;
    $("budget-value").textContent = pct(budget());
    slider.setAttribute("aria-valuetext", pct(budget()) + " of the " + UNIT[state.unit]);
    summary();
    race();
    curves();
    reach();
  };
  const selectMetric = (metric) => {
    state.metric = metric;
    document.documentElement.style.setProperty("--sel", metric === B.baseline ? "var(--loc)" : "var(--accent)");
    arrange();
    setBudget(state.i);
  };
  slider.addEventListener("input", () => setBudget(+slider.value));
  document.addEventListener("pick", (e) => selectMetric(e.detail));
  addEventListener("change", (e) => {
    if (e.target.name !== "unit") return;
    state.unit = e.target.value;
    select("unit", state.unit);
    selectMetric(state.metric);
  });
  const drag = (e) => setBudget(
    nearest(new DOMPoint(e.clientX, e.clientY).matrixTransform($("curve").getScreenCTM().inverse()).x));
  $("curve").addEventListener("pointerdown", (e) => {
    $("curve").setPointerCapture(e.pointerId);
    drag(e);
  });
  $("curve").addEventListener("pointermove", (e) => e.buttons && drag(e));
  selectMetric(state.metric);
}
