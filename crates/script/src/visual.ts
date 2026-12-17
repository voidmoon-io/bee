// Bee visual builders for PsychoScript.
//
// This prelude is prepended to a `render` tool script. It mirrors the legacy Monty
// (`src/python/visual.py`) builder surface so the same drawing vocabulary works in TypeScript, but
// it is ordinary JavaScript: no imports, no host access, and no way to call a tool. Rust validates
// the finished `RenderOutcome` exactly as it does for Python (caps, fit checks, the visual gate).
//
// The script ends by calling render(widget), render_to(id, widget), or render_fullscreen(widget);
// the worker appends `return __bee_output;` after the user's source.

var __bee_output = {
  inline: null,
  inline_effect: null,
  overlay: null,
  panel_ops: [],
  render_calls: 0,
};

function __bee_copy(value) {
  return JSON.parse(JSON.stringify(value));
}

function __bee_spec(widget) {
  var value = __bee_copy(widget.data);
  if (value.kind === "animation") {
    return { kind: "sprite", spec: value.spec.frames[0] };
  }
  return value;
}

function __bee_color(value) {
  if (value === null || value === undefined || value === "transparent") return null;
  if (typeof value !== "string" || value.length !== 7 || value.charAt(0) !== "#") {
    throw new Error("invalid hex color");
  }
  var rgb = [
    parseInt(value.slice(1, 3), 16),
    parseInt(value.slice(3, 5), 16),
    parseInt(value.slice(5, 7), 16),
  ];
  for (var i = 0; i < 3; i += 1) {
    if (isNaN(rgb[i])) throw new Error("invalid hex color");
  }
  return rgb;
}

function __bee_widget(kind, fields) {
  var data = { kind: kind };
  Object.keys(fields || {}).forEach(function (key) {
    data[key] = fields[key];
  });
  var w = {
    data: data,
    transition: null,
    colors: null,
  };

  w.effect = function (value) {
    w.transition = value;
  };
  w.color = function (value) {
    w.data[w.data.kind === "text" ? "style" : "color"] = value;
  };
  w.style = function (value) {
    w.color(value);
  };
  w.bold = function () {
    w.data.bold = true;
  };
  w.dim = function () {
    w.data.dim = true;
  };
  w.label = function (value) {
    w.data.label = value;
  };
  w.x_label = function (value) {
    w.data.x_label = value;
  };
  w.y_label = function (value) {
    w.data.y_label = value;
  };
  w.bar = function (label, value) {
    w.data.bars.push({ label: label, value: Math.trunc(value) });
  };
  w.series = function (label) {
    var points = [];
    w.data.series.push({ label: label, points: points });
    return {
      point: function (x, y) {
        points.push({ x: x, y: y });
      },
    };
  };
  w.header = function (values) {
    w.data.headers = values.map(String);
  };
  w.row = function (first, second) {
    if (w.data.kind === "heatmap") {
      w.data.rows.push({ label: first, values: second });
    } else {
      w.data.rows.push({ cells: first.map(String), color: second });
    }
  };
  w.row_colored = function (values, color) {
    w.row(values, color);
  };
  w.clone = function () {
    return __bee_widget(w.data.kind, __bee_copy(w.data));
  };
  w.passed = function (label) {
    w.data.dots.push({ label: label, state: "pass" });
  };
  w.fail = function (label) {
    w.data.dots.push({ label: label, state: "fail" });
  };
  w.skip = function (label) {
    w.data.dots.push({ label: label, state: "skip" });
  };
  w.line = function (text, level) {
    w.data.lines.push({ text: text, level: level === undefined ? null : level });
  };
  w.max_rows = function (value) {
    w.data.max_rows = Math.max(1, Math.min(100, Math.trunc(value)));
  };
  w.metric = function (name) {
    w.data.metrics.push(String(name));
  };
  // Waterfall span builder
  w.span_item = function (label, start_ms, duration_ms, status, detail) {
    w.data.spans.push({
      label: String(label),
      start_ms: Number(start_ms),
      duration_ms: Number(duration_ms),
      status: status === undefined ? null : status,
      detail: detail === undefined ? null : detail,
    });
  };
  // StatBoard KPI builder
  w.stat = function (label, value, delta, color, spark) {
    w.data.stats.push({
      label: String(label),
      value: String(value),
      delta: delta === undefined ? null : delta,
      color: color === undefined ? null : color,
      spark: Array.isArray(spark)
        ? spark.map(function (v) {
            return Math.max(0, Math.trunc(v));
          })
        : [],
    });
  };
  // Diff line builders
  w.hunk = function (text) {
    w.data.lines.push({ kind: "hunk", text: String(text) });
  };
  w.add_line = function (text) {
    w.data.lines.push({ kind: "add", text: String(text) });
  };
  w.del_line = function (text) {
    w.data.lines.push({ kind: "del", text: String(text) });
  };
  w.context_line = function (text) {
    w.data.lines.push({ kind: "context", text: String(text) });
  };
  // Tree builder
  w.node = function (label, status, detail, children) {
    var item = {
      label: String(label),
      status: status === undefined ? null : status,
      detail: detail === undefined ? null : detail,
      children: Array.isArray(children) ? children : [],
    };
    w.data.nodes.push(item);
    return item;
  };
  // Pipeline builder
  w.stage = function (label, status, detail) {
    w.data.stages.push({
      label: String(label),
      status: status === undefined ? "pending" : String(status),
      detail: detail === undefined ? null : String(detail),
    });
  };
  // Procedural cells canvas sources & passes
  w.seed = function (value) {
    w.data.seed = Math.max(0, Math.trunc(value));
  };
  w.time = function (value) {
    w.data.time = Number(value);
  };
  w.noise = function (scale, octaves, ink, alpha) {
    w.data.layers.push({
      source: "noise",
      scale: scale === undefined ? 0.18 : Number(scale),
      octaves: octaves === undefined ? 3 : Math.trunc(octaves),
      ink: ink === undefined ? null : ink,
      alpha: alpha === undefined ? 1.0 : Number(alpha),
    });
  };
  w.plasma = function (freq_x, freq_y, ink, alpha) {
    w.data.layers.push({
      source: "plasma",
      freq_x: freq_x === undefined ? 1.0 : Number(freq_x),
      freq_y: freq_y === undefined ? 1.0 : Number(freq_y),
      ink: ink === undefined ? null : ink,
      alpha: alpha === undefined ? 1.0 : Number(alpha),
    });
  };
  w.radial = function (cx, cy, radius, ring, eclipse, ink, alpha) {
    w.data.layers.push({
      source: "radial",
      cx: cx === undefined ? 0.5 : Number(cx),
      cy: cy === undefined ? 0.5 : Number(cy),
      radius: radius === undefined ? 0.72 : Number(radius),
      ring: Boolean(ring),
      eclipse: Boolean(eclipse),
      ink: ink === undefined ? null : ink,
      alpha: alpha === undefined ? 1.0 : Number(alpha),
    });
  };
  w.scalar_grid = function (values, ink, alpha) {
    w.data.layers.push({
      source: "scalar_grid",
      values: values,
      ink: ink === undefined ? null : ink,
      alpha: alpha === undefined ? 1.0 : Number(alpha),
    });
  };
  w.graph = function (nodes, edges) {
    w.data.layers.push({
      source: "graph",
      nodes: nodes,
      edges: edges || [],
      alpha: 1.0,
    });
  };
  w.levels = function (contrast, gamma, cutoff) {
    w.data.passes.push({
      pass: "levels",
      contrast: contrast === undefined ? 1.0 : Number(contrast),
      gamma: gamma === undefined ? 1.0 : Number(gamma),
      cutoff: cutoff === undefined ? 0.0 : Number(cutoff),
    });
  };
  w.dither = function (strength) {
    w.data.passes.push({
      pass: "dither",
      strength: strength === undefined ? 1.0 : Number(strength),
    });
  };
  w.style_pass = function (mode, ramp) {
    w.data.passes.push({
      pass: "style",
      mode: String(mode),
      ramp: ramp === undefined ? null : String(ramp),
    });
  };
  w.contour = function (threshold, ink) {
    w.data.passes.push({
      pass: "contour",
      threshold: threshold === undefined ? 0.18 : Number(threshold),
      ink: ink === undefined ? null : ink,
    });
  };
  w.edge_pass = function (threshold, ink) {
    w.data.passes.push({
      pass: "edge",
      threshold: threshold === undefined ? 0.22 : Number(threshold),
      ink: ink === undefined ? null : ink,
    });
  };
  w.add = function (widget) {
    if (w.data.kind === "animation") {
      var frames = w.data.spec.frames;
      if (frames.length >= 16) throw new Error("animation max 16 frames");
      var frame = __bee_copy(widget.data.spec);
      if (
        frames.length > 0 &&
        (frame.width !== frames[0].width || frame.height !== frames[0].height)
      ) {
        throw new Error("animation frames must have matching dimensions");
      }
      frames.push(frame);
    } else {
      w.data.children.push(__bee_spec(widget));
    }
  };
  w.bounce = function (value) {
    w.data.spec.bounce = value;
  };
  w.cycles = function (value) {
    w.data.spec.cycles = Math.max(0, Math.min(1000, Math.trunc(value)));
  };
  w.cell = function (row, col, widget) {
    w.span(row, col, 1, 1, widget);
  };
  w.span = function (row, col, rows, cols, widget) {
    if (
      Math.min(row, col) < 0 ||
      Math.min(rows, cols) < 1 ||
      row + rows > w.data.rows ||
      col + cols > w.data.cols
    ) {
      throw new Error("grid cell exceeds bounds");
    }
    for (var i = 0; i < w.data.cells.length; i += 1) {
      var cell = w.data.cells[i];
      if (
        row < cell.row + cell.row_span &&
        cell.row < row + rows &&
        col < cell.col + cell.col_span &&
        cell.col < col + cols
      ) {
        throw new Error("grid cells overlap");
      }
    }
    w.data.cells.push({
      row: row,
      col: col,
      row_span: rows,
      col_span: cols,
      content: __bee_spec(widget),
    });
  };
  w.col_weights = function (values) {
    w.data.col_weights = values.map(function (v) {
      return Math.max(1, Math.min(65535, Math.trunc(v)));
    });
  };
  w.row_weights = function (values) {
    w.data.row_weights = values.map(function (v) {
      return Math.max(1, Math.min(65535, Math.trunc(v)));
    });
  };
  w.gap = function (value) {
    w.data.gap = Math.max(0, Math.min(4, Math.trunc(value)));
  };
  return w;
}

function bar_chart(title) {
  return __bee_widget("bar_chart", { title: title, bars: [] });
}
function line_chart(title) {
  return __bee_widget("line_chart", { title: title, series: [] });
}
function scatter(title) {
  return __bee_widget("scatter_plot", { title: title, series: [] });
}
function area_chart(title) {
  return __bee_widget("area_chart", { title: title, series: [] });
}
function heatmap(title) {
  return __bee_widget("heatmap", { title: title, rows: [] });
}
function sparkline(title, data) {
  return __bee_widget("sparkline", {
    title: title,
    data: data.map(function (v) {
      return Math.max(0, Math.trunc(v));
    }),
  });
}
function table(title) {
  return __bee_widget("table", { title: title, headers: [], rows: [] });
}
function gauge(title, value) {
  return __bee_widget("gauge", {
    title: title,
    value: Math.max(0, Math.min(1, value)),
  });
}
function dots(title) {
  return __bee_widget("dot_grid", { title: title, dots: [] });
}
function text(content) {
  return __bee_widget("text", { content: content, bold: false, dim: false });
}
function markdown(content) {
  return __bee_widget("markdown", { content: content });
}
function ascii_art(lines) {
  return __bee_widget("ascii_art", { lines: lines });
}
function separator() {
  return __bee_widget("separator", {});
}
function log_tail(title) {
  return __bee_widget("log_tail", { title: title, lines: [], max_rows: 8 });
}
function telemetry(title) {
  return __bee_widget("telemetry", { title: title, metrics: [] });
}
function waterfall(title) {
  return __bee_widget("waterfall", { title: title, spans: [] });
}
function stat_board(title) {
  return __bee_widget("stat_board", { title: title, stats: [] });
}
function diff_view(title) {
  return __bee_widget("diff", { title: title, lines: [] });
}
function tree_view(title) {
  return __bee_widget("tree", { title: title, nodes: [] });
}
function tree_node(label, status, detail, children) {
  return {
    label: String(label),
    status: status === undefined ? null : status,
    detail: detail === undefined ? null : detail,
    children: Array.isArray(children) ? children : [],
  };
}
function pipeline(title) {
  return __bee_widget("pipeline", { title: title, stages: [] });
}
function canvas(title, cols, rows) {
  return __bee_widget("canvas", {
    title: title,
    cols: Math.max(4, Math.min(120, Math.trunc(cols))),
    rows: Math.max(2, Math.min(40, Math.trunc(rows))),
    seed: 1,
    time: 0,
    layers: [],
    passes: [],
  });
}
function vsplit() {
  return __bee_widget("layout", { direction: "vertical", children: [] });
}
function hsplit() {
  return __bee_widget("layout", { direction: "horizontal", children: [] });
}
function grid(rows, cols) {
  if (Math.min(rows, cols) < 1 || Math.max(rows, cols) > 12) {
    throw new Error("grid dimensions must be 1..=12");
  }
  return __bee_widget("grid", {
    rows: rows,
    cols: cols,
    cells: [],
    gap: 1,
  });
}

function palette() {
  return {
    colors: {},
    set: function (key, value) {
      if (key.length !== 1) throw new Error("palette key must be one character");
      if (
        !Object.prototype.hasOwnProperty.call(this.colors, key) &&
        Object.keys(this.colors).length >= 32
      ) {
        throw new Error("palette max 32 entries");
      }
      this.colors[key] = __bee_color(value);
    },
  };
}

function sprite(width, height, pal) {
  if (Math.min(width, height) < 1 || Math.max(width, height) > 32) {
    throw new Error("sprite dimensions must be 1..=32");
  }
  var pixels = [];
  for (var i = 0; i < width * height; i += 1) pixels.push(null);
  var w = __bee_widget("sprite", {
    spec: { width: width, height: height, pixels: pixels },
  });
  w.colors = __bee_copy(pal.colors);
  w.paint = function (rows) {
    var spec = w.data.spec;
    for (var y = 0; y < Math.min(rows.length, spec.height); y += 1) {
      var row = rows[y];
      for (var x = 0; x < Math.min(row.length, spec.width); x += 1) {
        var key = row.charAt(x);
        spec.pixels[y * spec.width + x] =
          Object.prototype.hasOwnProperty.call(w.colors, key) ? w.colors[key] : null;
      }
    }
  };
  w.set = function (x, y, color) {
    var spec = w.data.spec;
    if (x < 0 || y < 0 || x >= spec.width || y >= spec.height) {
      throw new Error("pixel exceeds bounds");
    }
    spec.pixels[y * spec.width + x] = __bee_color(color);
  };
  w.fill = function (color) {
    var spec = w.data.spec;
    var value = __bee_color(color);
    spec.pixels = [];
    for (var i = 0; i < spec.width * spec.height; i += 1) spec.pixels.push(value);
  };
  return w;
}

function animation(ms) {
  return __bee_widget("animation", {
    spec: {
      frames: [],
      interval_ms: Math.max(50, Math.min(1000, Math.trunc(ms))),
      bounce: false,
      cycles: 1,
    },
  });
}

function __bee_sprite_art() {
  return __bee_copy(inputs.__bee_sprite);
}

function __bee_animation_art() {
  return __bee_copy(inputs.__bee_animation);
}

function bee_sprite() {
  return __bee_widget("sprite", { spec: __bee_sprite_art() });
}

function bee_animation() {
  return __bee_widget("animation", { spec: __bee_animation_art() });
}

function __bee_effect(kind, ms, direction, color) {
  var value = { kind: kind, ms: Math.max(100, Math.min(2000, Math.trunc(ms))) };
  if (direction !== undefined && direction !== null) {
    value.direction =
      direction === "right" || direction === "top" || direction === "bottom"
        ? direction
        : "left";
  }
  if (color !== undefined && color !== null) value.color = color;
  return value;
}

function fade_in(ms) {
  return __bee_effect("fade_in", ms);
}
function fade_out(ms) {
  return __bee_effect("fade_out", ms);
}
function dissolve_in(ms) {
  return __bee_effect("dissolve_in", ms);
}
function dissolve_out(ms) {
  return __bee_effect("dissolve_out", ms);
}
function evolve_in(ms) {
  return __bee_effect("evolve_in", ms);
}
function evolve_out(ms) {
  return __bee_effect("evolve_out", ms);
}
function slide_in(direction, ms) {
  return __bee_effect("slide_in", ms, direction);
}
function slide_out(direction, ms) {
  return __bee_effect("slide_out", ms, direction);
}
function sweep_in(direction, ms) {
  return __bee_effect("sweep_in", ms, direction);
}
function sweep_out(direction, ms) {
  return __bee_effect("sweep_out", ms, direction);
}
function pulse(color, ms) {
  return __bee_effect("pulse", ms, undefined, color);
}
function glow(ms) {
  return __bee_effect("glow", ms);
}

function render(widget) {
  __bee_output.inline = __bee_copy(widget.data);
  __bee_output.inline_effect = __bee_copy(widget.transition);
  __bee_output.render_calls += 1;
}

function render_to(panel_id, widget) {
  render_to_ttl(panel_id, widget, null);
}

function render_to_ttl(panel_id, widget, ttl_ms) {
  if (ttl_ms !== null && ttl_ms !== undefined && ttl_ms <= 0) {
    throw new Error("TTL must be positive");
  }
  __bee_output.panel_ops.push({
    op: "upsert",
    id: panel_id,
    spec: __bee_copy(widget.data),
    effect: __bee_copy(widget.transition),
    ttl_ms:
      ttl_ms === null || ttl_ms === undefined
        ? null
        : Math.min(86400000, Math.trunc(ttl_ms)),
  });
  __bee_output.render_calls += 1;
}

function remove_panel(panel_id) {
  __bee_output.panel_ops.push({ op: "remove", id: panel_id });
}

function patch_panel(panel_id, patch, effect) {
  __bee_output.panel_ops.push({
    op: "patch",
    id: panel_id,
    patch: __bee_copy(patch),
    effect: effect === undefined ? null : __bee_copy(effect),
  });
  __bee_output.render_calls += 1;
}

function append_log(lines, max_rows) {
  var list = Array.isArray(lines) ? lines : [{ text: String(lines), level: null }];
  return {
    patch: "append_log",
    lines: list.map(function (item) {
      if (typeof item === "string") return { text: item, level: null };
      return { text: String(item.text), level: item.level === undefined ? null : item.level };
    }),
    max_rows: max_rows === undefined ? null : Math.trunc(max_rows),
  };
}

function set_gauge(value, label) {
  return {
    patch: "set_gauge",
    value: Math.max(0, Math.min(1, Number(value))),
    label: label === undefined ? null : String(label),
  };
}

function append_points(series, points) {
  return { patch: "append_points", series: String(series), points: points };
}

function set_table_rows(rows, append) {
  return {
    patch: "set_table_rows",
    rows: rows.map(function (r) {
      if (Array.isArray(r)) return { cells: r.map(String), color: null };
      return { cells: r.cells.map(String), color: r.color === undefined ? null : r.color };
    }),
    append: Boolean(append),
  };
}

function append_span(label, start_ms, duration_ms, status, detail) {
  return {
    patch: "append_span",
    span: {
      label: String(label),
      start_ms: Number(start_ms),
      duration_ms: Number(duration_ms),
      status: status === undefined ? null : status,
      detail: detail === undefined ? null : detail,
    },
  };
}

function set_stat(label, value, delta, color, spark) {
  return {
    patch: "set_stat",
    stat: {
      label: String(label),
      value: String(value),
      delta: delta === undefined ? null : delta,
      color: color === undefined ? null : color,
      spark: Array.isArray(spark) ? spark : [],
    },
  };
}

function set_text(content) {
  return { patch: "set_text", content: String(content) };
}

function set_title(title) {
  return { patch: "set_title", title: String(title) };
}

function set_canvas_time(time) {
  return { patch: "set_canvas_time", time: Number(time) };
}

function replace_widget(widget) {
  return { patch: "replace", spec: __bee_copy(widget.data) };
}

function open_panel(panel_id, widget, opts) {
  var ttl = opts && opts.ttl_ms !== undefined ? opts.ttl_ms : null;
  render_to_ttl(panel_id, widget, ttl);
  return {
    id: panel_id,
    append_log: function (lines, max_rows, fx) {
      patch_panel(panel_id, append_log(lines, max_rows), fx);
      return this;
    },
    set_gauge: function (value, label, fx) {
      patch_panel(panel_id, set_gauge(value, label), fx);
      return this;
    },
    append_points: function (series, points, fx) {
      patch_panel(panel_id, append_points(series, points), fx);
      return this;
    },
    set_table_rows: function (rows, append, fx) {
      patch_panel(panel_id, set_table_rows(rows, append), fx);
      return this;
    },
    append_span: function (label, start_ms, duration_ms, status, detail, fx) {
      patch_panel(panel_id, append_span(label, start_ms, duration_ms, status, detail), fx);
      return this;
    },
    set_stat: function (label, value, delta, color, spark, fx) {
      patch_panel(panel_id, set_stat(label, value, delta, color, spark), fx);
      return this;
    },
    set_text: function (content, fx) {
      patch_panel(panel_id, set_text(content), fx);
      return this;
    },
    set_title: function (title, fx) {
      patch_panel(panel_id, set_title(title), fx);
      return this;
    },
    set_canvas_time: function (time, fx) {
      patch_panel(panel_id, set_canvas_time(time), fx);
      return this;
    },
    replace: function (next_widget, fx) {
      patch_panel(panel_id, replace_widget(next_widget), fx);
      return this;
    },
    remove: function () {
      remove_panel(panel_id);
    },
  };
}

function clear_panels() {
  __bee_output.panel_ops.push({ op: "clear" });
}

function render_fullscreen(widget) {
  render_fullscreen_ttl(widget, null);
}

function render_fullscreen_ttl(widget, ttl_ms) {
  if (ttl_ms !== null && ttl_ms !== undefined && ttl_ms <= 0) {
    throw new Error("TTL must be positive");
  }
  __bee_output.overlay = [
    __bee_copy(widget.data),
    ttl_ms === null || ttl_ms === undefined
      ? null
      : Math.min(86400000, Math.trunc(ttl_ms)),
    __bee_copy(widget.transition),
  ];
  __bee_output.render_calls += 1;
}
