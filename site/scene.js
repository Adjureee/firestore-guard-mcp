/**
 * The gate: requests fly at a database, and the rule decides who gets through.
 * The traffic is an illustration. Who gets in is not: it comes from the findings of the analyzer.
 */

const COLORS = {
  stranger: [255, 84, 84],
  user: [255, 176, 58],
  owner: [61, 226, 155],
  you: [240, 247, 255],
};
const PAPER = [163, 190, 230]; // A document at rest.

/** FS-RULE-001 means that nobody has to sign in, FS-RULE-004 that signing in is enough. */
export function whoGetsIn(findings) {
  const ids = new Set(findings.map((finding) => finding.ruleId));
  const stranger = ids.has('FS-RULE-001');
  return { stranger, user: stranger || ids.has('FS-RULE-004'), owner: true };
}

const rgba = ([r, g, b], alpha) => `rgba(${r}, ${g}, ${b}, ${alpha})`;
const mix = (a, b, t) => a.map((value, index) => Math.round(value + (b[index] - value) * t));
const smooth = (t) => t * t * (3 - 2 * t);
const between = (low, high) => low + Math.random() * (high - low);

/** Fills a gradient with one color. Each stop is a place and an opacity. */
function fade(gradient, color, ...stops) {
  for (const [place, alpha] of stops) gradient.addColorStop(place, rgba(color, alpha));
  return gradient;
}

function sprite(width, height, paint, ratio = 1) {
  const canvas = document.createElement('canvas');
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  const ctx = canvas.getContext('2d');
  ctx.scale(ratio, ratio);
  paint(ctx);
  return canvas;
}

/** A point of light with a tail to its left. */
const comet = (color) =>
  sprite(128, 32, (ctx) => {
    ctx.fillStyle = fade(ctx.createLinearGradient(0, 0, 112, 0), color, [0, 0], [1, 0.75]);
    ctx.beginPath();
    ctx.moveTo(0, 16);
    ctx.lineTo(112, 13.6);
    ctx.lineTo(112, 18.4);
    ctx.fill();
    const head = ctx.createRadialGradient(112, 16, 0, 112, 16, 16);
    head.addColorStop(0, rgba(mix(color, [255, 255, 255], 0.75), 1));
    ctx.fillStyle = fade(head, color, [0.2, 0.95], [0.45, 0.28], [1, 0]);
    ctx.fillRect(96, 0, 32, 32);
  });

const glow = (color) =>
  sprite(128, 128, (ctx) => {
    ctx.fillStyle = fade(ctx.createRadialGradient(64, 64, 0, 64, 64, 64), color, [0, 0.55], [0.35, 0.16], [1, 0]);
    ctx.fillRect(0, 0, 128, 128);
  });

/** `gate` is where the gate stands, as a part of the width. `onAnswer` tells whether the visitor's own request got in. */
export function createScene(canvas, { gate = 0.6, onCount, onAnswer } = {}) {
  const ctx = canvas.getContext('2d');
  const comets = {};
  const glows = {};
  for (const kind in COLORS) {
    comets[kind] = comet(COLORS[kind]);
    glows[kind] = glow(COLORS[kind]);
  }

  let access = { stranger: true, user: true, owner: true };
  let width = 0;
  let height = 0;
  let ratio = 1;
  let gateX = 0;
  let cell = 0;
  let columns = 0;
  let docs = [];
  let slats = [];
  let idle; // The documents at rest, drawn once.
  const lit = {}; // A read document of each kind, drawn once and stamped.
  let travelers = [];
  let sparks = [];
  let word = { life: 0 }; // What the gate says to the visitor.
  let due = 0;
  let flash = 0;
  let tint = COLORS.stranger;
  let count = { in: 0, out: 0 };
  let closedAt = -1; // Seconds since the last change to a stricter rule, or -1.

  let frame = 0;
  let last = 0;
  let seen = true;
  let still = false;

  /** How far the slats turn: 1 is wide open, 0 is shut. */
  const openness = () => (access.stranger ? 1 : access.user ? 0.42 : 0);
  const gateColor = () => (access.stranger ? COLORS.stranger : access.user ? COLORS.user : COLORS.owner);

  function layout() {
    const box = canvas.getBoundingClientRect();
    if (!box.width || !box.height) return false;
    if (box.width === width && box.height === height) return true;
    width = box.width;
    height = box.height;
    ratio = Math.min(devicePixelRatio || 1, 2, Math.sqrt(5e6 / (width * height)));
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    gateX = width * gate;
    cell = width < 700 ? 30 : 46;
    const left = gateX + cell * 1.35;
    columns = Math.ceil((width - left) / cell) + 1;
    const rows = Math.ceil(height / (cell * 1.24)) + 1;
    docs = Array.from({ length: columns * rows }, (_, index) => ({
      x: left + (index % columns) * cell,
      y: Math.floor(index / columns) * cell * 1.24 - cell * 0.3,
      column: index % columns,
      heat: 0,
      pulse: 0,
      kind: 'owner',
    }));
    const slatCount = Math.max(9, Math.round(height / (width < 700 ? 24 : 34)));
    slats = Array.from({ length: slatCount }, (_, index) => ({
      y: ((index + 0.5) * height) / slatCount,
      turn: openness(),
      peek: 0,
      hit: 0,
      delay: Math.abs(index / (slatCount - 1) - 0.5) * 0.35,
    }));
    travelers = [];
    sparks = [];
    idle = sprite(width, height, (paper) => {
      for (const { x, y } of docs) drawDoc(paper, x, y, PAPER, 0.2);
    }, ratio);
    for (const kind in COLORS) lit[kind] = sprite(cell, cell, (paper) => drawDoc(paper, 1, 1, COLORS[kind], 1), ratio);
    return true;
  }

  function drawDoc(paper, x, y, color, strength) {
    const w = cell * 0.68;
    const h = cell * 0.9;
    paper.beginPath();
    paper.roundRect(x, y, w, h, 3);
    paper.fillStyle = rgba(color, 0.34 * strength);
    paper.fill();
    paper.strokeStyle = rgba(color, 0.9 * strength);
    paper.lineWidth = 1;
    paper.stroke();
    paper.fillStyle = paper.strokeStyle;
    for (let line = 0; line < 3; line += 1) {
      paper.fillRect(x + w * 0.18, y + h * (0.24 + line * 0.2), w * [0.62, 0.44, 0.54][line], Math.max(1.5, h * 0.055));
    }
  }

  function arrive(kind, from) {
    const start = from ?? { x: -30, y: height * between(-0.12, 1.12) };
    travelers.push({
      kind,
      phase: 'come',
      t: 0,
      x: start.x,
      y: start.y,
      fromX: start.x,
      fromY: start.y,
      gateY: Math.max(height * 0.05, Math.min(height * 0.95, start.y * 0.72 + height * 0.14 + between(-0.12, 0.12) * height)),
      speed: from ? 1.15 : between(0.26, 0.5) * (width < 700 ? 1.25 : 1),
      sway: between(-26, 26),
      angle: 0,
      life: 1,
    });
  }

  function move(one, dt) {
    const { x, y } = one;
    if (one.phase === 'come') {
      one.t += dt * one.speed;
      const t = Math.min(1, one.t);
      one.x = one.fromX + (gateX - one.fromX) * t;
      one.y = one.fromY + (one.gateY - one.fromY) * smooth(t) + Math.sin(t * 7 + one.sway) * one.sway * (1 - t);
      if (t === 1) meetGate(one);
    } else if (one.phase === 'in') {
      one.t += dt * 1.5;
      const t = Math.min(1, one.t);
      const eased = 1 - (1 - t) ** 2;
      one.x = gateX + (one.toX - gateX) * eased;
      one.y = one.gateY + (one.toY - one.gateY) * smooth(eased);
      if (t === 1) read(one);
    } else {
      one.vx *= 1 - 1.6 * dt;
      one.vy *= 1 - 1.6 * dt;
      one.x += one.vx * dt;
      one.y += one.vy * dt;
      one.life -= dt * 1.15;
    }
    if (one.x !== x || one.y !== y) one.angle = Math.atan2(one.y - y, one.x - x);
  }

  function meetGate(one) {
    // A visitor's own request comes without an account.
    const allowed = one.kind === 'you' ? access.stranger : access[one.kind];
    const slat = slats[Math.floor((one.gateY / height) * slats.length)];
    if (allowed) {
      const doc = docs[Math.floor(Math.random() * docs.length)];
      Object.assign(one, { phase: 'in', t: 0, doc, toX: doc.x + cell * 0.34, toY: doc.y + cell * 0.45 });
      slat.peek = 1;
      if (one.kind !== 'owner') count.in += 1;
    } else {
      Object.assign(one, { phase: 'out', vx: between(-340, -150), vy: between(-170, 170) });
      slat.hit = 1;
      count.out += 1;
      for (let left = one.kind === 'you' ? 16 : 5; left > 0; left -= 1) {
        const angle = between(-Math.PI, Math.PI);
        const force = between(30, 190);
        sparks.push({ kind: one.kind, x: gateX - 4, y: one.gateY, vx: Math.cos(angle) * force - 70, vy: Math.sin(angle) * force, life: between(0.25, 0.6) });
      }
    }
    if (one.kind !== 'owner') onCount?.(count);
    if (one.kind === 'you') {
      word = { text: allowed ? 'ALLOWED' : 'DENIED', color: allowed ? COLORS.stranger : COLORS.owner, y: one.gateY, life: 1.6 };
      onAnswer?.(allowed);
    }
  }

  function read(one) {
    one.life = 0;
    const worse = one.kind !== 'owner';
    if (worse || one.doc.heat < 0.3 || one.doc.kind === 'owner') {
      one.doc.kind = one.kind === 'you' ? 'stranger' : one.kind;
      one.doc.heat = 1;
    }
    one.doc.pulse = 1;
  }

  function step(dt) {
    const crowd = Math.min(120, 26 + width * 0.062);
    due += dt * crowd * 0.36;
    while (due > 1) {
      due -= 1;
      const pick = Math.random();
      arrive(pick < 0.58 ? 'stranger' : pick < 0.83 ? 'user' : 'owner');
    }
    for (const one of travelers) move(one, dt);
    travelers = travelers.filter((one) => one.life > 0);
    for (const spark of sparks) {
      spark.x += spark.vx * dt;
      spark.y += spark.vy * dt;
      spark.life -= dt;
    }
    sparks = sparks.filter((spark) => spark.life > 0);
    word.life -= dt;

    if (closedAt >= 0) closedAt += dt;
    for (const doc of docs) {
      // After the gate shuts, the red goes out from left to right.
      const healing = closedAt > doc.column * 0.07 && !access[doc.kind];
      doc.heat = Math.max(0, doc.heat - dt * (healing ? 2.4 : doc.kind === 'owner' ? 0.6 : 0.045));
      doc.pulse = Math.max(0, doc.pulse - dt * 1.7);
    }
    const target = openness();
    for (const slat of slats) {
      slat.wait = Math.max(0, (slat.wait ?? 0) - dt);
      if (slat.wait === 0) slat.turn += (target - slat.turn) * Math.min(1, dt * 13);
      slat.peek = Math.max(0, slat.peek - dt * 2.6);
      slat.hit = Math.max(0, slat.hit - dt * 3.2);
    }
    flash = Math.max(0, flash - dt * 1.9);
    tint = mix(tint, gateColor(), Math.min(1, dt * 9));
  }

  function draw() {
    ctx.clearRect(0, 0, width, height);
    // Only the part with documents.
    ctx.drawImage(idle, gateX * ratio, 0, canvas.width - gateX * ratio, canvas.height, gateX, 0, width - gateX, height);

    for (const doc of docs) {
      ctx.globalAlpha = doc.heat;
      if (doc.heat > 0.02) ctx.drawImage(lit[doc.kind], doc.x - 1, doc.y - 1, cell, cell);
    }

    ctx.globalCompositeOperation = 'lighter';
    for (const doc of docs) {
      if (doc.pulse <= 0) continue;
      const size = cell * (1.6 + (1 - doc.pulse) * 1.6);
      ctx.globalAlpha = doc.pulse;
      ctx.drawImage(glows[doc.kind], doc.x + cell * 0.34 - size / 2, doc.y + cell * 0.45 - size / 2, size, size);
    }
    ctx.globalAlpha = 1;

    for (const one of travelers) {
      const big = one.kind === 'you' ? 1.7 : width < 700 ? 0.7 : 1;
      const long = (one.phase === 'out' ? 34 : 76) * big;
      const cos = Math.cos(one.angle) * ratio;
      const sin = Math.sin(one.angle) * ratio;
      ctx.globalAlpha = Math.max(0, Math.min(1, one.phase === 'come' ? one.t * 6 : one.life));
      ctx.setTransform(cos, sin, -sin, cos, one.x * ratio, one.y * ratio);
      ctx.drawImage(comets[one.kind], -long * 0.875, -9 * big, long, 18 * big);
    }
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    for (const spark of sparks) {
      ctx.globalAlpha = Math.min(1, spark.life * 2.4);
      ctx.fillStyle = rgba(COLORS[spark.kind], 1);
      ctx.fillRect(spark.x - 1, spark.y - 1, 2.2, 2.2);
    }
    ctx.globalAlpha = 1;

    // The gate: slats that turn, with a light behind them.
    ctx.fillStyle = fade(ctx.createLinearGradient(gateX - 90, 0, gateX + 90, 0), tint, [0, 0], [0.5, 0.16 + flash * 0.5], [1, 0]);
    ctx.fillRect(gateX - 90, 0, 180, height);
    ctx.globalCompositeOperation = 'source-over';

    const tall = (height / slats.length) * 0.9;
    const thick = width < 700 ? 3.5 : 5;
    for (const slat of slats) {
      const turn = Math.max(slat.turn, Math.min(1, slat.peek * 1.6) * 0.95);
      ctx.save();
      ctx.translate(gateX, slat.y);
      ctx.rotate((turn * Math.PI) / 2.15);
      ctx.fillStyle = rgba(mix(tint, [255, 255, 255], Math.min(1, 0.25 + slat.hit * 0.75 + flash)), 0.62 + 0.38 * Math.max(slat.hit, flash, 1 - turn));
      ctx.beginPath();
      ctx.roundRect(-thick / 2, -tall / 2, thick, tall, thick / 2);
      ctx.fill();
      ctx.restore();
    }

    if (word.life > 0) {
      ctx.textAlign = 'right';
      ctx.font = `700 ${width < 700 ? 13 : 17}px "JetBrains Mono", monospace`;
      ctx.globalAlpha = Math.min(1, word.life * 1.4);
      ctx.fillStyle = rgba(word.color, 1);
      ctx.fillText(word.text, gateX - 18, word.y - 22 - (1.6 - word.life) * 18);
    }
    ctx.globalAlpha = 1;
  }

  function skip(seconds) {
    for (let frames = seconds * 60; frames > 0; frames -= 1) step(1 / 60);
  }

  function picture() {
    if (!layout()) return;
    count = { in: 0, out: 0 };
    skip(9);
    draw();
  }

  function tick(now) {
    frame = requestAnimationFrame(tick);
    if (!width) return;
    if (travelers.length === 0) skip(5); // The first look already shows the leak.
    // A slow frame must not make the scene jump.
    const passed = Math.min(0.05, last ? (now - last) / 1000 : 0);
    last = now;
    step(passed);
    draw();
  }

  function update() {
    const run = seen && !still && !document.hidden;
    if (run && !frame) {
      last = 0;
      frame = requestAnimationFrame(tick);
    } else if (!run && frame) {
      cancelAnimationFrame(frame);
      frame = 0;
      // The visitor's own request still gets its answer.
      for (const one of travelers) if (one.kind === 'you' && one.phase === 'come') meetGate(one);
    }
  }

  new IntersectionObserver(
    ([entry]) => {
      seen = entry.isIntersecting;
      update();
    },
    { rootMargin: '-100px 0px 0px 0px' }, // What is left below the header is too little to see.
  ).observe(canvas);
  document.addEventListener('visibilitychange', update);
  new ResizeObserver(() => (still ? picture() : layout())).observe(canvas);

  return {
    /** Changes who gets in. A stricter rule slams the gate shut. */
    setAccess(next) {
      const before = openness();
      access = next;
      closedAt = openness() < before ? 0 : -1;
      flash = openness() === before ? 0 : 1;
      for (const slat of slats) slat.wait = slat.delay;
      count = { in: 0, out: 0 };
      onCount?.(count);
      if (still) picture();
    },
    /** Sends the visitor's own request, from a point in the canvas or from its left edge. */
    send(from) {
      if (!frame) onAnswer?.(access.stranger);
      else arrive('you', { x: Math.min(from?.x ?? 0, gateX - 60), y: from?.y ?? height * 0.55 });
    },
    /** Holds the scene still, or lets it run again. */
    setStill(value) {
      still = value;
      update();
      if (still && travelers.length === 0) picture();
    },
  };
}
