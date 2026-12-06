/* Open Security Agent — site interactions. Vanilla JS, no dependencies.
   Everything decorative is skipped under prefers-reduced-motion. */
(() => {
  const root = document.documentElement;
  root.classList.remove("no-js");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const finePointer = matchMedia("(hover: hover) and (pointer: fine)").matches;
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];

  /* ---------- header: glass on scroll ---------- */
  const header = $(".header");
  const onScroll = () => header.classList.toggle("is-scrolled", scrollY > 12);
  addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  /* ---------- pill nav: sliding indicator + scrollspy ---------- */
  const nav = $(".pill-nav");
  const indicator = $(".pill-indicator");
  const links = $$(".pill-nav a");
  let active = null;
  const moveIndicator = (link) => {
    if (!link) { indicator.style.opacity = 0; return; }
    indicator.style.opacity = 1;
    indicator.style.width = link.offsetWidth + "px";
    indicator.style.transform = `translateX(${link.offsetLeft}px)`;
  };
  const setActive = (id) => {
    active = links.find((a) => a.dataset.spy === id) || null;
    links.forEach((a) => a.classList.toggle("is-active", a === active));
    moveIndicator(active);
  };
  links.forEach((a) => a.addEventListener("mouseenter", () => moveIndicator(a)));
  nav.addEventListener("mouseleave", () => moveIndicator(active));
  addEventListener("resize", () => moveIndicator(active));
  if ("IntersectionObserver" in window) {
    const spy = new IntersectionObserver((entries) => {
      for (const e of entries) if (e.isIntersecting) setActive(e.target.id);
    }, { rootMargin: "-45% 0px -50% 0px" });
    ["agents", "team", "workflow"].forEach((id) => spy.observe(document.getElementById(id)));
    new IntersectionObserver(([e]) => { if (e.isIntersecting) setActive(null); }, { threshold: .6 }).observe($(".hero"));
  }

  /* ---------- cursor spotlight on grids ---------- */
  if (finePointer) {
    $$("[data-spotlight]").forEach((el) => {
      el.addEventListener("pointermove", (e) => {
        const r = el.getBoundingClientRect();
        el.style.setProperty("--mx", `${e.clientX - r.left}px`);
        el.style.setProperty("--my", `${e.clientY - r.top}px`);
      });
    });
  }

  /* ---------- decrypting headline word ---------- */
  /* The real word never changes, so the line never reflows or wraps: the
     random glyphs live in an absolutely positioned overlay on top of it,
     and the real text is only hidden (visibility) while the overlay runs.
     Glyphs change every ~55ms instead of every frame. */
  /* Used on any [data-scramble]. data-scramble="load" runs shortly after the
     page appears (hero); data-scramble="view" runs when it scrolls into view.
     Both replay on hover. Spaces are kept so word breaks never move. */
  const GLYPHS = "!<>-_/[]{}=+*^?#01";
  if (!reduced) {
    $$("[data-scramble]").forEach((el) => {
      const final = el.textContent;
      el.textContent = "";
      const real = document.createElement("span");
      real.className = "scramble-real";
      real.textContent = final;
      const overlay = document.createElement("span");
      overlay.className = "scramble-fx";
      overlay.setAttribute("aria-hidden", "true");
      el.append(real, overlay);
      let running = false;
      const scramble = (duration) => {
        if (running) return;
        running = true;
        el.classList.add("is-scrambling");
        const start = performance.now();
        let lastSwap = 0;
        const tick = (now) => {
          const p = Math.min(1, (now - start) / duration);
          if (now - lastSwap > 55 || p === 1) {
            lastSwap = now;
            const settled = Math.floor(p * final.length);
            overlay.textContent = final.split("").map((ch, i) =>
              i < settled || ch === " " ? ch : GLYPHS[(Math.random() * GLYPHS.length) | 0]).join("");
          }
          if (p < 1) return requestAnimationFrame(tick);
          el.classList.remove("is-scrambling");
          running = false;
        };
        requestAnimationFrame(tick);
      };
      if (el.dataset.scramble === "view" && "IntersectionObserver" in window) {
        const io = new IntersectionObserver(([e]) => {
          if (!e.isIntersecting) return;
          io.disconnect();
          setTimeout(() => scramble(1000), 250);
        }, { threshold: .6 });
        io.observe(el);
      } else {
        setTimeout(() => scramble(900), 700);
      }
      el.addEventListener("mouseenter", () => scramble(550));
    });
  }

  /* ---------- code rain in the hero (light: ~24fps, paused off-screen) ---------- */
  const canvas = $(".rain");
  if (canvas && !reduced) {
    const ctx = canvas.getContext("2d");
    const chars = "01<>/{}#$_=+;:アイウエオカキクケコ".split("");
    const size = 15;
    let cols = [], w = 0, h = 0, visible = true, last = 0;
    const resize = () => {
      const dpr = Math.min(devicePixelRatio || 1, 2);
      w = canvas.offsetWidth; h = canvas.offsetHeight;
      canvas.width = w * dpr; canvas.height = h * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      cols = Array.from({ length: Math.ceil(w / size) }, () => Math.random() * -h / size);
    };
    const draw = (t) => {
      requestAnimationFrame(draw);
      if (!visible || t - last < 42) return;
      last = t;
      ctx.fillStyle = "rgba(14,21,17,.22)";
      ctx.fillRect(0, 0, w, h);
      ctx.font = `${size - 2}px "JetBrains Mono", monospace`;
      cols.forEach((y, i) => {
        const ch = chars[(Math.random() * chars.length) | 0];
        ctx.fillStyle = Math.random() > .975 ? "#d9f99d" : "rgba(163,230,53,.55)";
        ctx.fillText(ch, i * size, y * size);
        cols[i] = y * size > h && Math.random() > .975 ? 0 : y + 1;
      });
    };
    /* start only after the page has settled, so the first paint and the
       headline animation never compete with the canvas */
    const startRain = () => {
      resize();
      let rt;
      addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(resize, 150); });
      new IntersectionObserver(([e]) => { visible = e.isIntersecting; }).observe(canvas);
      document.addEventListener("visibilitychange", () => { visible = !document.hidden; });
      canvas.classList.add("is-on");
      requestAnimationFrame(draw);
    };
    const whenIdle = window.requestIdleCallback || ((fn) => setTimeout(fn, 1));
    const boot = () => setTimeout(() => whenIdle(startRain, { timeout: 1500 }), 1200);
    if (document.readyState === "complete") boot(); else addEventListener("load", boot, { once: true });
  }

  /* ---------- hero lineup: three teams, one slot re-encrypts at a time ---------- */
  const lineup = $(".lineup");
  if (lineup) {
    const TEAMS = [
      { name: "Red Team", color: "#fa7c6e", file: "red" },
      { name: "Blue Team", color: "#83b7ff", file: "blue" },
      { name: "Yellow Team", color: "#f4d36c", file: "yellow" },
      { name: "Purple Team", color: "#c3a1f5", file: "purple" },
      { name: "Orange Team", color: "#ffac69", file: "orange" },
      { name: "Green Team", color: "#a3e635", file: "green" },
      { name: "White Team", color: "#e7ece8", file: "review" },
      { name: "Teal Team", color: "#65dacf", file: "builder" },
    ];
    const src = (t) => `assets/mascots/cutout/${t.file}.webp`;
    const art = (t) => `url("${new URL(src(t), document.baseURI).href}")`;
    TEAMS.forEach((t) => { const im = new Image(); im.src = src(t); }); // preload
    const NOISE = "01<>/{}[]#$%&*+=;:_|\\~^ABCDEF0123456789";
    const slots = $$(".slot", lineup);
    const state = slots.map((s) => TEAMS.find((t) => t.name === $(".slot-name", s).textContent));
    let lastSlot = -1, busy = false, timer = null, visible = true;

    // The code noise, scan line and glitch shards all take the mascot's own
    // shape: shards draw the cutout itself, noise and scan are masked by it.
    const paint = (slot, t) => {
      slot.style.setProperty("--role", t.color);
      $$(".slot-shard", slot).forEach((el) => { el.style.backgroundImage = art(t); });
      [$(".slot-noise", slot), $(".slot-scan", slot)].forEach((el) => { el.style.webkitMaskImage = el.style.maskImage = art(t); });
    };
    slots.forEach((slot, i) => {
      const img = $("img", slot);
      for (let k = 0; k < 3; k++) {
        const shard = document.createElement("span");
        shard.className = "slot-shard";
        shard.setAttribute("aria-hidden", "true");
        img.after(shard);
      }
      paint(slot, state[i]);
    });

    const rnd = (a, b) => a + Math.random() * (b - a);
    const px = (n) => `${n.toFixed(1)}px`;
    const pct = (n) => `${Math.max(0, n).toFixed(1)}%`;
    const band = (min, max) => { const h = rnd(min, max), top = rnd(0, 100 - h); return `inset(${pct(top)} 0% ${pct(100 - top - h)} 0%)`; };
    const split = (d) => `drop-shadow(${px(d)} 0px 0px rgba(255,46,99,.75)) drop-shadow(${px(-d)} 0px 0px rgba(0,229,255,.7))`;
    const ease = () => (Math.random() < .55 ? "steps(1, end)" : "ease-out");
    const frames = (n) => Array.from({ length: n + 1 }, (_, k) => k / n);

    // the mascot itself: torn bands, colour split, a sideways skew; `out` breaks it apart, otherwise it reassembles
    const bodyFrames = (out, amp) => frames(6 + ((Math.random() * 4) | 0)).map((p, k, all) => {
      const life = out ? 1 - p : p;
      if (life === 1) return { offset: p, clipPath: "inset(0% 0% 0% 0%)", transform: "translateX(0px) skewX(0deg)", filter: `${split(0)} brightness(1)`, opacity: 1, easing: "ease-out" };
      const torn = 1.15 - life;
      return {
        offset: p, easing: ease(),
        clipPath: Math.random() < .6 ? band(25 + life * 55, 45 + life * 55) : "inset(0% 0% 0% 0%)",
        transform: `translateX(${px(rnd(-1, 1) * amp * .5 * torn)}) skewX(${rnd(-10, 10).toFixed(1)}deg)`,
        filter: `${split(rnd(2, 6) * torn)} brightness(${rnd(1, 1.7).toFixed(2)})`,
        opacity: k === 0 || k === all.length - 1 ? life : Math.min(1, life * rnd(.8, 1.4)),
      };
    });
    // three thin slices of the cutout jump sideways with a hue shift
    const shardFrames = (amp) => frames(4 + ((Math.random() * 4) | 0)).map((p, k, all) => (k === 0 || k === all.length - 1
      ? { offset: p, opacity: 0, clipPath: "inset(50% 0% 50% 0%)", transform: "translateX(0px)", filter: "hue-rotate(0deg) brightness(1)" }
      : { offset: p, easing: "steps(1, end)", opacity: Math.random() < .8 ? rnd(.7, 1) : 0, clipPath: band(3, 16), transform: `translateX(${px(rnd(-1, 1) * amp)})`, filter: `hue-rotate(${rnd(-120, 120) | 0}deg) brightness(${rnd(1.1, 1.8).toFixed(2)})` }));
    // code fills the silhouette from a random side (out) or drains away (in)
    const noiseFrames = (out) => {
      const fromTop = Math.random() < .5;
      return frames(5 + ((Math.random() * 3) | 0)).map((p, k, all) => {
        const edge = k === 0 || k === all.length - 1;
        const c = edge ? (out ? p : 1 - p) : Math.min(1, Math.max(0, (out ? p : 1 - p) + rnd(-.15, .15)));
        const gap = pct((1 - c) * 100);
        return {
          offset: p, easing: ease(),
          clipPath: fromTop ? `inset(0% 0% ${gap} 0%)` : `inset(${gap} 0% 0% 0%)`,
          transform: `translateX(${px(edge ? 0 : rnd(-3, 3))})`,
          opacity: c === 0 ? 0 : edge ? 1 : Math.min(1, .45 + c * rnd(.5, .9)),
        };
      });
    };
    // the whole figure jolts a few times
    const joltFrames = (amp) => frames(8).map((p, k, all) => ({
      offset: p, easing: "steps(1, end)",
      transform: k === 0 || k === all.length - 1 || Math.random() < .45 ? "translate(0px, 0px) skewX(0deg)" : `translate(${px(rnd(-1, 1) * amp * .18)}, ${px(rnd(-1, 1) * amp * .06)}) skewX(${rnd(-4, 4).toFixed(1)}deg)`,
    }));

    const noiseText = (el) => {
      const cols = Math.max(6, Math.ceil(el.clientWidth / 5.6));
      const rows = Math.max(6, Math.ceil(el.clientHeight / 9));
      let out = "";
      for (let r = 0; r < rows; r++) {
        for (let c = 0; c < cols; c++) out += Math.random() < .16 ? " " : NOISE[(Math.random() * NOISE.length) | 0];
        out += "\n";
      }
      return out;
    };
    const scrambleTo = (el, from, to, ms, done) => {
      const start = performance.now();
      const len = Math.max(from.length, to.length);
      const tick = (now) => {
        const p = Math.min(1, (now - start) / ms);
        const settled = Math.floor(p * to.length);
        let txt = "";
        for (let i = 0; i < len; i++) {
          if (i < settled) txt += to[i] || "";
          else if (i < to.length || p < .5) txt += to[i] === " " ? " " : NOISE[(Math.random() * NOISE.length) | 0];
        }
        el.textContent = txt;
        if (p < 1) requestAnimationFrame(tick); else { el.textContent = to; done && done(); }
      };
      requestAnimationFrame(tick);
    };

    const swap = (i) => {
      if (busy) return;
      busy = true;
      const slot = slots[i];
      const shown = new Set(state.map((t) => t.name));
      const pool = TEAMS.filter((t) => !shown.has(t.name));
      const next = pool[(Math.random() * pool.length) | 0];
      const img = $("img", slot), name = $(".slot-name", slot), noise = $(".slot-noise", slot);
      if (reduced) {
        img.src = src(next); paint(slot, next); name.textContent = next.name;
        slot.setAttribute("aria-label", `${next.name}. Decrypt another team`); state[i] = next; busy = false; return;
      }
      const shards = $$(".slot-shard", slot);
      const amp = Math.max(10, slot.clientWidth / 9);
      const ENC = rnd(440, 560) | 0, DEC = rnd(640, 820) | 0;
      const running = [];
      const play = (el, kf, duration, delay = 0) => running.push(el.animate(kf, { duration, delay, fill: "both" }));
      const noiseTimer = setInterval(() => { noise.textContent = noiseText(noise); }, 60);
      noise.textContent = noiseText(noise);
      slot.classList.add("is-glitch");
      play($(".slot-art", slot), joltFrames(amp), ENC + DEC);
      play(img, bodyFrames(true, amp), ENC);
      play(noise, noiseFrames(true), ENC);
      shards.forEach((s) => play(s, shardFrames(amp), ENC * rnd(.6, .9), rnd(0, ENC * .3)));
      scrambleTo(name, state[i].name, state[i].name.replace(/\S/g, "#"), ENC * .9);
      setTimeout(() => {
        img.src = src(next);
        paint(slot, next);
        slot.setAttribute("aria-label", `${next.name}. Decrypt another team`);
        state[i] = next;
        const decrypt = () => {
          play(img, bodyFrames(false, amp), DEC);
          play(noise, noiseFrames(false), DEC * .85);
          shards.forEach((s) => play(s, shardFrames(amp), DEC * rnd(.5, .8), rnd(0, DEC * .25)));
          scrambleTo(name, name.textContent, next.name, 620);
          setTimeout(() => {
            slot.classList.remove("is-glitch");
            clearInterval(noiseTimer);
            running.forEach((a) => a.cancel());
            busy = false;
          }, DEC + 40);
        };
        (img.decode ? img.decode() : Promise.resolve()).catch(() => {}).then(decrypt);
      }, ENC);
    };
    const randomSwap = () => {
      if (!visible || document.hidden) return;
      let i;
      do { i = (Math.random() * slots.length) | 0; } while (i === lastSlot && slots.length > 1);
      lastSlot = i;
      swap(i);
    };
    const restart = () => { clearInterval(timer); timer = setInterval(randomSwap, reduced ? 5000 : 2600); };
    slots.forEach((s, i) => s.addEventListener("click", () => { lastSlot = i; swap(i); restart(); }));
    if ("IntersectionObserver" in window) new IntersectionObserver(([e]) => { visible = e.isIntersecting; }).observe(lineup);
    restart();
  }

  /* ---------- team cards: colored outline follows the cursor ---------- */
  if (finePointer) {
    $$(".member").forEach((card) => {
      card.addEventListener("pointermove", (e) => {
        const r = card.getBoundingClientRect();
        card.style.setProperty("--mx", (e.clientX - r.left) + "px");
        card.style.setProperty("--my", (e.clientY - r.top) + "px");
      });
    });
  }

  /* ---------- magnetic buttons ---------- */
  if (finePointer && !reduced) {
    $$("[data-magnetic]").forEach((b) => {
      b.style.transition = "transform .35s cubic-bezier(.2,.8,.2,1)";
      b.addEventListener("pointermove", (e) => {
        const r = b.getBoundingClientRect();
        b.style.transform = `translate(${(e.clientX - r.left - r.width / 2) * .16}px, ${(e.clientY - r.top - r.height / 2) * .28}px)`;
      });
      b.addEventListener("pointerleave", () => { b.style.transform = ""; });
    });
  }

  /* ---------- marquee: pixel loop that never stops ----------
     The list is duplicated; the loop period is measured every frame as the
     offset of the first copied item, so when a hovered logo opens its name
     and pushes the others aside, the wrap point follows and nothing jumps. */
  const track = $(".marquee-track");
  if (track) {
    const originals = [...track.children];
    originals.forEach((li) => {
      const copy = li.cloneNode(true);
      copy.setAttribute("aria-hidden", "true");
      track.append(copy);
    });
    const firstCopy = track.children[originals.length];
    const SPEED = 24; // px per second
    let x = 0, prev = performance.now();
    const step = (now) => {
      const dt = Math.min(now - prev, 64) / 1000; // clamp after tab switches
      prev = now;
      const period = firstCopy.offsetLeft;
      x -= SPEED * dt;
      if (period > 0) while (-x >= period) x += period;
      track.style.transform = `translate3d(${x}px,0,0)`;
      requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  /* ---------- reveal / stagger / workflow line ---------- */
  $$("[data-stagger]").forEach((g) => [...g.children].forEach((c, k) => c.style.setProperty("--k", k % 4)));
  $$(".flow-step").forEach((s, k) => s.style.setProperty("--k", k));
  const show = (el) => {
    el.classList.add("is-in");
    if (el.id === "demo") runTerminal();
  };
  if ("IntersectionObserver" in window && !reduced) {
    const io = new IntersectionObserver((entries) => {
      for (const e of entries) if (e.isIntersecting) { show(e.target); io.unobserve(e.target); }
    }, { threshold: .18 });
    $$("[data-reveal], [data-stagger], [data-flow]").forEach((el) => io.observe(el));
  } else {
    $$("[data-reveal], [data-stagger], [data-flow]").forEach((el) => el.classList.add("is-in"));
  }

  /* ---------- assessment mode tabs ---------- */
  const tablist = $(".tabs");
  if (tablist) {
    const tabs = $$("[role=tab]", tablist);
    const tabIndicator = $(".tab-indicator", tablist);
    const select = (tab, focus) => {
      tabs.forEach((t) => {
        const on = t === tab;
        t.setAttribute("aria-selected", on);
        t.tabIndex = on ? 0 : -1;
        document.getElementById(t.getAttribute("aria-controls")).hidden = !on;
      });
      tabIndicator.style.width = tab.offsetWidth + "px";
      tabIndicator.style.transform = `translateX(${tab.offsetLeft}px)`;
      if (focus) tab.focus();
    };
    tabs.forEach((t, i) => {
      t.addEventListener("click", () => select(t));
      t.addEventListener("keydown", (e) => {
        if (e.key === "ArrowRight") select(tabs[(i + 1) % tabs.length], true);
        if (e.key === "ArrowLeft") select(tabs[(i - 1 + tabs.length) % tabs.length], true);
      });
    });
    const current = () => tabs.find((t) => t.getAttribute("aria-selected") === "true");
    select(current());
    addEventListener("resize", () => select(current()));
    document.fonts && document.fonts.ready.then(() => select(current()));
  }

  /* ---------- terminal: type the command, then print results ---------- */
  const terminal = $("#demo");
  const cmd = $("#cmd");
  const fullCmd = cmd.textContent;
  const lines = $$(".terminal-result, .caption", terminal);
  let typing = false;
  function runTerminal() {
    if (typing || reduced) return;
    typing = true;
    terminal.classList.add("is-typing");
    lines.forEach((l) => l.classList.remove("is-shown"));
    cmd.textContent = "";
    let i = 0;
    const type = () => {
      cmd.textContent = fullCmd.slice(0, ++i);
      if (i < fullCmd.length) return setTimeout(type, 28 + Math.random() * 40);
      lines.forEach((l, k) => setTimeout(() => {
        l.classList.add("is-shown");
        if (k === lines.length - 1) { terminal.classList.remove("is-typing"); typing = false; }
      }, 450 + k * 380));
    };
    setTimeout(type, 300);
  }
  const replay = $("#replay");
  if (!reduced) { replay.hidden = false; replay.addEventListener("click", runTerminal); }

  const copyButton = $("#copy");
  const status = $("#copy-status");
  copyButton.hidden = false;
  copyButton.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(fullCmd);
      status.textContent = "Copied.";
      copyButton.textContent = "Copied ✓";
      setTimeout(() => { copyButton.textContent = "Copy command"; }, 1600);
    } catch {
      const selection = getSelection();
      if (selection) selection.selectAllChildren(cmd);
      status.textContent = "Command selected. Copy it with your keyboard.";
    }
  });
})();
