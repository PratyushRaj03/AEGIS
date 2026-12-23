document.documentElement.classList.add("js-enabled");

const REDUCED_MOTION = window.matchMedia("(prefers-reduced-motion: reduce)");

/* ---------- Screen Showcase Metadata ---------- */
const SCREENS = {
  command_center: {
    src: "/screenshots/command_center.png",
    alt: "AEGIS Command Center desktop view displaying system readiness, telemetry flow counts, model validation status, AI investigation summaries, and SOC risk analytics.",
    title: "Your investigation environment. One workstation.",
    detail:
      "Command Center consolidates local SQLite readiness, flow volume, validated ML runtimes, active agent history, behavioral rule matches, and case risk trajectories."
  },
  network_monitor: {
    src: "/screenshots/network_monitor.png",
    alt: "AEGIS Network Monitor desktop view showing packet telemetry charts, bidirectional TCP/UDP counts, flow explorer, datasets tab, and Live Telemetry Monitor tab.",
    title: "Packet & flow telemetry without payload bloat.",
    detail:
      "Import PCAP, PCAPNG, or CICIDS/UNSW CSV datasets, inspect bidirectional endpoints and packet charts, or open Live Telemetry Monitor under explicit authorization."
  },
  threat_detection: {
    src: "/screenshots/threat_detection.png",
    alt: "AEGIS Threat Detection desktop view presenting SHA-256 verified ML model scoring, class distributions, epistemic posture warnings, and detection inspection tabs.",
    title: "Explainable ML scoring separated from ground truth.",
    detail:
      "Every prediction displays feature drivers, calibration posture, deterministic rule hits, and an explicit reminder that ML predictions remain unverified hypotheses."
  },
  investigation_lab: {
    src: "/screenshots/investigation_lab.png",
    alt: "AEGIS Investigation Lab desktop view illustrating LangGraph supervisor orchestration across ML inference, detection, monitoring, and evidence timeline correlation.",
    title: "Coordinated six-agent LangGraph orchestration.",
    detail:
      "Watch supervisor node routing, inspect evidence traceability and contradiction detection across telemetry sources, and promote leads cleanly to Incident Reports."
  },
  ai_agents: {
    src: "/screenshots/ai_agents.png",
    alt: "AEGIS AI Agents desktop view displaying all six specialist agents, execution parameters, and historical findings.",
    title: "Six deterministic-first defensive AI specialists.",
    detail:
      "Run individual agents or coordinated passes covering Network Monitoring, Threat Detection, Log Analysis, Threat Intelligence, Investigation, and Incident Response."
  },
  incident_reports: {
    src: "/screenshots/incident_reports.png",
    alt: "AEGIS Incident Reports desktop view showing Suspected vs Confirmed incident tracking, case checklists, milestones, evidence verification, and PDF/JSON exports.",
    title: "Analyst-controlled case management and reporting.",
    detail:
      "Track severity, Suspected vs Confirmed state, checklists, and reviewed evidence before exporting structured PDF and SHA-256 verified JSON case packages."
  }
};

/* ---------- Interactive Pipeline Stages ---------- */
const PIPELINE_STAGES = [
  {
    title: "Stage 01 — Network Data",
    copy: "Reads authorized offline capture files or user-confirmed local Npcap streams without retaining raw application-layer payloads.",
    io: "Input: .pcap / .pcapng / .csv / Npcap frames -> Output: Validated metadata stream"
  },
  {
    title: "Stage 02 — Telemetry Ingestion",
    copy: "Verifies magic headers, enforces workspace path containment, neutralizes CSV formulas, and records SHA-256 source file checksums.",
    io: "Input: Raw telemetry file -> Output: Scoped ingestion job & file provenance"
  },
  {
    title: "Stage 03 — Flow Normalization",
    copy: "Aggregates headers into bidirectional five-tuple flows and maps columns onto the 24-feature aegis.flow.v1 representation.",
    io: "Input: Packet headers / raw CSV -> Output: Standardized flow records in SQLite"
  },
  {
    title: "Stage 04 — ML Detection",
    copy: "Verifies model SHA-256 hashes, loads via RestrictedModelUnpickler, scores flows, and runs deterministic behavioral detection rules.",
    io: "Input: aegis.flow.v1 batch -> Output: Unverified ML hypotheses & rule matches"
  },
  {
    title: "Stage 05 — Threat Intelligence",
    copy: "Queries locally cached KEV, URLhaus, ThreatFox, and Feodo Tracker IOCs (or imported JSON snapshots) strictly offline unless feeds are opted in.",
    io: "Input: Endpoints / hashes / domains -> Output: Deduplicated IOC matches"
  },
  {
    title: "Stage 06 — Event Correlation",
    copy: "Links PCAP flows, CSV imports, logs, prior investigations, and IOC matches over configurable time windows with non-causal disclaimers.",
    io: "Input: Multi-source events -> Output: Correlated relationship links & graph"
  },
  {
    title: "Stage 07 — AI Investigation",
    copy: "LangGraph StateGraph coordinates only relevant agents using a shared blackboard, flagging missing context or contradictory findings.",
    io: "Input: Case request & telemetry context -> Output: Provenance-linked findings"
  },
  {
    title: "Stage 08 — Analyst Review",
    copy: "Presents separated evidence tiers, weighted priority risk scores, case checklists, and asset attribution for explicit analyst confirmation.",
    io: "Input: Suspected case & evidence -> Output: Analyst-reviewed incident state"
  },
  {
    title: "Stage 09 — Incident Reporting",
    copy: "Generates redacted PDF narratives via ReportLab, structured JSON exports, and SHA-256 checksummed case archive bundles.",
    io: "Input: Verified incident workspace -> Output: Signed-digest PDF / JSON / ZIP package"
  }
];

/* ---------- Mobile Navigation Drawer ---------- */
function initNavigation() {
  const toggleBtn = document.getElementById("nav-toggle");
  const drawer = document.getElementById("mobile-drawer");
  const navLinks = Array.from(document.querySelectorAll('#desktop-nav a[href^="#"]'));

  if (toggleBtn && drawer) {
    const closeDrawer = () => {
      drawer.hidden = true;
      drawer.classList.remove("is-open");
      toggleBtn.setAttribute("aria-expanded", "false");
    };

    toggleBtn.addEventListener("click", () => {
      const expanded = toggleBtn.getAttribute("aria-expanded") === "true";
      if (expanded) {
        closeDrawer();
      } else {
        drawer.hidden = false;
        drawer.classList.add("is-open");
        toggleBtn.setAttribute("aria-expanded", "true");
      }
    });

    drawer.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", closeDrawer);
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !drawer.hidden) {
        closeDrawer();
        toggleBtn.focus();
      }
    });
  }

  // Active section highlight
  const sections = navLinks
    .map((link) => {
      const id = link.getAttribute("href")?.slice(1);
      const el = id ? document.getElementById(id) : null;
      return el ? { link, el } : null;
    })
    .filter(Boolean);

  if (sections.length && "IntersectionObserver" in window) {
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            sections.forEach((item) => {
              item.link.classList.toggle("is-active", item.el === entry.target);
            });
          }
        });
      },
      { rootMargin: "-35% 0px -55% 0px" }
    );
    sections.forEach((item) => observer.observe(item.el));
  }
}

/* ---------- Product Showcase Switcher ---------- */
function initShowcase() {
  const tabs = Array.from(document.querySelectorAll(".showcase-tab"));
  const img = document.getElementById("showcase-image");
  const title = document.getElementById("showcase-title");
  const detail = document.getElementById("showcase-detail");
  if (!tabs.length || !img || !title || !detail) return;

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const key = tab.dataset.screen;
      const spec = key ? SCREENS[key] : null;
      if (!spec) return;

      tabs.forEach((btn) => {
        const active = btn === tab;
        btn.classList.toggle("is-active", active);
        btn.setAttribute("aria-selected", active ? "true" : "false");
      });

      img.src = spec.src;
      img.alt = spec.alt;
      title.textContent = spec.title;
      detail.textContent = spec.detail;
    });
  });
}

/* ---------- Interactive Pipeline Stages ---------- */
function initPipeline() {
  const buttons = Array.from(document.querySelectorAll(".pipeline-stage"));
  const detailTitle = document.getElementById("pipeline-detail-title");
  const detailCopy = document.getElementById("pipeline-detail-copy");
  const detailIo = document.getElementById("pipeline-detail-io");
  if (!buttons.length || !detailTitle || !detailCopy || !detailIo) return;

  buttons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.stage || 0);
      const item = PIPELINE_STAGES[idx];
      if (!item) return;

      buttons.forEach((other) => other.classList.toggle("is-active", other === btn));
      detailTitle.textContent = item.title;
      detailCopy.textContent = item.copy;
      detailIo.textContent = item.io;
    });
  });
}

/* ---------- FAQ Accordion ---------- */
function initFaq() {
  const triggers = Array.from(document.querySelectorAll(".faq-trigger"));
  triggers.forEach((trigger) => {
    trigger.addEventListener("click", () => {
      const panelId = trigger.getAttribute("aria-controls");
      const panel = panelId ? document.getElementById(panelId) : null;
      if (!panel) return;
      const isOpen = trigger.getAttribute("aria-expanded") === "true";
      trigger.setAttribute("aria-expanded", isOpen ? "false" : "true");
      panel.hidden = isOpen;
    });
  });
}

/* ---------- Checksum Copy Action ---------- */
function initCopyChecksum() {
  const btn = document.getElementById("copy-hash-cmd");
  const cmdEl = document.getElementById("ps-command");
  const feedback = document.getElementById("copy-feedback");
  if (!btn || !cmdEl || !feedback) return;

  btn.addEventListener("click", async () => {
    const commandText = cmdEl.textContent?.trim() || "";
    try {
      await navigator.clipboard.writeText(commandText);
      feedback.textContent = "Copied PowerShell check to clipboard.";
    } catch {
      feedback.textContent = "Clipboard unavailable; copy manually from box.";
    }
    window.setTimeout(() => {
      feedback.textContent = "";
    }, 3200);
  });
}

/* ---------- Progressive Scroll Reveal ---------- */
function initScrollReveal() {
  const items = Array.from(document.querySelectorAll(".reveal-item"));
  if (!items.length || REDUCED_MOTION.matches || !("IntersectionObserver" in window)) {
    items.forEach((el) => el.classList.add("is-visible"));
    return;
  }

  const observer = new IntersectionObserver(
    (entries, obs) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          obs.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.08, rootMargin: "0px 0px -40px 0px" }
  );
  items.forEach((el) => observer.observe(el));
}

/* ---------- Restrained Atmospheric Telemetry Canvas ---------- */
function initHeroCanvas() {
  const canvas = document.getElementById("telemetry-bg");
  if (!(canvas instanceof HTMLCanvasElement)) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  let width = 0;
  let height = 0;
  let rafId = 0;
  let isVisible = true;
  const columns = [];

  const glyphs = ["0", "1", "4", "8", "A", "C", "F", "X", ":"];

  const resize = () => {
    const rect = canvas.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = Math.max(1, Math.floor(rect.width));
    height = Math.max(1, Math.floor(rect.height));
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const step = 28;
    const count = Math.ceil(width / step);
    columns.length = 0;
    for (let i = 0; i < count; i += 1) {
      columns.push({
        x: i * step + 8,
        y: Math.random() * height,
        speed: 0.25 + (i % 5) * 0.08
      });
    }
  };

  const renderFrame = (animate) => {
    ctx.clearRect(0, 0, width, height);
    ctx.font = '500 12px "IBM Plex Mono", Consolas, monospace';

    // Subtle network grid lines
    ctx.strokeStyle = "rgba(25, 217, 208, 0.045)";
    ctx.lineWidth = 1;
    for (let gx = 0; gx < width; gx += 112) {
      ctx.beginPath();
      ctx.moveTo(gx, 0);
      ctx.lineTo(gx, height);
      ctx.stroke();
    }

    for (let i = 0; i < columns.length; i += 1) {
      const col = columns[i];
      if (animate) {
        col.y += col.speed;
        if (col.y > height + 40) col.y = -20;
      }

      for (let row = 0; row < 4; row += 1) {
        const yPos = col.y - row * 24;
        if (yPos < 0 || yPos > height * 0.72) continue;
        const fade = Math.max(0, 1 - yPos / (height * 0.72)) * (0.14 - row * 0.03);
        ctx.fillStyle = `rgba(25, 217, 208, ${fade.toFixed(3)})`;
        const ch = glyphs[(i + row + Math.floor(yPos / 24)) % glyphs.length];
        ctx.fillText(ch, col.x, yPos);
      }
    }
  };

  resize();
  window.addEventListener("resize", resize);

  if (REDUCED_MOTION.matches) {
    renderFrame(false);
    return;
  }

  const heroEl = document.getElementById("top");
  if (heroEl && "IntersectionObserver" in window) {
    const obs = new IntersectionObserver((entries) => {
      isVisible = Boolean(entries[0]?.isIntersecting);
      if (isVisible && !rafId) loop();
    });
    obs.observe(heroEl);
  }

  const loop = () => {
    if (!isVisible || document.hidden) {
      rafId = 0;
      return;
    }
    renderFrame(true);
    rafId = window.requestAnimationFrame(loop);
  };
  loop();
}

initNavigation();
initShowcase();
initPipeline();
initFaq();
initCopyChecksum();
initScrollReveal();
initHeroCanvas();
