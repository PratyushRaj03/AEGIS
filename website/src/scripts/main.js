const SCREENS = [
  {
    id: "command_center",
    label: "Command Center",
    title: "Command Center overview",
    caption:
      "Consolidates SQLite WAL connectivity, bidirectional flow volume, SHA-256 validated ML status, six-agent investigation metrics, rule hits, and risk trajectories.",
    src: "/screenshots/command_center.png",
    alt: "AEGIS Command Center desktop capture displaying SQLite status, telemetry counts, ML validation, agent roster, and risk charts"
  },
  {
    id: "network_monitor",
    label: "Network Monitor",
    title: "Telemetry ingestion and live Npcap monitor",
    caption:
      "Import PCAP, PCAPNG, or CICIDS/UNSW CSV datasets, inspect traffic volume and flow explorer tables, or open Live Telemetry Monitor under explicit authorization.",
    src: "/screenshots/network_monitor.png",
    alt: "AEGIS Network Monitor desktop capture displaying traffic volume charts, bidirectional flow counts, dataset import controls, and Live Telemetry Monitor tab"
  },
  {
    id: "threat_detection",
    label: "Threat Detection",
    title: "Explainable ML scoring and rule triggers",
    caption:
      "Displays feature drivers, class distributions, deterministic rule matches, and an explicit epistemic notice separating ML hypotheses from verified incidents.",
    src: "/screenshots/threat_detection.png",
    alt: "AEGIS Threat Detection desktop capture displaying SHA-256 verified ML scoring, predicted class counts, and epistemic posture details"
  },
  {
    id: "investigation_lab",
    label: "Investigation Lab",
    title: "Coordinated six-agent LangGraph execution",
    caption:
      "Tracks supervisor routing steps, evidence provenance, correlated timelines, contradiction checks, and investigation-to-incident case handoffs.",
    src: "/screenshots/investigation_lab.png",
    alt: "AEGIS Investigation Lab desktop capture displaying LangGraph supervisor decisions, step traces, and incident conversion controls"
  },
  {
    id: "threat_intelligence",
    label: "Threat Intelligence",
    title: "Zero-key public feeds and local IOC cache",
    caption:
      "Manages local indicators across IPv4, IPv6, domains, URLs, hashes, and CVEs synced from CISA KEV, URLhaus, ThreatFox, and Feodo Tracker.",
    src: "/screenshots/threat_intelligence.png",
    alt: "AEGIS Threat Intelligence desktop capture displaying cached IOC records and opt-in public feed management"
  },
  {
    id: "ai_agents",
    label: "AI Agents",
    title: "Six specialized defensive agents",
    caption:
      "Inspect and run individual agents covering Network Monitoring, Threat Detection, Log Analysis, Threat Intelligence, Investigation, and Incident Response.",
    src: "/screenshots/ai_agents.png",
    alt: "AEGIS AI Agents desktop capture listing all six specialized defensive agents and structured run parameters"
  },
  {
    id: "incident_reports",
    label: "Incident Reports",
    title: "Case management and PDF/JSON exports",
    caption:
      "Tracks Suspected vs Confirmed state, checklists, milestones, weighted 0 to 100 risk scores, reviewed evidence, and SHA-256 verified case archives.",
    src: "/screenshots/incident_reports.png",
    alt: "AEGIS Incident Reports desktop capture displaying incident lifecycle tables, risk badges, and PDF/JSON report controls"
  },
  {
    id: "model_laboratory",
    label: "Model Laboratory",
    title: "Calibration, KS/PSI drift, and cross-dataset audit",
    caption:
      "Run leakage-safe ML training on normalized captures, inspect holdout Platt calibration and generalization benchmarks, and promote verified candidates.",
    src: "/screenshots/model_laboratory.png",
    alt: "AEGIS Model Laboratory desktop capture displaying built-in Scikit-learn models, cross-dataset evaluation, and calibration controls"
  }
];

function initMobileNav() {
  const toggleBtn = document.getElementById("nav-toggle");
  const drawer = document.getElementById("mobile-menu");
  if (!toggleBtn || !drawer) return;

  const setOpen = (open) => {
    drawer.hidden = !open;
    toggleBtn.setAttribute("aria-expanded", open ? "true" : "false");
  };

  toggleBtn.addEventListener("click", () => {
    const isOpen = toggleBtn.getAttribute("aria-expanded") === "true";
    setOpen(!isOpen);
  });

  drawer.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => setOpen(false));
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !drawer.hidden) {
      setOpen(false);
      toggleBtn.focus();
    }
  });
}

function initGallery() {
  const tabs = Array.from(document.querySelectorAll(".ag-gallery-tab"));
  const panel = document.getElementById("gallery-panel");
  const img = document.getElementById("gallery-img");
  const rawLink = document.getElementById("gallery-raw-link");
  const title = document.getElementById("gallery-title");
  const caption = document.getElementById("gallery-caption");
  const indexEl = document.getElementById("gallery-index");
  const prevBtn = document.getElementById("gallery-prev");
  const nextBtn = document.getElementById("gallery-next");

  const inspectBtn = document.getElementById("inspect-full-btn");
  const dialog = document.getElementById("screen-dialog");
  const dialogClose = document.getElementById("dialog-close");
  const dialogTitle = document.getElementById("dialog-title");
  const dialogImg = document.getElementById("dialog-img");
  const dialogCaption = document.getElementById("dialog-caption");

  if (!tabs.length || !panel || !img || !title || !caption || !indexEl) return;

  let activeIdx = 0;

  const renderScreen = (idx) => {
    activeIdx = ((idx % SCREENS.length) + SCREENS.length) % SCREENS.length;
    const screen = SCREENS[activeIdx];

    tabs.forEach((tab, i) => {
      const selected = i === activeIdx;
      tab.setAttribute("aria-selected", selected ? "true" : "false");
      tab.tabIndex = selected ? 0 : -1;
    });

    panel.setAttribute("aria-labelledby", `tab-${screen.id}`);
    img.src = screen.src;
    img.alt = screen.alt;
    if (rawLink) rawLink.href = screen.src;
    title.textContent = screen.title;
    caption.textContent = screen.caption;
    indexEl.textContent = `Screen ${String(activeIdx + 1).padStart(2, "0")} of ${String(SCREENS.length).padStart(2, "0")}`;

    if (dialogTitle && dialogImg && dialogCaption) {
      dialogTitle.textContent = `${screen.label}: ${screen.title}`;
      dialogImg.src = screen.src;
      dialogImg.alt = screen.alt;
      dialogCaption.textContent = screen.caption;
    }
  };

  tabs.forEach((tab, idx) => {
    tab.addEventListener("click", () => renderScreen(idx));
    tab.addEventListener("keydown", (event) => {
      let target = -1;
      if (event.key === "ArrowRight") target = (idx + 1) % SCREENS.length;
      else if (event.key === "ArrowLeft") target = (idx - 1 + SCREENS.length) % SCREENS.length;
      else if (event.key === "Home") target = 0;
      else if (event.key === "End") target = SCREENS.length - 1;
      if (target >= 0) {
        event.preventDefault();
        renderScreen(target);
        tabs[target].focus();
      }
    });
  });

  prevBtn?.addEventListener("click", () => renderScreen(activeIdx - 1));
  nextBtn?.addEventListener("click", () => renderScreen(activeIdx + 1));

  if (dialog && typeof dialog.showModal === "function") {
    inspectBtn?.addEventListener("click", () => dialog.showModal());
    dialogClose?.addEventListener("click", () => dialog.close());
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close();
    });
  }

  renderScreen(0);
}

function initFaq() {
  const triggers = Array.from(document.querySelectorAll(".ag-faq-trigger"));
  triggers.forEach((trigger) => {
    trigger.addEventListener("click", () => {
      const id = trigger.getAttribute("aria-controls");
      const panel = id ? document.getElementById(id) : null;
      if (!panel) return;
      const expanded = trigger.getAttribute("aria-expanded") === "true";
      trigger.setAttribute("aria-expanded", expanded ? "false" : "true");
      panel.hidden = expanded;
    });
  });
}

function initCopyChecksum() {
  const btn = document.getElementById("copy-sha-btn");
  const label = document.getElementById("copy-btn-label");
  const digestEl = document.getElementById("sha-digest");
  const statusEl = document.getElementById("copy-status");
  if (!btn || !label || !digestEl || !statusEl) return;

  btn.addEventListener("click", async () => {
    const sha = digestEl.textContent?.trim() || "";
    try {
      await navigator.clipboard.writeText(sha);
      label.textContent = "Copied";
      statusEl.textContent = "SHA-256 checksum copied to clipboard.";
      window.setTimeout(() => {
        label.textContent = "Copy";
        statusEl.textContent = "";
      }, 2200);
    } catch {
      statusEl.textContent = "Clipboard unavailable; copy SHA-256 digest manually.";
    }
  });
}

initMobileNav();
initGallery();
initFaq();
initCopyChecksum();
