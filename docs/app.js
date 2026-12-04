(() => {
  "use strict";

  const STORAGE_KEY_CODE1 = "inv_2912_code1";
  const STORAGE_KEY_PACK = "inv_2912_packing_v1";
  const STORAGE_KEY_OPENED = "inv_2912_opened_cards_v1";

  let vaultCache = null;
  let countdownTimer = null;

  const els = {
    body: document.body,
    lockScreen: document.getElementById("lock-screen"),
    lockFrame: document.querySelector(".lock-frame"),
    unlockForm: document.getElementById("unlock-form"),
    accessCode: document.getElementById("access-code"),
    unlockBtn: document.getElementById("unlock-btn"),
    lockError: document.getElementById("lock-error"),
    invitationView: document.getElementById("invitation-view"),
    relockBtn: document.getElementById("relock-btn"),
    topDate: document.getElementById("top-date"),
    heroKicker: document.getElementById("hero-kicker"),
    heroTitle: document.getElementById("hero-title"),
    heroMessage: document.getElementById("hero-message"),
    heroSubnote: document.getElementById("hero-subnote"),
    cdDays: document.getElementById("cd-days"),
    cdHours: document.getElementById("cd-hours"),
    cdMins: document.getElementById("cd-mins"),
    cdSecs: document.getElementById("cd-secs"),
    cdGrid: document.getElementById("countdown-grid"),
    cdCaption: document.getElementById("countdown-caption"),
    greetingsKicker: document.getElementById("greetings-kicker"),
    greetingsHeading: document.getElementById("greetings-heading"),
    greetingsSubtitle: document.getElementById("greetings-subtitle"),
    greetingsGrid: document.getElementById("greetings-grid"),
    timelineKicker: document.getElementById("timeline-kicker"),
    timelineHeading: document.getElementById("timeline-heading"),
    timelineSubtitle: document.getElementById("timeline-subtitle"),
    timelineList: document.getElementById("timeline-list"),
    packingKicker: document.getElementById("packing-kicker"),
    packingHeading: document.getElementById("packing-heading"),
    packingSubtitle: document.getElementById("packing-subtitle"),
    packingGroups: document.getElementById("packing-groups"),
    packingProgressLabel: document.getElementById("packing-progress-label"),
    packingProgressBar: document.getElementById("packing-progress-bar"),
    packingResetBtn: document.getElementById("packing-reset-btn"),
    secretForm: document.getElementById("secret-form"),
    secretCode: document.getElementById("secret-code"),
    secretBtn: document.getElementById("secret-btn"),
    secretError: document.getElementById("secret-error"),
    secretLocked: document.getElementById("secret-locked"),
    secretUnlocked: document.getElementById("secret-unlocked"),
    secretIntro: document.getElementById("secret-intro"),
    secretStops: document.getElementById("secret-stops"),
    footerClosing: document.getElementById("footer-closing"),
    footerSignature: document.getElementById("footer-signature"),
    lightbox: document.getElementById("lightbox"),
    lightboxImg: document.getElementById("lightbox-img"),
    lightboxClose: document.getElementById("lightbox-close"),
    confettiCanvas: document.getElementById("confetti-canvas"),
  };

  /* -------------------------------------------------------
     Web Crypto AES-256-GCM + PBKDF2-HMAC-SHA256 Decryption
     ------------------------------------------------------- */
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function decryptBlob(blob, rawCode) {
    const normalized = rawCode.trim().toLowerCase();
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      enc.encode(normalized),
      { name: "PBKDF2" },
      false,
      ["deriveKey"]
    );
    const key = await crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: b64ToBytes(blob.salt),
        iterations: blob.iter || 200000,
        hash: "SHA-256",
      },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBytes(blob.iv) },
      key,
      b64ToBytes(blob.ct)
    );
    const jsonText = new TextDecoder().decode(decrypted);
    return JSON.parse(jsonText);
  }

  async function loadVault() {
    if (vaultCache) return vaultCache;
    const res = await fetch("vault.json", { cache: "no-store" });
    if (!res.ok) throw new Error("Ni mogoče naložiti šifrirane vsebine.");
    vaultCache = await res.json();
    return vaultCache;
  }

  /* -------------------------------------------------------
     Minimalist Champagne & Ivory Confetti
     ------------------------------------------------------- */
  const confetti = (() => {
    const canvas = els.confettiCanvas;
    const ctx = canvas.getContext("2d");
    let particles = [];
    let rafId = null;

    function resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = window.innerWidth * dpr;
      canvas.height = window.innerHeight * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    window.addEventListener("resize", resize);
    resize();

    const palette = ["#9A7B4F", "#C5A87E", "#E6D7BE", "#161614", "#B89A6D"];

    function burst(originX, originY) {
      const count = 42;
      for (let i = 0; i < count; i++) {
        const angle = -Math.PI / 2 + (Math.random() - 0.5) * 1.9;
        const speed = 2.6 + Math.random() * 4.4;
        particles.push({
          x: originX,
          y: originY,
          vx: Math.cos(angle) * speed,
          vy: Math.sin(angle) * speed - 1.5,
          w: 4 + Math.random() * 4.5,
          h: 2.5 + Math.random() * 3,
          rot: Math.random() * Math.PI * 2,
          vrot: (Math.random() - 0.5) * 0.14,
          color: palette[Math.floor(Math.random() * palette.length)],
          alpha: 1,
          life: 0,
          maxLife: 75 + Math.random() * 45,
        });
      }
      if (!rafId) tick();
    }

    function tick() {
      ctx.clearRect(0, 0, window.innerWidth, window.innerHeight);
      particles = particles.filter((p) => p.life < p.maxLife);
      for (const p of particles) {
        p.life += 1;
        p.vy += 0.085;
        p.vx *= 0.99;
        p.x += p.vx;
        p.y += p.vy;
        p.rot += p.vrot;
        p.alpha = Math.max(0, 1 - p.life / p.maxLife);

        ctx.save();
        ctx.translate(p.x, p.y);
        ctx.rotate(p.rot);
        ctx.globalAlpha = p.alpha * 0.85;
        ctx.fillStyle = p.color;
        ctx.fillRect(-p.w / 2, -p.h / 2, p.w, p.h);
        ctx.restore();
      }
      if (particles.length > 0) {
        rafId = requestAnimationFrame(tick);
      } else {
        rafId = null;
      }
    }

    return { burst };
  })();

  /* -------------------------------------------------------
     Countdown
     ------------------------------------------------------- */
  function startCountdown(isoTarget, captionText, doneText) {
    if (countdownTimer) clearInterval(countdownTimer);
    const targetMs = new Date(isoTarget).getTime();
    els.cdCaption.textContent = captionText;

    function update() {
      const diff = targetMs - Date.now();
      if (diff <= 0) {
        els.cdDays.textContent = "00";
        els.cdHours.textContent = "00";
        els.cdMins.textContent = "00";
        els.cdSecs.textContent = "00";
        els.cdCaption.textContent = doneText || "Čas je za odhod — uživajta!";
        clearInterval(countdownTimer);
        return;
      }
      const totalSecs = Math.floor(diff / 1000);
      const days = Math.floor(totalSecs / 86400);
      const hours = Math.floor((totalSecs % 86400) / 3600);
      const mins = Math.floor((totalSecs % 3600) / 60);
      const secs = totalSecs % 60;

      els.cdDays.textContent = String(days).padStart(2, "0");
      els.cdHours.textContent = String(hours).padStart(2, "0");
      els.cdMins.textContent = String(mins).padStart(2, "0");
      els.cdSecs.textContent = String(secs).padStart(2, "0");
    }

    update();
    countdownTimer = setInterval(update, 1000);
  }

  /* -------------------------------------------------------
     Render Greetings
     ------------------------------------------------------- */
  function getOpenedCards() {
    try {
      return new Set(JSON.parse(sessionStorage.getItem(STORAGE_KEY_OPENED) || "[]"));
    } catch {
      return new Set();
    }
  }

  function saveOpenedCards(set) {
    try {
      sessionStorage.setItem(STORAGE_KEY_OPENED, JSON.stringify([...set]));
    } catch {
      // ignore
    }
  }

  function renderGreetings(data) {
    els.greetingsKicker.textContent = data.greetingsMeta.kicker;
    els.greetingsHeading.textContent = data.greetingsMeta.title;
    els.greetingsSubtitle.textContent = data.greetingsMeta.subtitle;
    els.greetingsGrid.innerHTML = "";

    const opened = getOpenedCards();

    data.greetings.forEach((g, idx) => {
      const id = g.id || `card-${idx}`;
      const card = document.createElement("div");
      card.className = "greeting-card";

      const isOpen = opened.has(id);
      if (isOpen) card.classList.add("is-open");

      const closedBtn = document.createElement("button");
      closedBtn.type = "button";
      closedBtn.className = "greeting-closed";
      closedBtn.hidden = isOpen;
      closedBtn.innerHTML = `
        <span class="envelope-seal" aria-hidden="true">${escapeHtml(g.initial || g.name.charAt(0))}</span>
        <span class="envelope-name">${escapeHtml(g.name)}</span>
        <span class="envelope-cta">${escapeHtml(g.cta || "Odpri voščilo")}</span>
      `;

      const openDiv = document.createElement("div");
      openDiv.className = "greeting-open";
      openDiv.hidden = !isOpen;

      const mediaHtml = buildMediaHtml(g.media, g.name);
      openDiv.innerHTML = `
        <div class="greeting-open-head">
          <h3 class="greeting-open-name">${escapeHtml(g.name)}</h3>
          <span class="greeting-open-tag">${escapeHtml(g.tag || "Voščilo")}</span>
        </div>
        <p class="greeting-body">${escapeHtml(g.message)}</p>
        ${mediaHtml}
        <div class="greeting-footer">
          <span class="greeting-sign">${escapeHtml(g.signature || `— ${g.name}`)}</span>
          <button type="button" class="text-action subtle fold-btn">Zapri kuverto</button>
        </div>
      `;

      closedBtn.addEventListener("click", () => {
        const rect = closedBtn.getBoundingClientRect();
        confetti.burst(rect.left + rect.width / 2, rect.top + rect.height * 0.4);
        card.classList.add("is-open");
        closedBtn.hidden = true;
        openDiv.hidden = false;
        opened.add(id);
        saveOpenedCards(opened);
      });

      const foldBtn = openDiv.querySelector(".fold-btn");
      foldBtn.addEventListener("click", () => {
        card.classList.remove("is-open");
        openDiv.hidden = true;
        closedBtn.hidden = false;
        opened.delete(id);
        saveOpenedCards(opened);
      });

      const img = openDiv.querySelector(".greeting-media img");
      if (img) {
        img.addEventListener("click", () => {
          els.lightboxImg.src = img.src;
          els.lightboxImg.alt = img.alt;
          els.lightbox.hidden = false;
        });
      }

      card.appendChild(closedBtn);
      card.appendChild(openDiv);
      els.greetingsGrid.appendChild(card);
    });
  }

  function buildMediaHtml(media, name) {
    if (!media || !media.dataUrl) return "";
    if (media.kind === "image") {
      return `<div class="greeting-media"><img src="${media.dataUrl}" alt="Fotografija — ${escapeHtml(name)}"></div>`;
    }
    if (media.kind === "audio") {
      return `<div class="greeting-media"><audio controls preload="metadata" src="${media.dataUrl}"></audio></div>`;
    }
    if (media.kind === "video") {
      return `<div class="greeting-media"><video controls playsinline preload="metadata" src="${media.dataUrl}"></video></div>`;
    }
    return "";
  }

  /* -------------------------------------------------------
     Render Mystery Timeline
     ------------------------------------------------------- */
  function renderTimeline(data) {
    els.timelineKicker.textContent = data.timelineMeta.kicker;
    els.timelineHeading.textContent = data.timelineMeta.title;
    els.timelineSubtitle.textContent = data.timelineMeta.subtitle;
    els.timelineList.innerHTML = "";

    data.timeline.forEach((step) => {
      const li = document.createElement("li");
      li.className = "timeline-item";
      li.innerHTML = `
        <div class="timeline-numeral" aria-hidden="true">${escapeHtml(step.numeral)}</div>
        <div class="timeline-content">
          <p class="timeline-time">${escapeHtml(step.time)}</p>
          <h3 class="timeline-title">${escapeHtml(step.title)}</h3>
          <p class="timeline-desc">${escapeHtml(step.description)}</p>
        </div>
      `;
      els.timelineList.appendChild(li);
    });
  }

  /* -------------------------------------------------------
     Render Interactive Packing Checklist
     ------------------------------------------------------- */
  function loadPackingState() {
    try {
      return JSON.parse(localStorage.getItem(STORAGE_KEY_PACK) || "{}");
    } catch {
      return {};
    }
  }

  function savePackingState(state) {
    try {
      localStorage.setItem(STORAGE_KEY_PACK, JSON.stringify(state));
    } catch {
      // ignore
    }
  }

  function renderPacking(data) {
    els.packingKicker.textContent = data.packingMeta.kicker;
    els.packingHeading.textContent = data.packingMeta.title;
    els.packingSubtitle.textContent = data.packingMeta.subtitle;
    els.packingGroups.innerHTML = "";

    const state = loadPackingState();
    let totalItems = 0;

    data.packing.forEach((group, gIdx) => {
      const box = document.createElement("div");
      box.className = "packing-group";

      const title = document.createElement("h3");
      title.className = "packing-group-title";
      title.textContent = group.title;
      box.appendChild(title);

      if (group.hint) {
        const hint = document.createElement("p");
        hint.className = "packing-group-hint";
        hint.textContent = group.hint;
        box.appendChild(hint);
      }

      const ul = document.createElement("ul");
      ul.className = "packing-items";

      group.items.forEach((item, iIdx) => {
        totalItems++;
        const key = item.id || `p-${gIdx}-${iIdx}`;
        const li = document.createElement("li");
        li.className = "packing-item";

        const label = document.createElement("label");
        label.className = "packing-label";

        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.className = "packing-checkbox";
        cb.checked = Boolean(state[key]);
        cb.addEventListener("change", () => {
          state[key] = cb.checked;
          savePackingState(state);
          updatePackingProgress(state, totalItems);
        });

        const textWrap = document.createElement("span");
        textWrap.className = "packing-text";

        const mainSpan = document.createElement("span");
        mainSpan.className = "packing-main";
        mainSpan.textContent = item.label;
        textWrap.appendChild(mainSpan);

        if (item.note) {
          const noteSpan = document.createElement("span");
          noteSpan.className = "packing-note";
          noteSpan.textContent = item.note;
          textWrap.appendChild(noteSpan);
        }

        label.appendChild(cb);
        label.appendChild(textWrap);
        li.appendChild(label);
        ul.appendChild(li);
      });

      box.appendChild(ul);
      els.packingGroups.appendChild(box);
    });

    updatePackingProgress(state, totalItems);

    els.packingResetBtn.onclick = () => {
      Object.keys(state).forEach((k) => delete state[k]);
      savePackingState(state);
      els.packingGroups.querySelectorAll(".packing-checkbox").forEach((cb) => {
        cb.checked = false;
      });
      updatePackingProgress(state, totalItems);
    };
  }

  function updatePackingProgress(state, total) {
    const checked = Object.values(state).filter(Boolean).length;
    const pct = total > 0 ? Math.round((checked / total) * 100) : 0;
    els.packingProgressLabel.textContent =
      checked === total && total > 0
        ? `Vse pripravljeno (${checked} / ${total})`
        : `${checked} / ${total} pripravljeno`;
    els.packingProgressBar.style.width = `${pct}%`;
  }

  /* -------------------------------------------------------
     Render Layer 2 Secret Locations
     ------------------------------------------------------- */
  function renderSecrets(secrets) {
    els.secretIntro.textContent = secrets.intro || "";
    els.secretStops.innerHTML = "";

    secrets.stops.forEach((stop) => {
      const div = document.createElement("div");
      div.className = "stop-card";
      div.innerHTML = `
        <div>
          <p class="stop-time">${escapeHtml(stop.time)}</p>
          <h3 class="stop-name">${escapeHtml(stop.name)}</h3>
          <p class="stop-addr">${escapeHtml(stop.address)}</p>
          <p class="stop-note">${escapeHtml(stop.note)}</p>
        </div>
        ${
          stop.mapUrl
            ? `<a class="stop-map-link" href="${escapeAttr(stop.mapUrl)}" target="_blank" rel="noopener noreferrer">Zemljevid ↗</a>`
            : ""
        }
      `;
      els.secretStops.appendChild(div);
    });

    els.secretLocked.hidden = true;
    els.secretUnlocked.hidden = false;
    const rect = els.secretUnlocked.getBoundingClientRect();
    confetti.burst(rect.left + rect.width / 2, Math.max(120, rect.top + 60));
  }

  /* -------------------------------------------------------
     Render Full Invitation
     ------------------------------------------------------- */
  function renderInvitation(data, instant = false) {
    document.title = data.pageTitle || "Vabilo · 29. december";
    els.topDate.textContent = data.topDate;
    els.heroKicker.textContent = data.hero.kicker;
    els.heroTitle.textContent = data.hero.title;
    els.heroMessage.textContent = data.hero.message;
    els.heroSubnote.textContent = data.hero.subnote || "";

    startCountdown(data.countdown.targetIso, data.countdown.caption, data.countdown.doneText);
    renderGreetings(data);
    renderTimeline(data);
    renderPacking(data);

    els.footerClosing.textContent = data.footer.closing;
    els.footerSignature.textContent = data.footer.signature;

    if (instant) {
      els.lockScreen.hidden = true;
      els.body.classList.remove("is-locked");
      els.invitationView.hidden = false;
      return;
    }

    // Transition from dark lock screen to alabaster paper
    els.lockScreen.classList.add("is-leaving");
    setTimeout(() => {
      els.lockScreen.hidden = true;
      els.body.classList.remove("is-locked");
      els.invitationView.hidden = false;
      window.scrollTo({ top: 0, behavior: "instant" });
    }, 420);
  }

  /* -------------------------------------------------------
     Unlock Flows
     ------------------------------------------------------- */
  async function tryUnlockLayer1(code, persist = true) {
    els.lockError.textContent = "";
    els.unlockBtn.disabled = true;
    try {
      const vault = await loadVault();
      const data = await decryptBlob(vault.invitation, code);
      if (persist) {
        try {
          localStorage.setItem(STORAGE_KEY_CODE1, code.trim());
        } catch {
          // ignore
        }
      }
      renderInvitation(data, false);
    } catch {
      els.lockError.textContent = "Koda se ne ujema. Preveri zapis na vabilu.";
      els.lockFrame.classList.remove("shake");
      void els.lockFrame.offsetWidth;
      els.lockFrame.classList.add("shake");
      els.accessCode.focus();
      els.accessCode.select();
    } finally {
      els.unlockBtn.disabled = false;
    }
  }

  els.unlockForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const code = els.accessCode.value;
    if (!code.trim()) return;
    tryUnlockLayer1(code, true);
  });

  els.secretForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const code = els.secretCode.value;
    if (!code.trim()) return;
    els.secretError.textContent = "";
    els.secretBtn.disabled = true;
    try {
      const vault = await loadVault();
      const secrets = await decryptBlob(vault.secrets, code);
      renderSecrets(secrets);
    } catch {
      els.secretError.textContent = "Ta koda še ni prava — počakaj do 29. decembra v avtu.";
      els.secretCode.focus();
      els.secretCode.select();
    } finally {
      els.secretBtn.disabled = false;
    }
  });

  els.relockBtn.addEventListener("click", () => {
    try {
      localStorage.removeItem(STORAGE_KEY_CODE1);
      sessionStorage.removeItem(STORAGE_KEY_OPENED);
    } catch {
      // ignore
    }
    window.location.reload();
  });

  els.lightboxClose.addEventListener("click", () => {
    els.lightbox.hidden = true;
  });

  els.lightbox.addEventListener("click", (e) => {
    if (e.target === els.lightbox) els.lightbox.hidden = true;
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !els.lightbox.hidden) els.lightbox.hidden = true;
  });

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function escapeAttr(str) {
    return escapeHtml(str);
  }

  /* -------------------------------------------------------
     Auto-unlock if already unlocked on this device
     ------------------------------------------------------- */
  async function init() {
    try {
      const saved = localStorage.getItem(STORAGE_KEY_CODE1);
      if (saved) {
        const vault = await loadVault();
        const data = await decryptBlob(vault.invitation, saved);
        renderInvitation(data, true);
        return;
      }
    } catch {
      try {
        localStorage.removeItem(STORAGE_KEY_CODE1);
      } catch {
        // ignore
      }
    }
  }

  init();
})();
