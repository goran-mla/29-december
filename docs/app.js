(() => {
  "use strict";

  const STORAGE_KEY_CODE1 = "inv_2912_code1_v2";
  const STORAGE_KEY_PACK = "inv_2912_packing_v2";
  const STORAGE_KEY_OPENED = "inv_2912_opened_cards_v2";
  const SESSION_AGE_OK = "inv_2912_age_ok";
  const SESSION_HOST_OK = "inv_2912_host_ok";

  let vaultCache = null;
  let invitationData = null;
  let mediaCryptoKey = null;
  let mediaUrlCache = new Map();
  let mediaObserver = null;
  let countdownTimer = null;
  let simulatedNowMs = null; // null = real wall clock
  let lastUnlockedCount = -1;

  const els = {
    body: document.body,
    lockScreen: document.getElementById("lock-screen"),
    lockFrame: document.getElementById("lock-frame"),
    ageGate: document.getElementById("age-gate"),
    ageYesBtn: document.getElementById("age-yes-btn"),
    ageNoBtn: document.getElementById("age-no-btn"),
    ageError: document.getElementById("age-error"),
    codeGate: document.getElementById("code-gate"),
    unlockForm: document.getElementById("unlock-form"),
    accessCode: document.getElementById("access-code"),
    unlockBtn: document.getElementById("unlock-btn"),
    lockError: document.getElementById("lock-error"),
    invitationView: document.getElementById("invitation-view"),
    topDate: document.getElementById("top-date"),
    navYear37: document.getElementById("nav-year37"),
    audioToggleBtn: document.getElementById("audio-toggle-btn"),
    audioToggleLabel: document.getElementById("audio-toggle-label"),
    relockBtn: document.getElementById("relock-btn"),
    heroKicker: document.getElementById("hero-kicker"),
    heroTitle: document.getElementById("hero-title"),
    heroMessage: document.getElementById("hero-message"),
    heroSubnote: document.getElementById("hero-subnote"),
    heroPhotoWrap: document.getElementById("hero-photo-wrap"),
    heroPhotoSlot: document.getElementById("hero-photo-slot"),
    heroPhotoCaption: document.getElementById("hero-photo-caption"),
    cdKicker: document.getElementById("countdown-kicker"),
    cdDays: document.getElementById("cd-days"),
    cdHours: document.getElementById("cd-hours"),
    cdMins: document.getElementById("cd-mins"),
    cdSecs: document.getElementById("cd-secs"),
    cdCaption: document.getElementById("countdown-caption"),
    chaptersKicker: document.getElementById("chapters-kicker"),
    chaptersHeading: document.getElementById("chapters-heading"),
    chaptersSubtitle: document.getElementById("chapters-subtitle"),
    chaptersList: document.getElementById("chapters-list"),
    packingKicker: document.getElementById("packing-kicker"),
    packingHeading: document.getElementById("packing-heading"),
    packingSubtitle: document.getElementById("packing-subtitle"),
    packingGroups: document.getElementById("packing-groups"),
    packingProgressLabel: document.getElementById("packing-progress-label"),
    packingProgressBar: document.getElementById("packing-progress-bar"),
    packingResetBtn: document.getElementById("packing-reset-btn"),
    greetingsKicker: document.getElementById("greetings-kicker"),
    greetingsHeading: document.getElementById("greetings-heading"),
    greetingsSubtitle: document.getElementById("greetings-subtitle"),
    greetingsGrid: document.getElementById("greetings-grid"),
    year37Wrap: document.getElementById("year37-section-wrap"),
    year37Kicker: document.getElementById("year37-kicker"),
    year37Heading: document.getElementById("year37-heading"),
    year37Subtitle: document.getElementById("year37-subtitle"),
    year37Grid: document.getElementById("year37-grid"),
    familyWrap: document.getElementById("family-section-wrap"),
    familyKicker: document.getElementById("family-kicker"),
    familyHeading: document.getElementById("family-heading"),
    familyGrid: document.getElementById("family-grid"),
    reasonsWrap: document.getElementById("reasons-section-wrap"),
    reasonsKicker: document.getElementById("reasons-kicker"),
    reasonsHeading: document.getElementById("reasons-heading"),
    reasonsCounter: document.getElementById("reasons-counter"),
    reasonsQuote: document.getElementById("reasons-quote"),
    reasonsPrev: document.getElementById("reasons-prev"),
    reasonsNext: document.getElementById("reasons-next"),
    footerClosing: document.getElementById("footer-closing"),
    footerSignature: document.getElementById("footer-signature"),
    hostModal: document.getElementById("host-modal"),
    hostForm: document.getElementById("host-form"),
    hostCode: document.getElementById("host-code"),
    hostError: document.getElementById("host-error"),
    hostClose: document.getElementById("host-close"),
    hostBar: document.getElementById("host-bar"),
    hostBarButtons: document.getElementById("host-bar-buttons"),
    hostExitBtn: document.getElementById("host-exit-btn"),
    lightbox: document.getElementById("lightbox"),
    lightboxImg: document.getElementById("lightbox-img"),
    lightboxCaption: document.getElementById("lightbox-caption"),
    lightboxClose: document.getElementById("lightbox-close"),
    confettiCanvas: document.getElementById("confetti-canvas"),
  };

  /* -------------------------------------------------------
     Web Crypto AES-256-GCM + PBKDF2-HMAC-SHA256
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
    return JSON.parse(new TextDecoder().decode(decrypted));
  }

  async function importMediaKey(b64Key) {
    if (!b64Key) return null;
    return crypto.subtle.importKey(
      "raw",
      b64ToBytes(b64Key),
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
  }

  async function resolveMediaUrl(media) {
    if (!media) return null;
    if (media.dataUrl) return media.dataUrl;
    if (!media.path || !mediaCryptoKey) return null;
    if (mediaUrlCache.has(media.path)) return mediaUrlCache.get(media.path);

    const res = await fetch(media.path, { cache: "force-cache" });
    if (!res.ok) throw new Error("Media fetch failed");
    const buf = new Uint8Array(await res.arrayBuffer());
    const iv = buf.slice(0, 12);
    const ct = buf.slice(12);
    const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, mediaCryptoKey, ct);
    const blob = new Blob([plainBuf], { type: media.mime || "application/octet-stream" });
    const objUrl = URL.createObjectURL(blob);
    mediaUrlCache.set(media.path, objUrl);
    return objUrl;
  }

  async function loadVault() {
    if (vaultCache) return vaultCache;
    const res = await fetch("vault.json", { cache: "no-store" });
    if (!res.ok) throw new Error("Ni mogoče naložiti vsebine.");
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
      for (let i = 0; i < 42; i++) {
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
      if (particles.length > 0) rafId = requestAnimationFrame(tick);
      else rafId = null;
    }

    return { burst };
  })();

  /* -------------------------------------------------------
     Encrypted Welcome Audio (iOS/Android Autoplay-Safe Web Audio)
     ------------------------------------------------------- */
  const welcomeAudio = (() => {
    let ctx = null;
    let decodedBuffer = null;
    let source = null;
    let gainNode = null;
    let isPlaying = false;
    let loopMode = false;
    let loadingPromise = null;

    function primeContext() {
      const AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return;
      if (!ctx) ctx = new AC();
      if (ctx.state === "suspended") {
        ctx.resume().catch(() => {});
      }
    }

    function updateUi() {
      if (!els.audioToggleBtn) return;
      els.audioToggleBtn.classList.toggle("is-playing", isPlaying);
      els.audioToggleBtn.setAttribute("aria-pressed", String(isPlaying));
      if (els.audioToggleLabel) {
        els.audioToggleLabel.textContent = isPlaying ? "Utišaj" : "Zvok";
      }
    }

    async function decryptRawBytes(media) {
      if (media.dataUrl) {
        const res = await fetch(media.dataUrl);
        return res.arrayBuffer();
      }
      if (!media.path || !mediaCryptoKey) return null;
      const res = await fetch(media.path, { cache: "force-cache" });
      if (!res.ok) throw new Error("Welcome audio fetch failed");
      const buf = new Uint8Array(await res.arrayBuffer());
      const iv = buf.slice(0, 12);
      const ct = buf.slice(12);
      return crypto.subtle.decrypt({ name: "AES-GCM", iv }, mediaCryptoKey, ct);
    }

    async function prepare(media, loop = false) {
      if (!media) {
        els.audioToggleBtn.hidden = true;
        return;
      }
      loopMode = Boolean(loop);
      els.audioToggleBtn.hidden = false;
      updateUi();

      if (!loadingPromise) {
        loadingPromise = (async () => {
          primeContext();
          const raw = await decryptRawBytes(media);
          if (!raw || !ctx) return null;
          decodedBuffer = await ctx.decodeAudioData(raw.slice(0));
          return decodedBuffer;
        })().catch(() => null);
      }
      return loadingPromise;
    }

    function stop() {
      if (source) {
        try {
          source.onended = null;
          source.stop();
        } catch {
          // ignore
        }
        source = null;
      }
      isPlaying = false;
      updateUi();
    }

    async function play(autoStart = false) {
      if (!invitationData || !invitationData.welcomeAudio) return;
      primeContext();
      if (!decodedBuffer) {
        await prepare(invitationData.welcomeAudio, invitationData.welcomeAudioLoop);
      }
      if (!decodedBuffer || !ctx) return;
      if (ctx.state === "suspended") {
        try {
          await ctx.resume();
        } catch {
          if (autoStart) return;
        }
      }
      if (ctx.state !== "running") return;

      stop();
      gainNode = ctx.createGain();
      gainNode.gain.setValueAtTime(0.001, ctx.currentTime);
      gainNode.gain.exponentialRampToValueAtTime(0.92, ctx.currentTime + 1.1);
      gainNode.connect(ctx.destination);

      source = ctx.createBufferSource();
      source.buffer = decodedBuffer;
      source.loop = loopMode;
      source.connect(gainNode);
      source.onended = () => {
        if (!loopMode) {
          isPlaying = false;
          source = null;
          updateUi();
        }
      };
      source.start(0);
      isPlaying = true;
      updateUi();
    }

    if (els.audioToggleBtn) {
      els.audioToggleBtn.addEventListener("click", () => {
        if (isPlaying) stop();
        else play(false);
      });
    }

    return { primeContext, prepare, play, stop };
  })();

  /* -------------------------------------------------------
     Age Gate -> Code Gate Flow
     ------------------------------------------------------- */
  function showCodeGate(focusInput = true) {
    els.ageGate.hidden = true;
    els.codeGate.hidden = false;
    try {
      sessionStorage.setItem(SESSION_AGE_OK, "1");
    } catch {
      // ignore
    }
    if (focusInput) {
      setTimeout(() => els.accessCode.focus(), 60);
    }
  }

  els.ageYesBtn.addEventListener("click", () => {
    welcomeAudio.primeContext();
    els.ageError.textContent = "";
    showCodeGate(true);
  });

  els.ageNoBtn.addEventListener("click", () => {
    els.ageError.textContent =
      "Žal je vstop rezerviran za elitni klub 38+. Poskusi spet, ko boš dovolj zrel/a — ali pa priznaj resnico.";
    els.lockFrame.classList.remove("shake");
    void els.lockFrame.offsetWidth;
    els.lockFrame.classList.add("shake");
  });

  /* -------------------------------------------------------
     Time Engine + Progressive Chapter Unlocks
     ------------------------------------------------------- */
  function getCurrentNowMs() {
    return simulatedNowMs !== null ? simulatedNowMs : Date.now();
  }

  function renderChaptersAndCountdown(burstOnNewUnlock = false) {
    if (!invitationData || !invitationData.chapters) return;

    const now = getCurrentNowMs();
    const chapters = invitationData.chapters;
    let unlockedCount = 0;
    let nextChapter = null;

    chapters.forEach((ch) => {
      const unlockMs = Date.parse(ch.unlockAt);
      if (now >= unlockMs) unlockedCount++;
      else if (!nextChapter) nextChapter = ch;
    });

    if (burstOnNewUnlock && lastUnlockedCount !== -1 && unlockedCount > lastUnlockedCount) {
      confetti.burst(window.innerWidth / 2, 180);
    }
    lastUnlockedCount = unlockedCount;

    // Update Countdown to NEXT upcoming unlock
    if (nextChapter) {
      const diff = Math.max(0, Date.parse(nextChapter.unlockAt) - now);
      const totalSecs = Math.floor(diff / 1000);
      const days = Math.floor(totalSecs / 86400);
      const hours = Math.floor((totalSecs % 86400) / 3600);
      const mins = Math.floor((totalSecs % 3600) / 60);
      const secs = totalSecs % 60;

      els.cdDays.textContent = String(days).padStart(2, "0");
      els.cdHours.textContent = String(hours).padStart(2, "0");
      els.cdMins.textContent = String(mins).padStart(2, "0");
      els.cdSecs.textContent = String(secs).padStart(2, "0");
      els.cdKicker.textContent =
        unlockedCount === 0
          ? "ODŠTEVANJE DO PRVEGA ODKLEPANJA"
          : "ODŠTEVANJE DO NASLEDNJEGA POGLAVJA";
      els.cdCaption.textContent = nextChapter.countdownLabel || `Naslednje odklepanje · ${nextChapter.unlockLabel}`;
    } else {
      els.cdDays.textContent = "00";
      els.cdHours.textContent = "00";
      els.cdMins.textContent = "00";
      els.cdSecs.textContent = "00";
      els.cdKicker.textContent = "VSA POGLAVJA SO ODKLENJENA";
      els.cdCaption.textContent =
        invitationData.chaptersMeta.allUnlockedText || "Celotna dogodivščina je razkrita — uživajta!";
    }

    // Re-render chapter cards only when lock states actually change
    const stateKey = `${unlockedCount}-${nextChapter ? nextChapter.id : "done"}`;
    if (els.chaptersList.dataset.stateKey === stateKey) return;
    els.chaptersList.dataset.stateKey = stateKey;
    els.chaptersList.innerHTML = "";

    chapters.forEach((ch) => {
      const isUnlocked = now >= Date.parse(ch.unlockAt);
      const isNext = nextChapter && nextChapter.id === ch.id;

      const li = document.createElement("li");
      li.className = `chapter-card ${isUnlocked ? "is-unlocked" : "is-locked"} ${isNext ? "is-next" : ""}`;

      if (isUnlocked) {
        const rev = ch.reveal;
        li.innerHTML = `
          <div class="chapter-numeral" aria-hidden="true">${escapeHtml(ch.numeral)}</div>
          <div class="chapter-body">
            <div class="chapter-head-row">
              <p class="chapter-time">${escapeHtml(rev.time || ch.unlockLabel)}</p>
              <span class="chapter-badge open">Odklenjeno</span>
            </div>
            <h3 class="chapter-title">${escapeHtml(rev.title)}</h3>
            <p class="chapter-desc">${escapeHtml(rev.description)}</p>
            ${
              rev.address || rev.mapUrl
                ? `<div class="chapter-meta-row">
                    <p class="chapter-address">${escapeHtml(rev.address || "")}</p>
                    ${
                      rev.mapUrl
                        ? `<a class="stop-map-link" href="${escapeAttr(rev.mapUrl)}" target="_blank" rel="noopener noreferrer">Zemljevid ↗</a>`
                        : ""
                    }
                   </div>`
                : ""
            }
          </div>
        `;
      } else {
        li.innerHTML = `
          <div class="chapter-numeral" aria-hidden="true">${escapeHtml(ch.numeral)}</div>
          <div class="chapter-body">
            <div class="chapter-head-row">
              <p class="chapter-time">${escapeHtml(ch.unlockLabel)}</p>
              <span class="chapter-badge">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">
                  <rect x="3" y="11" width="18" height="11" rx="2"></rect>
                  <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
                </svg>
                ${isNext ? "Naslednje na vrsti" : "Zaklenjeno"}
              </span>
            </div>
            <h3 class="chapter-title">${escapeHtml(ch.lockedTitle || "Skrivnost")}</h3>
            <p class="chapter-desc">${escapeHtml(ch.lockedHint || "Odklenilo se bo samodejno ob zapisani uri.")}</p>
          </div>
        `;
      }

      els.chaptersList.appendChild(li);
    });
  }

  function startChapterClock() {
    if (countdownTimer) clearInterval(countdownTimer);
    renderChaptersAndCountdown(false);
    countdownTimer = setInterval(() => renderChaptersAndCountdown(true), 1000);
  }

  /* -------------------------------------------------------
     Lazy Media Hydrator (IntersectionObserver + On-Demand)
     ------------------------------------------------------- */
  async function hydrateMediaElement(slotEl, media, altText) {
    if (!slotEl || !media || slotEl.dataset.loaded === "1") return;
    slotEl.dataset.loaded = "1";
    slotEl.innerHTML = `<span class="media-loading">Nalagam ...</span>`;
    try {
      const url = await resolveMediaUrl(media);
      if (!url) {
        slotEl.hidden = true;
        return;
      }
      slotEl.innerHTML = "";
      if (media.kind === "image") {
        const img = document.createElement("img");
        img.src = url;
        img.alt = altText || "";
        img.addEventListener("click", () => openLightbox(url, altText || ""));
        slotEl.appendChild(img);
      } else if (media.kind === "video") {
        const vid = document.createElement("video");
        vid.controls = true;
        vid.playsInline = true;
        vid.preload = "metadata";
        vid.src = url;
        vid.addEventListener("play", () => welcomeAudio.stop());
        slotEl.appendChild(vid);
      } else if (media.kind === "audio") {
        const aud = document.createElement("audio");
        aud.controls = true;
        aud.preload = "metadata";
        aud.src = url;
        aud.addEventListener("play", () => welcomeAudio.stop());
        slotEl.appendChild(aud);
      }
    } catch {
      slotEl.innerHTML = `<span class="media-loading">Datoteke ni bilo mogoče naložiti.</span>`;
    }
  }

  function observeMediaSlot(slotEl, media, altText) {
    if (!mediaObserver) {
      mediaObserver = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) {
              const el = entry.target;
              mediaObserver.unobserve(el);
              if (el._mediaRef) hydrateMediaElement(el, el._mediaRef, el._mediaAlt);
            }
          });
        },
        { rootMargin: "220px" }
      );
    }
    slotEl._mediaRef = media;
    slotEl._mediaAlt = altText;
    mediaObserver.observe(slotEl);
  }

  /* -------------------------------------------------------
     Render Greetings (Lazy Video/Audio/Photo on Envelope Open)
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
      openDiv.innerHTML = `
        <div class="greeting-open-head">
          <h3 class="greeting-open-name">${escapeHtml(g.name)}</h3>
          <span class="greeting-open-tag">${escapeHtml(g.tag || "Voščilo")}</span>
        </div>
        <p class="greeting-body">${escapeHtml(g.message)}</p>
        ${g.media ? `<div class="greeting-media"><div class="media-slot"></div></div>` : ""}
        <div class="greeting-footer">
          <span class="greeting-sign">${escapeHtml(g.signature || `— ${g.name}`)}</span>
          <button type="button" class="text-action subtle fold-btn">Zapri kuverto</button>
        </div>
      `;

      const mediaSlot = openDiv.querySelector(".media-slot");
      if (isOpen && g.media && mediaSlot) {
        hydrateMediaElement(mediaSlot, g.media, g.name);
      }

      closedBtn.addEventListener("click", () => {
        const rect = closedBtn.getBoundingClientRect();
        confetti.burst(rect.left + rect.width / 2, rect.top + rect.height * 0.4);
        card.classList.add("is-open");
        closedBtn.hidden = true;
        openDiv.hidden = false;
        opened.add(id);
        saveOpenedCards(opened);
        if (g.media && mediaSlot) {
          hydrateMediaElement(mediaSlot, g.media, g.name);
        }
      });

      openDiv.querySelector(".fold-btn").addEventListener("click", () => {
        const vid = openDiv.querySelector("video");
        const aud = openDiv.querySelector("audio");
        if (vid) vid.pause();
        if (aud) aud.pause();
        card.classList.remove("is-open");
        openDiv.hidden = true;
        closedBtn.hidden = false;
        opened.delete(id);
        saveOpenedCards(opened);
      });

      card.appendChild(closedBtn);
      card.appendChild(openDiv);
      els.greetingsGrid.appendChild(card);
    });
  }

  /* -------------------------------------------------------
     Render Packing Checklist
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
     Render Year 37 Chronicle & Optional Family Strip
     ------------------------------------------------------- */
  function renderYear37(data) {
    const y = data.year37;
    const activeMonths = y && y.enabled !== false
      ? (y.months || []).filter((m) => (m.caption && m.caption.trim()) || m.media)
      : [];

    if (!activeMonths.length) {
      els.year37Wrap.hidden = true;
      els.navYear37.hidden = true;
      return;
    }

    els.year37Wrap.hidden = false;
    els.navYear37.hidden = false;
    els.year37Kicker.textContent = y.kicker || "KRONIKA";
    els.year37Heading.textContent = y.title || "Leto 37";
    els.year37Subtitle.textContent = y.subtitle || "";
    els.year37Grid.innerHTML = "";

    activeMonths.forEach((m, idx) => {
      const card = document.createElement("article");
      card.className = "month-card";
      card.innerHTML = `
        <div class="month-head">
          <h3 class="month-name">${escapeHtml(m.month)}</h3>
          <span class="month-index">${String(m.num || idx + 1).padStart(2, "0")} / 12</span>
        </div>
        ${m.media ? `<div class="media-slot ratio-4-3"></div>` : ""}
        ${m.caption ? `<p class="month-caption">${escapeHtml(m.caption)}</p>` : ""}
      `;
      if (m.media) {
        observeMediaSlot(card.querySelector(".media-slot"), m.media, `${m.month} — ${m.caption || ""}`);
      }
      els.year37Grid.appendChild(card);
    });
  }

  function renderFamilyPhotos(data) {
    const photos = (data.familyPhotos || []).filter((p) => p.media);
    if (!photos.length) {
      els.familyWrap.hidden = true;
      return;
    }
    els.familyWrap.hidden = false;
    els.familyKicker.textContent = data.familyMeta?.kicker || "NAŠI UTRINKI";
    els.familyHeading.textContent = data.familyMeta?.title || "Trenutki, ki ostanejo";
    els.familyGrid.innerHTML = "";

    photos.forEach((p) => {
      const fig = document.createElement("figure");
      fig.className = "family-item";
      fig.innerHTML = `
        <div class="media-slot ratio-4-3"></div>
        ${p.caption ? `<figcaption class="media-caption">${escapeHtml(p.caption)}</figcaption>` : ""}
      `;
      observeMediaSlot(fig.querySelector(".media-slot"), p.media, p.caption || "");
      els.familyGrid.appendChild(fig);
    });
  }

  function renderReasons(data) {
    const r = data.reasons38;
    const list = r && r.enabled !== false ? (r.items || []).filter((s) => s && s.trim()) : [];
    if (!list.length) {
      els.reasonsWrap.hidden = true;
      return;
    }
    els.reasonsWrap.hidden = false;
    els.reasonsKicker.textContent = r.kicker || "38 MALIH STVARI";
    els.reasonsHeading.textContent = r.title || "Zakaj si naša najljubša";

    let idx = 0;
    function show() {
      els.reasonsCounter.textContent = `${String(idx + 1).padStart(2, "0")} / ${String(list.length).padStart(2, "0")}`;
      els.reasonsQuote.textContent = `»${list[idx]}«`;
    }
    show();

    els.reasonsPrev.onclick = () => {
      idx = (idx - 1 + list.length) % list.length;
      show();
    };
    els.reasonsNext.onclick = () => {
      idx = (idx + 1) % list.length;
      show();
    };
  }

  /* -------------------------------------------------------
     Host Preview Mode (5-tap on top date or #gostitelj)
     ------------------------------------------------------- */
  let dateTapCount = 0;
  let dateTapTimer = null;

  els.topDate.addEventListener("click", () => {
    dateTapCount++;
    clearTimeout(dateTapTimer);
    if (dateTapCount >= 5) {
      dateTapCount = 0;
      openHostAccess();
    } else {
      dateTapTimer = setTimeout(() => {
        dateTapCount = 0;
      }, 1600);
    }
  });

  function openHostAccess() {
    if (sessionStorage.getItem(SESSION_HOST_OK) === "1") {
      activateHostBar();
      return;
    }
    els.hostError.textContent = "";
    els.hostCode.value = "";
    els.hostModal.hidden = false;
    setTimeout(() => els.hostCode.focus(), 50);
  }

  els.hostClose.addEventListener("click", () => {
    els.hostModal.hidden = true;
  });

  els.hostForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const code = els.hostCode.value;
    if (!code.trim()) return;
    els.hostError.textContent = "";
    try {
      const vault = await loadVault();
      const targetBlob = vault.host || vault.secrets;
      await decryptBlob(targetBlob, code);
      sessionStorage.setItem(SESSION_HOST_OK, "1");
      els.hostModal.hidden = true;
      activateHostBar();
    } catch {
      els.hostError.textContent = "Napačna koda gostitelja.";
    }
  });

  function activateHostBar() {
    if (!invitationData || !invitationData.chapters) return;
    els.hostBar.hidden = false;
    els.hostBarButtons.innerHTML = "";

    const presets = [{ label: "Pravi čas", ms: null }];
    invitationData.chapters.forEach((ch) => {
      presets.push({
        label: ch.shortLabel || ch.numeral,
        ms: Date.parse(ch.unlockAt) + 1000,
      });
    });

    presets.forEach((preset) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "host-chip" + (simulatedNowMs === preset.ms ? " is-active" : "");
      btn.textContent = preset.label;
      btn.addEventListener("click", () => {
        simulatedNowMs = preset.ms;
        els.chaptersList.dataset.stateKey = "";
        renderChaptersAndCountdown(true);
        els.hostBarButtons.querySelectorAll(".host-chip").forEach((b) => b.classList.remove("is-active"));
        btn.classList.add("is-active");
      });
      els.hostBarButtons.appendChild(btn);
    });
  }

  els.hostExitBtn.addEventListener("click", () => {
    simulatedNowMs = null;
    els.hostBar.hidden = true;
    els.chaptersList.dataset.stateKey = "";
    renderChaptersAndCountdown(false);
  });

  /* -------------------------------------------------------
     Smooth Scroll Reveals, Progress Bar & Active Nav Spy
     ------------------------------------------------------- */
  let scrollExperienceInit = false;

  function setupScrollExperience() {
    const progressEl = document.getElementById("scroll-progress");
    const reveals = document.querySelectorAll(".reveal");

    if ("IntersectionObserver" in window) {
      const revObs = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) {
              entry.target.classList.add("is-visible");
              revObs.unobserve(entry.target);
            }
          });
        },
        { threshold: 0.08, rootMargin: "0px 0px -30px 0px" }
      );
      reveals.forEach((el) => revObs.observe(el));
    } else {
      reveals.forEach((el) => el.classList.add("is-visible"));
    }

    if (scrollExperienceInit) return;
    scrollExperienceInit = true;

    const navLinks = [...document.querySelectorAll(".top-nav a[data-section]")];
    const sections = navLinks
      .map((a) => ({ link: a, el: document.getElementById(a.dataset.section) }))
      .filter((item) => item.el);

    function onScroll() {
      const maxScroll = document.documentElement.scrollHeight - window.innerHeight;
      if (progressEl && maxScroll > 0) {
        const pct = Math.min(100, Math.max(0, (window.scrollY / maxScroll) * 100));
        progressEl.style.width = `${pct}%`;
      }
      const marker = window.scrollY + 150;
      let activeId = null;
      sections.forEach(({ el }) => {
        if (!el.closest("[hidden]") && el.offsetTop <= marker) {
          activeId = el.id;
        }
      });
      navLinks.forEach((a) => {
        a.classList.toggle("is-active", a.dataset.section === activeId);
      });
    }

    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  /* -------------------------------------------------------
     Render Full Invitation
     ------------------------------------------------------- */
  async function renderInvitation(data, instant = false) {
    invitationData = data;
    mediaCryptoKey = await importMediaKey(data.mediaKey);

    document.title = data.pageTitle || "28. december";
    els.topDate.textContent = data.topDate || "28. DECEMBER 2026";
    els.heroKicker.textContent = data.hero.kicker;
    els.heroTitle.textContent = data.hero.title;
    els.heroMessage.textContent = data.hero.message;
    if (data.hero.subnote) {
      els.heroSubnote.textContent = data.hero.subnote;
      els.heroSubnote.hidden = false;
    } else {
      els.heroSubnote.hidden = true;
    }

    if (data.hero.media) {
      els.heroPhotoWrap.hidden = false;
      els.heroPhotoCaption.textContent = data.hero.photoCaption || "";
      hydrateMediaElement(els.heroPhotoSlot, data.hero.media, data.hero.photoCaption || "");
    } else {
      els.heroPhotoWrap.hidden = true;
    }

    els.chaptersKicker.textContent = data.chaptersMeta.kicker;
    els.chaptersHeading.textContent = data.chaptersMeta.title;
    els.chaptersSubtitle.textContent = data.chaptersMeta.subtitle;

    startChapterClock();
    renderPacking(data);
    renderGreetings(data);
    renderYear37(data);
    renderFamilyPhotos(data);
    renderReasons(data);

    if (data.welcomeAudio) {
      welcomeAudio.prepare(data.welcomeAudio, data.welcomeAudioLoop);
      if (!instant) {
        setTimeout(() => welcomeAudio.play(true), 460);
      }
    } else {
      els.audioToggleBtn.hidden = true;
    }

    els.footerClosing.textContent = data.footer.closing;
    els.footerSignature.textContent = data.footer.signature;

    if (window.location.hash === "#gostitelj" || sessionStorage.getItem(SESSION_HOST_OK) === "1") {
      if (sessionStorage.getItem(SESSION_HOST_OK) === "1") activateHostBar();
      else setTimeout(openHostAccess, 500);
    }

    if (instant) {
      els.lockScreen.hidden = true;
      els.body.classList.remove("is-locked");
      els.invitationView.hidden = false;
      setupScrollExperience();
      return;
    }

    els.lockScreen.classList.add("is-leaving");
    setTimeout(() => {
      els.lockScreen.hidden = true;
      els.body.classList.remove("is-locked");
      els.invitationView.hidden = false;
      window.scrollTo({ top: 0, behavior: "instant" });
      setupScrollExperience();
      confetti.burst(window.innerWidth / 2, 160);
    }, 420);
  }

  window.addEventListener("hashchange", () => {
    if (window.location.hash === "#gostitelj" && invitationData) {
      openHostAccess();
    }
  });

  /* -------------------------------------------------------
     Unlock Flow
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
      await renderInvitation(data, false);
    } catch {
      els.lockError.textContent = "Dostopna koda se ne ujema. Poskusi znova.";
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
    welcomeAudio.primeContext();
    const code = els.accessCode.value;
    if (!code.trim()) return;
    tryUnlockLayer1(code, true);
  });

  els.relockBtn.addEventListener("click", () => {
    welcomeAudio.stop();
    try {
      localStorage.removeItem(STORAGE_KEY_CODE1);
      sessionStorage.removeItem(STORAGE_KEY_OPENED);
      sessionStorage.removeItem(SESSION_AGE_OK);
      sessionStorage.removeItem(SESSION_HOST_OK);
    } catch {
      // ignore
    }
    window.location.reload();
  });

  function openLightbox(src, caption) {
    els.lightboxImg.src = src;
    els.lightboxImg.alt = caption;
    els.lightboxCaption.textContent = caption;
    els.lightbox.hidden = false;
  }

  els.lightboxClose.addEventListener("click", () => {
    els.lightbox.hidden = true;
  });

  els.lightbox.addEventListener("click", (e) => {
    if (e.target === els.lightbox) els.lightbox.hidden = true;
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (!els.lightbox.hidden) els.lightbox.hidden = true;
      if (!els.hostModal.hidden) els.hostModal.hidden = true;
    }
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

  async function init() {
    try {
      const saved = localStorage.getItem(STORAGE_KEY_CODE1);
      if (saved) {
        const vault = await loadVault();
        const data = await decryptBlob(vault.invitation, saved);
        await renderInvitation(data, true);
        return;
      }
      if (sessionStorage.getItem(SESSION_AGE_OK) === "1") {
        showCodeGate(false);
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
