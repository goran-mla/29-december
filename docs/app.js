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
    calendarWrap: document.getElementById("calendar-ics-wrap"),
    calendarBtn: document.getElementById("calendar-ics-btn"),
    calendarLabel: document.getElementById("calendar-ics-label"),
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
    greetingsControls: document.getElementById("greetings-controls"),
    greetingsCounter: document.getElementById("greetings-counter"),
    greetingsProgressFill: document.getElementById("greetings-progress-fill"),
    greetingsPrev: document.getElementById("greetings-prev"),
    greetingsNext: document.getElementById("greetings-next"),
    year37Wrap: document.getElementById("year37-section-wrap"),
    year37Kicker: document.getElementById("year37-kicker"),
    year37Heading: document.getElementById("year37-heading"),
    year37Subtitle: document.getElementById("year37-subtitle"),
    year37ViewToggle: document.getElementById("year37-view-toggle"),
    year37CarouselWrap: document.getElementById("year37-carousel-wrap"),
    year37Carousel: document.getElementById("year37-carousel"),
    year37Counter: document.getElementById("year37-counter"),
    year37ProgressFill: document.getElementById("year37-progress-fill"),
    year37Prev: document.getElementById("year37-prev"),
    year37Next: document.getElementById("year37-next"),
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
    lightboxCounter: document.getElementById("lightbox-counter"),
    lightboxImg: document.getElementById("lightbox-img"),
    lightboxCaption: document.getElementById("lightbox-caption"),
    lightboxClose: document.getElementById("lightbox-close"),
    lightboxPrev: document.getElementById("lightbox-prev"),
    lightboxNext: document.getElementById("lightbox-next"),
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

  let pendingNfcCode = null;

  function mediaFetchUrl(path) {
    const ver = vaultCache?.invitation?.iv ? encodeURIComponent(vaultCache.invitation.iv.slice(0, 10)) : "1";
    const sep = path.includes("?") ? "&" : "?";
    return `${path}${sep}v=${ver}`;
  }

  async function resolveMediaUrl(media) {
    if (!media) return null;
    if (media.dataUrl) return media.dataUrl;
    if (!media.path || !mediaCryptoKey) return null;
    if (mediaUrlCache.has(media.path)) return mediaUrlCache.get(media.path);

    const res = await fetch(mediaFetchUrl(media.path), { cache: "default" });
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
     Encrypted Welcome Audio (iOS Silent-Switch & Autoplay Safe)
     ------------------------------------------------------- */
  const welcomeAudio = (() => {
    // 44-byte silent WAV used to unlock HTMLAudioElement inside the user tap gesture on iOS Safari
    const SILENT_WAV =
      "data:audio/wav;base64,UklGRigAAABXQVZFZm10IBIAAAABAAEARKwAAIhYAQACABAAAABkYXRhAgAAAAEA";
    const audioEl = new Audio();
    audioEl.preload = "auto";
    audioEl.playsInline = true;

    let mediaObjUrl = null;
    let isPlaying = false;
    let loopMode = false;
    let loadingPromise = null;
    let playToken = 0;

    function pauseOtherMedia() {
      document.querySelectorAll("video, audio").forEach((el) => {
        if (el !== audioEl && !el.paused) {
          try {
            el.pause();
          } catch {
            // ignore
          }
        }
      });
    }

    function primeContext() {
      try {
        if ("audioSession" in navigator && navigator.audioSession) {
          navigator.audioSession.type = "playback";
        }
      } catch {
        // ignore
      }
      if (isPlaying) return;
      if (mediaObjUrl) {
        // Real audio is already decrypted — do not overwrite with silent WAV
        return;
      }
      try {
        if (audioEl.src !== SILENT_WAV) {
          audioEl.src = SILENT_WAV;
        }
        audioEl.currentTime = 0;
        const p = audioEl.play();
        if (p && typeof p.then === "function") {
          p.catch(() => {});
        }
      } catch {
        // ignore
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

    audioEl.addEventListener("ended", () => {
      if (audioEl.src === SILENT_WAV) return;
      if (!loopMode) {
        isPlaying = false;
        updateUi();
      }
    });

    audioEl.addEventListener("pause", () => {
      if (audioEl.src !== SILENT_WAV && isPlaying) {
        isPlaying = false;
        updateUi();
      }
    });

    async function prepare(media, loop = false) {
      if (!media) {
        els.audioToggleBtn.hidden = true;
        return null;
      }
      loopMode = Boolean(loop);
      els.audioToggleBtn.hidden = false;
      updateUi();

      if (mediaObjUrl) return mediaObjUrl;
      if (!loadingPromise) {
        loadingPromise = resolveMediaUrl(media)
          .then((url) => {
            if (!url) {
              loadingPromise = null;
              return null;
            }
            mediaObjUrl = url;
            return url;
          })
          .catch(() => {
            loadingPromise = null;
            return null;
          });
      }
      return loadingPromise;
    }

    let armedAutoplay = false;

    function disarmAutoplay() {
      if (!armedAutoplay) return;
      armedAutoplay = false;
      window.removeEventListener("pointerdown", onFirstGesture, true);
      window.removeEventListener("touchend", onFirstGesture, true);
      window.removeEventListener("click", onFirstGesture, true);
      window.removeEventListener("keydown", onFirstGesture, true);
    }

    function onFirstGesture(e) {
      if (!armedAutoplay) return;
      const target = e && e.target;
      if (target && typeof target.closest === "function") {
        if (
          target.closest("#audio-toggle-btn") ||
          target.closest("#relock-btn") ||
          target.closest("video, audio") ||
          target.closest(".greeting-card")
        ) {
          disarmAutoplay();
          return;
        }
      }
      if (!mediaObjUrl) {
        primeContext();
      }
      play(true).then((started) => {
        if (started) disarmAutoplay();
      });
    }

    function armAutoplay() {
      if (armedAutoplay || isPlaying) return;
      armedAutoplay = true;
      window.addEventListener("pointerdown", onFirstGesture, true);
      window.addEventListener("touchend", onFirstGesture, true);
      window.addEventListener("click", onFirstGesture, true);
      window.addEventListener("keydown", onFirstGesture, true);
    }

    function stop() {
      disarmAutoplay();
      playToken++;
      try {
        audioEl.pause();
        if (audioEl.src && audioEl.src !== SILENT_WAV) {
          audioEl.currentTime = 0;
        }
      } catch {
        // ignore
      }
      isPlaying = false;
      updateUi();
    }

    function startElementPlayback(url, myToken, autoStart) {
      pauseOtherMedia();
      if (audioEl.src !== url) {
        audioEl.src = url;
      }
      audioEl.loop = loopMode;
      audioEl.volume = 0.92;
      try {
        const playPromise = audioEl.play();
        return Promise.resolve(playPromise).then(
          () => {
            if (myToken !== playToken) {
              audioEl.pause();
              return false;
            }
            disarmAutoplay();
            isPlaying = true;
            updateUi();
            return true;
          },
          () => {
            if (autoStart) {
              armAutoplay();
            } else {
              isPlaying = false;
              updateUi();
            }
            return false;
          }
        );
      } catch {
        if (autoStart) {
          armAutoplay();
        } else {
          isPlaying = false;
          updateUi();
        }
        return Promise.resolve(false);
      }
    }

    function play(autoStart = false) {
      if (!invitationData || !invitationData.welcomeAudio) return Promise.resolve(false);
      const myToken = ++playToken;
      try {
        if ("audioSession" in navigator && navigator.audioSession) {
          navigator.audioSession.type = "playback";
        }
      } catch {
        // ignore
      }

      // Synchronous path when audio blob is already decrypted (critical for iOS Safari gesture activation)
      if (mediaObjUrl) {
        return startElementPlayback(mediaObjUrl, myToken, autoStart);
      }

      return prepare(invitationData.welcomeAudio, invitationData.welcomeAudioLoop).then((url) => {
        if (!url || myToken !== playToken) return false;
        return startElementPlayback(url, myToken, autoStart);
      });
    }

    if (els.audioToggleBtn) {
      els.audioToggleBtn.addEventListener("click", () => {
        disarmAutoplay();
        if (isPlaying) stop();
        else play(false);
      });
    }

    return { primeContext, prepare, play, stop, armAutoplay, disarmAutoplay };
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

  els.ageYesBtn.addEventListener("click", async () => {
    welcomeAudio.primeContext();
    els.ageError.textContent = "";
    if (pendingNfcCode) {
      const code = pendingNfcCode;
      pendingNfcCode = null;
      els.ageYesBtn.disabled = true;
      const ok = await tryUnlockLayer1(code, true, true);
      els.ageYesBtn.disabled = false;
      if (!ok) {
        showCodeGate(true);
      }
      return;
    }
    showCodeGate(true);
  });

  els.ageNoBtn.addEventListener("click", () => {
    els.ageError.textContent =
      "Žal je vstop rezerviran za elitni klub 38+. Poskusi spet, ko boš dovolj zrel/a, ali pa priznaj resnico.";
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
        invitationData.chaptersMeta.allUnlockedText || "Celotna dogodivščina je razkrita. Uživajta!";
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

    if (els.calendarWrap) {
      els.calendarWrap.hidden = !nextChapter;
    }
  }

  function formatIcsUtc(ms) {
    const d = new Date(ms);
    const pad = (n) => String(n).padStart(2, "0");
    return (
      d.getUTCFullYear() +
      pad(d.getUTCMonth() + 1) +
      pad(d.getUTCDate()) +
      "T" +
      pad(d.getUTCHours()) +
      pad(d.getUTCMinutes()) +
      pad(d.getUTCSeconds()) +
      "Z"
    );
  }

  function escapeIcsText(str) {
    return String(str ?? "")
      .replace(/\\/g, "\\\\")
      .replace(/\n/g, "\\n")
      .replace(/,/g, "\\,")
      .replace(/;/g, "\\;");
  }

  function buildUnlockCalendarIcs(chapters) {
    const pageUrl = `${window.location.origin}${window.location.pathname}`;
    const dtStamp = formatIcsUtc(Date.now());
    const lines = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//29-december//Opomniki//SL",
      "CALSCALE:GREGORIAN",
      "METHOD:PUBLISH",
      "X-WR-CALNAME:Darilo za 38. rojstni dan",
    ];

    chapters.forEach((ch, idx) => {
      const startMs = Date.parse(ch.unlockAt);
      if (!Number.isFinite(startMs)) return;
      const endMs = startMs + 15 * 60 * 1000;
      const summary = `Poglavje ${ch.numeral} se je odklenilo`;
      const desc = `Odpri darilo za ogled novega poglavja: ${pageUrl}`;
      lines.push(
        "BEGIN:VEVENT",
        `UID:unlock-${ch.id || idx + 1}@29-december`,
        `DTSTAMP:${dtStamp}`,
        `DTSTART:${formatIcsUtc(startMs)}`,
        `DTEND:${formatIcsUtc(endMs)}`,
        `SUMMARY:${escapeIcsText(summary)}`,
        `DESCRIPTION:${escapeIcsText(desc)}`,
        `URL:${pageUrl}`,
        "BEGIN:VALARM",
        "ACTION:DISPLAY",
        `DESCRIPTION:${escapeIcsText(summary)}`,
        "TRIGGER:PT0S",
        "END:VALARM",
        "END:VEVENT"
      );
    });

    lines.push("END:VCALENDAR", "");
    return lines.join("\r\n");
  }

  if (els.calendarBtn) {
    let calFeedbackTimer = null;
    els.calendarBtn.addEventListener("click", () => {
      if (!invitationData || !invitationData.chapters || !invitationData.chapters.length) return;
      const ics = buildUnlockCalendarIcs(invitationData.chapters);
      const blob = new Blob([ics], { type: "text/calendar;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "darilo-opomniki.ics";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 4000);

      if (els.calendarLabel) {
        els.calendarLabel.textContent = "Opomniki preneseni ✓";
        clearTimeout(calFeedbackTimer);
        calFeedbackTimer = setTimeout(() => {
          els.calendarLabel.textContent = "Dodaj opomnike v koledar";
        }, 3500);
      }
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
  function pauseAllExcept(activeEl) {
    welcomeAudio.stop();
    document.querySelectorAll("video, audio").forEach((el) => {
      if (el !== activeEl && !el.paused) {
        try {
          el.pause();
        } catch {
          // ignore
        }
      }
    });
  }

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
        vid.src = `${url}#t=0.001`;
        vid.addEventListener("play", () => pauseAllExcept(vid));
        slotEl.appendChild(vid);
      } else if (media.kind === "audio") {
        const aud = document.createElement("audio");
        aud.controls = true;
        aud.preload = "metadata";
        aud.src = url;
        aud.addEventListener("play", () => pauseAllExcept(aud));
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
    els.greetingsSubtitle.textContent = data.greetingsMeta.subtitle || "";
    els.greetingsSubtitle.hidden = !(data.greetingsMeta.subtitle && data.greetingsMeta.subtitle.trim());
    els.greetingsGrid.innerHTML = "";

    const opened = getOpenedCards();
    const list = data.greetings || [];
    const total = list.length;
    const pad2 = (n) => String(n).padStart(2, "0");
    const cardElements = [];

    list.forEach((g, idx) => {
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
        ${g.message && g.message.trim() ? `<p class="greeting-body">${escapeHtml(g.message)}</p>` : ""}
        ${g.media ? `<div class="greeting-media"><div class="media-slot"></div></div>` : ""}
        <div class="greeting-footer">
          <span class="greeting-sign">${escapeHtml(g.signature || g.name)}</span>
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
      cardElements.push(card);
    });

    if (!els.greetingsControls) return;
    if (total <= 1) {
      els.greetingsControls.hidden = true;
      return;
    }
    els.greetingsControls.hidden = false;

    let currentIdx = 0;
    let scrollRaf = null;

    function updateControls(idx) {
      const prevIdx = currentIdx;
      currentIdx = Math.max(0, Math.min(total - 1, idx));
      if (prevIdx !== currentIdx) {
        cardElements.forEach((c, i) => {
          if (i !== currentIdx) {
            c.querySelectorAll("video, audio").forEach((m) => {
              if (!m.paused) {
                try {
                  m.pause();
                } catch {
                  // ignore
                }
              }
            });
          }
        });
      }
      els.greetingsCounter.textContent = `${pad2(currentIdx + 1)} / ${pad2(total)}`;
      const pct = total > 1 ? ((currentIdx + 1) / total) * 100 : 100;
      els.greetingsProgressFill.style.width = `${pct}%`;
      els.greetingsPrev.disabled = currentIdx <= 0;
      els.greetingsNext.disabled = currentIdx >= total - 1;
    }

    function detectClosestCard() {
      const scroller = els.greetingsGrid;
      if (!cardElements.length) return 0;
      if (scroller.scrollLeft <= 4) return 0;
      if (scroller.scrollLeft + scroller.clientWidth >= scroller.scrollWidth - 4) return total - 1;
      const isMobile = window.innerWidth <= 680;
      const target = isMobile ? scroller.scrollLeft : scroller.scrollLeft + scroller.clientWidth / 2;
      let bestIdx = 0;
      let bestDist = Infinity;
      for (let i = 0; i < cardElements.length; i++) {
        const c = cardElements[i];
        const pos = isMobile ? c.offsetLeft : c.offsetLeft + c.offsetWidth / 2;
        const d = Math.abs(pos - target);
        if (d < bestDist) {
          bestDist = d;
          bestIdx = i;
        }
      }
      return bestIdx;
    }

    function scrollToCard(idx) {
      const clamped = Math.max(0, Math.min(total - 1, idx));
      const card = cardElements[clamped];
      if (!card) return;
      const scroller = els.greetingsGrid;
      const isMobile = window.innerWidth <= 680;
      const targetLeft = isMobile
        ? card.offsetLeft
        : card.offsetLeft - (scroller.clientWidth - card.offsetWidth) / 2;
      updateControls(clamped);
      scroller.scrollTo({ left: Math.max(0, targetLeft), behavior: "smooth" });
    }

    els.greetingsGrid.onscroll = () => {
      if (scrollRaf) return;
      scrollRaf = requestAnimationFrame(() => {
        scrollRaf = null;
        updateControls(detectClosestCard());
      });
    };

    els.greetingsGrid.onkeydown = (e) => {
      if (e.key === "ArrowRight") {
        e.preventDefault();
        scrollToCard(currentIdx + 1);
      } else if (e.key === "ArrowLeft") {
        e.preventDefault();
        scrollToCard(currentIdx - 1);
      }
    };

    els.greetingsPrev.onclick = () => scrollToCard(currentIdx - 1);
    els.greetingsNext.onclick = () => scrollToCard(currentIdx + 1);

    updateControls(0);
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
    els.packingSubtitle.textContent = data.packingMeta.subtitle || "";
    els.packingSubtitle.hidden = !(data.packingMeta.subtitle && data.packingMeta.subtitle.trim());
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
    const boxes = [...els.packingGroups.querySelectorAll(".packing-checkbox")];
    const activeTotal = boxes.length || total;
    const checked = boxes.filter((cb) => cb.checked).length;
    const pct = activeTotal > 0 ? Math.round((checked / activeTotal) * 100) : 0;
    const wasComplete = els.packingProgressBar.dataset.complete === "1";
    const isComplete = checked === activeTotal && activeTotal > 0;
    els.packingProgressBar.dataset.complete = isComplete ? "1" : "0";
    els.packingProgressLabel.textContent = isComplete
      ? `Vse pripravljeno (${checked} / ${activeTotal})`
      : `${checked} / ${activeTotal} pripravljeno`;
    els.packingProgressBar.style.width = `${pct}%`;
    if (isComplete && !wasComplete && els.packingProgressBar.dataset.init === "1") {
      const rect = els.packingProgressBar.getBoundingClientRect();
      confetti.burst(rect.left + rect.width / 2, Math.max(120, rect.top));
    }
    els.packingProgressBar.dataset.init = "1";
  }

  /* -------------------------------------------------------
     Render Year 37 Editorial Carousel + Contact Sheet
     ------------------------------------------------------- */
  function formatYear37Caption(item) {
    const label = (item.label || item.month || "").trim();
    const caption = (item.caption || "").trim();
    if (label && caption) return `${label} · ${caption}`;
    return caption || label || "";
  }

  function renderYear37(data) {
    const y = data.year37;
    const rawList = y && y.enabled !== false ? (y.items || y.months || []) : [];
    const items = rawList.filter((m) => (m.caption && m.caption.trim()) || m.media);

    if (!items.length) {
      els.year37Wrap.hidden = true;
      els.navYear37.hidden = true;
      return;
    }

    const total = items.length;
    const pad2 = (n) => String(n).padStart(2, "0");

    els.year37Wrap.hidden = false;
    els.navYear37.hidden = false;
    els.year37Kicker.textContent = y.kicker || "PREGLED LETA";
    els.year37Heading.textContent = y.title || "Tvoje leto 37";
    els.year37Subtitle.textContent = y.subtitle || "";
    els.year37Subtitle.hidden = !(y.subtitle && y.subtitle.trim());

    els.year37Carousel.innerHTML = "";
    els.year37Grid.innerHTML = "";
    els.year37CarouselWrap.hidden = false;
    els.year37Grid.hidden = true;
    els.year37ViewToggle.hidden = total <= 1;
    els.year37ViewToggle.textContent = `Prikaži vse (${total})`;

    const slideElements = [];
    const hydratedSlides = new Set();

    items.forEach((item, idx) => {
      const label = (item.label || item.month || "").trim();
      const caption = (item.caption || "").trim();

      const slide = document.createElement("article");
      slide.className = "gallery-slide";
      slide.dataset.idx = String(idx);
      slide.innerHTML = `
        ${item.media ? `<div class="gallery-mat"><span class="media-loading">Nalagam ...</span></div>` : ""}
        <div class="gallery-slide-meta">
          <span class="gallery-slide-num">${pad2(idx + 1)} / ${pad2(total)}</span>
          ${label ? `<span class="gallery-slide-label">${escapeHtml(label)}</span>` : ""}
        </div>
        ${caption ? `<p class="gallery-slide-caption">${escapeHtml(caption)}</p>` : ""}
      `;
      els.year37Carousel.appendChild(slide);
      slideElements.push(slide);
    });

    async function hydrateSlide(i) {
      if (i < 0 || i >= total || hydratedSlides.has(i)) return;
      const item = items[i];
      if (!item || !item.media) return;
      const mat = slideElements[i]?.querySelector(".gallery-mat");
      if (!mat) return;
      hydratedSlides.add(i);
      try {
        const url = await resolveMediaUrl(item.media);
        if (!url) {
          mat.hidden = true;
          return;
        }
        mat.innerHTML = "";
        const img = document.createElement("img");
        img.src = url;
        img.alt = formatYear37Caption(item) || `Utrinek ${i + 1}`;
        img.addEventListener("click", () => openGalleryLightbox(items, i));
        mat.appendChild(img);
      } catch {
        mat.innerHTML = `<span class="media-loading">Fotografije ni bilo mogoče naložiti.</span>`;
      }
    }

    function preloadAround(idx) {
      for (let i = idx - 1; i <= idx + 2; i++) {
        hydrateSlide(i);
      }
    }

    let currentIdx = 0;
    let scrollRaf = null;
    let carouselPrimed = false;

    function updateControls(idx) {
      currentIdx = Math.max(0, Math.min(total - 1, idx));
      els.year37Counter.textContent = `${pad2(currentIdx + 1)} / ${pad2(total)}`;
      const pct = total > 1 ? ((currentIdx + 1) / total) * 100 : 100;
      els.year37ProgressFill.style.width = `${pct}%`;
      els.year37Prev.disabled = currentIdx <= 0;
      els.year37Next.disabled = currentIdx >= total - 1;
      if (carouselPrimed) preloadAround(currentIdx);
    }

    function detectClosestSlide() {
      const carousel = els.year37Carousel;
      if (!slideElements.length) return 0;
      if (carousel.scrollLeft <= 4) return 0;
      if (carousel.scrollLeft + carousel.clientWidth >= carousel.scrollWidth - 4) return total - 1;

      const isMobile = window.innerWidth <= 680;
      const target = isMobile
        ? carousel.scrollLeft
        : carousel.scrollLeft + carousel.clientWidth / 2;

      let bestIdx = 0;
      let bestDist = Infinity;
      for (let i = 0; i < slideElements.length; i++) {
        const s = slideElements[i];
        const pos = isMobile ? s.offsetLeft : s.offsetLeft + s.offsetWidth / 2;
        const d = Math.abs(pos - target);
        if (d < bestDist) {
          bestDist = d;
          bestIdx = i;
        }
      }
      return bestIdx;
    }

    function scrollToSlide(idx) {
      const clamped = Math.max(0, Math.min(total - 1, idx));
      const slide = slideElements[clamped];
      if (!slide) return;
      const carousel = els.year37Carousel;
      const isMobile = window.innerWidth <= 680;
      const targetLeft = isMobile
        ? slide.offsetLeft
        : slide.offsetLeft - (carousel.clientWidth - slide.offsetWidth) / 2;
      carouselPrimed = true;
      updateControls(clamped);
      carousel.scrollTo({ left: Math.max(0, targetLeft), behavior: "smooth" });
    }

    els.year37Carousel.onscroll = () => {
      if (scrollRaf) return;
      scrollRaf = requestAnimationFrame(() => {
        scrollRaf = null;
        carouselPrimed = true;
        updateControls(detectClosestSlide());
      });
    };

    els.year37Carousel.onkeydown = (e) => {
      if (e.key === "ArrowRight") {
        e.preventDefault();
        scrollToSlide(currentIdx + 1);
      } else if (e.key === "ArrowLeft") {
        e.preventDefault();
        scrollToSlide(currentIdx - 1);
      }
    };

    els.year37Prev.onclick = () => scrollToSlide(currentIdx - 1);
    els.year37Next.onclick = () => scrollToSlide(currentIdx + 1);

    updateControls(0);

    // Trigger initial slide decryption as soon as user approaches the Year 37 section
    if ("IntersectionObserver" in window) {
      const secObs = new IntersectionObserver(
        (entries) => {
          if (entries.some((e) => e.isIntersecting)) {
            secObs.disconnect();
            carouselPrimed = true;
            preloadAround(currentIdx);
          }
        },
        { rootMargin: "350px" }
      );
      secObs.observe(els.year37Wrap);
    } else {
      carouselPrimed = true;
      preloadAround(0);
    }

    // Contact-sheet grid toggle (lazy-built on first click)
    let isGridView = false;
    let gridBuilt = false;

    function buildContactGrid() {
      if (gridBuilt) return;
      gridBuilt = true;
      els.year37Grid.innerHTML = "";

      const thumbObserver =
        "IntersectionObserver" in window
          ? new IntersectionObserver(
              (entries) => {
                entries.forEach((entry) => {
                  if (!entry.isIntersecting) return;
                  const btn = entry.target;
                  thumbObserver.unobserve(btn);
                  hydrateThumb(btn, Number(btn.dataset.idx));
                });
              },
              { rootMargin: "260px" }
            )
          : null;

      async function hydrateThumb(btn, idx) {
        const item = items[idx];
        if (!item || !item.media || btn.dataset.loaded === "1") return;
        btn.dataset.loaded = "1";
        try {
          const url = await resolveMediaUrl(item.media);
          if (!url) return;
          const img = document.createElement("img");
          img.src = url;
          img.alt = formatYear37Caption(item) || `Utrinek ${idx + 1}`;
          const loader = btn.querySelector(".media-loading");
          if (loader) loader.remove();
          btn.insertBefore(img, btn.firstChild);
        } catch {
          // leave subtle placeholder
        }
      }

      items.forEach((item, idx) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "contact-thumb";
        btn.dataset.idx = String(idx);
        btn.setAttribute("aria-label", `Odpri fotografijo ${idx + 1} od ${total}`);
        btn.innerHTML = `
          <span class="media-loading">···</span>
          <span class="contact-thumb-num">${pad2(idx + 1)}</span>
        `;
        btn.addEventListener("click", () => openGalleryLightbox(items, idx));
        els.year37Grid.appendChild(btn);

        if (thumbObserver) thumbObserver.observe(btn);
        else hydrateThumb(btn, idx);
      });
    }

    els.year37ViewToggle.onclick = () => {
      isGridView = !isGridView;
      if (isGridView) {
        buildContactGrid();
        els.year37CarouselWrap.hidden = true;
        els.year37Grid.hidden = false;
        els.year37ViewToggle.textContent = "Nazaj na drsnik";
      } else {
        els.year37Grid.hidden = true;
        els.year37CarouselWrap.hidden = false;
        els.year37ViewToggle.textContent = `Prikaži vse (${total})`;
      }
    };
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
    els.chaptersSubtitle.textContent = data.chaptersMeta.subtitle || "";
    els.chaptersSubtitle.hidden = !(data.chaptersMeta.subtitle && data.chaptersMeta.subtitle.trim());

    startChapterClock();
    renderPacking(data);
    renderGreetings(data);
    renderYear37(data);
    renderFamilyPhotos(data);
    renderReasons(data);

    if (data.welcomeAudio) {
      welcomeAudio.prepare(data.welcomeAudio, data.welcomeAudioLoop);
      welcomeAudio.armAutoplay();
      welcomeAudio.play(true);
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
      return;
    }
    if (!invitationData) {
      const code = consumeNfcHashCode();
      if (code) {
        pendingNfcCode = code;
        loadVault().catch(() => {});
      }
    }
  });

  /* -------------------------------------------------------
     Unlock Flow
     ------------------------------------------------------- */
  async function tryUnlockLayer1(code, persist = true, fromNfc = false) {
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
      return true;
    } catch {
      if (!fromNfc) {
        els.lockError.textContent = "Dostopna koda se ne ujema. Poskusi znova.";
        els.lockFrame.classList.remove("shake");
        void els.lockFrame.offsetWidth;
        els.lockFrame.classList.add("shake");
        els.accessCode.focus();
        els.accessCode.select();
      }
      return false;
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

  let lbItems = null;
  let lbIndex = 0;
  let lbToken = 0;
  let lbTouchStartX = 0;
  let lbTouchStartY = 0;

  function closeLightbox() {
    els.lightbox.hidden = true;
    els.body.style.overflow = "";
    lbItems = null;
  }

  function openLightbox(src, caption) {
    lbItems = null;
    lbIndex = 0;
    els.lightboxCounter.hidden = true;
    els.lightboxPrev.hidden = true;
    els.lightboxNext.hidden = true;
    els.lightboxImg.style.opacity = "1";
    els.lightboxImg.src = src;
    els.lightboxImg.alt = caption || "";
    els.lightboxCaption.textContent = caption || "";
    els.lightbox.hidden = false;
    els.body.style.overflow = "hidden";
  }

  async function showLightboxIndex(rawIdx) {
    if (!lbItems || !lbItems.length) return;
    const n = lbItems.length;
    lbIndex = ((rawIdx % n) + n) % n;
    const item = lbItems[lbIndex];
    const caption = formatYear37Caption(item);
    const pad2 = (v) => String(v).padStart(2, "0");

    els.lightboxCounter.hidden = n <= 1;
    els.lightboxCounter.textContent = `${pad2(lbIndex + 1)} / ${pad2(n)}`;
    els.lightboxPrev.hidden = n <= 1;
    els.lightboxNext.hidden = n <= 1;
    els.lightboxCaption.textContent = caption;

    const myToken = ++lbToken;
    els.lightboxImg.style.opacity = "0.35";
    try {
      const url = await resolveMediaUrl(item.media);
      if (myToken !== lbToken || !url) return;
      els.lightboxImg.src = url;
      els.lightboxImg.alt = caption || `Utrinek ${lbIndex + 1}`;
      els.lightboxImg.style.opacity = "1";
    } catch {
      if (myToken === lbToken) els.lightboxImg.style.opacity = "1";
    }

    // Quietly preload next and previous images for instant swiping
    if (n > 1) {
      const nextItem = lbItems[(lbIndex + 1) % n];
      const prevItem = lbItems[(lbIndex - 1 + n) % n];
      if (nextItem?.media) resolveMediaUrl(nextItem.media).catch(() => {});
      if (prevItem?.media) resolveMediaUrl(prevItem.media).catch(() => {});
    }
  }

  function openGalleryLightbox(items, startIdx) {
    const targetItem = items[startIdx];
    const mediaItems = items.filter((it) => it && it.media);
    if (!mediaItems.length) return;
    const mappedIdx = Math.max(0, mediaItems.indexOf(targetItem));
    lbItems = mediaItems;
    els.lightbox.hidden = false;
    els.body.style.overflow = "hidden";
    showLightboxIndex(mappedIdx);
  }

  els.lightboxClose.addEventListener("click", closeLightbox);

  els.lightboxPrev.addEventListener("click", (e) => {
    e.stopPropagation();
    showLightboxIndex(lbIndex - 1);
  });

  els.lightboxNext.addEventListener("click", (e) => {
    e.stopPropagation();
    showLightboxIndex(lbIndex + 1);
  });

  els.lightbox.addEventListener("click", (e) => {
    if (e.target === els.lightbox) closeLightbox();
  });

  els.lightbox.addEventListener(
    "touchstart",
    (e) => {
      if (!lbItems || lbItems.length <= 1 || !e.touches.length) return;
      lbTouchStartX = e.touches[0].clientX;
      lbTouchStartY = e.touches[0].clientY;
    },
    { passive: true }
  );

  els.lightbox.addEventListener(
    "touchend",
    (e) => {
      if (!lbItems || lbItems.length <= 1 || !e.changedTouches.length) return;
      const dx = e.changedTouches[0].clientX - lbTouchStartX;
      const dy = e.changedTouches[0].clientY - lbTouchStartY;
      if (Math.abs(dx) > 42 && Math.abs(dx) > Math.abs(dy) * 1.2) {
        if (dx < 0) showLightboxIndex(lbIndex + 1);
        else showLightboxIndex(lbIndex - 1);
      }
    },
    { passive: true }
  );

  document.addEventListener("keydown", (e) => {
    if (!els.lightbox.hidden) {
      if (e.key === "Escape") closeLightbox();
      else if (e.key === "ArrowRight" && lbItems && lbItems.length > 1) showLightboxIndex(lbIndex + 1);
      else if (e.key === "ArrowLeft" && lbItems && lbItems.length > 1) showLightboxIndex(lbIndex - 1);
      return;
    }
    if (e.key === "Escape" && !els.hostModal.hidden) {
      els.hostModal.hidden = true;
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

  function consumeNfcHashCode() {
    const hash = window.location.hash || "";
    const match = hash.match(/^#k=([^&]+)/i);
    if (!match) return null;
    try {
      const code = decodeURIComponent(match[1]).trim();
      history.replaceState(null, "", window.location.pathname + window.location.search);
      return code || null;
    } catch {
      return null;
    }
  }

  async function init() {
    pendingNfcCode = consumeNfcHashCode();
    if (pendingNfcCode) {
      loadVault().catch(() => {});
    }

    try {
      const saved = localStorage.getItem(STORAGE_KEY_CODE1);
      if (saved) {
        const vault = await loadVault();
        const data = await decryptBlob(vault.invitation, saved);
        pendingNfcCode = null;
        await renderInvitation(data, true);
        return;
      }
      if (!pendingNfcCode && sessionStorage.getItem(SESSION_AGE_OK) === "1") {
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
