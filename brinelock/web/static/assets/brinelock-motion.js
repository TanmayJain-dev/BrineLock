/*
 * BrineLock Spatial 3D Live-UI Flythrough & Cursor Physics Engine (brinelock-motion.js)
 * - Dual-spring physics cursor (inner dot + damped outer ring + magnetic hover snap)
 * - Live 3D tilt & specular cursor spotlight (--mx, --my, --tilt-x, --tilt-y)
 * - 4-Act Z-Axis Spatial Chamber Flythrough synced to smooth scroll (Lenis)
 * - Apple-style word-by-word scroll manifesto + clip-path curtain reveals + counter roll-ups
 * - Feather-light ambient bokeh dust canvas
 */
(function (global) {
  'use strict';

  const BrineLockMotion = {
    _state: null,

    mount() {
      if (this._state) this.unmount();

      const pinTrack = document.getElementById('journey-pin-track');
      const manifestoTrack = document.getElementById('manifesto-track');
      const topProgress = document.getElementById('bl-top-progress-scale');
      const chambers = Array.from(document.querySelectorAll('.bl-chamber'));
      const corridorRig = document.getElementById('bl-corridor-rig');
      const corridorFrames = Array.from(document.querySelectorAll('.bl-corridor-frame'));
      const words = Array.from(document.querySelectorAll('.bl-word'));
      const dustCanvas = document.getElementById('bl-dust-canvas');

      const reducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      const isFinePointer = window.matchMedia && window.matchMedia('(hover: hover) and (pointer: fine)').matches;

      const state = {
        rafId: null,
        lenis: null,
        listeners: [],
        activeAct: -1,
        mouseX: window.innerWidth * 0.5,
        mouseY: window.innerHeight * 0.5,
        ringX: window.innerWidth * 0.5,
        ringY: window.innerHeight * 0.5,
        ringVx: 0,
        ringVy: 0,
        stageP: 0,
        targetStageP: 0,
        isPastStage: false
      };
      this._state = state;

      // 1. Lenis Smooth Scroll on desktop fine pointer
      if (!reducedMotion && isFinePointer && typeof global.Lenis === 'function') {
        try {
          state.lenis = new global.Lenis({
            duration: 1.38,
            easing: (t) => Math.min(1, 1.001 - Math.pow(2, -10 * t)),
            smoothWheel: true,
            wheelMultiplier: 0.55
          });
        } catch (e) {
          state.lenis = null;
        }
      }

      // 2. Dual-Spring Physics Cursor + Specular Spotlight + 3D Chamber Tilt
      const dotEl = document.getElementById('bl-cursor-dot');
      const ringEl = document.getElementById('bl-cursor-ring');

      if (!reducedMotion && isFinePointer) {
        const onMove = (e) => {
          document.body.classList.add('bl-cursor-active');
          state.mouseX = e.clientX;
          state.mouseY = e.clientY;

          if (dotEl) {
            dotEl.style.transform = `translate3d(${e.clientX}px, ${e.clientY}px, 0)`;
          }

          // Update specular spotlight coordinates & subtle 3D tilt on active chamber/cards
          const nx = (e.clientX / window.innerWidth) * 2 - 1;
          const ny = (e.clientY / window.innerHeight) * 2 - 1;
          chambers.forEach((ch) => {
            if (!ch.classList.contains('is-active')) return;
            const r = ch.getBoundingClientRect();
            ch.style.setProperty('--mx', (e.clientX - r.left).toFixed(1) + 'px');
            ch.style.setProperty('--my', (e.clientY - r.top).toFixed(1) + 'px');
            ch.style.setProperty('--tilt-y', (-6 + nx * 6).toFixed(2) + 'deg');
            ch.style.setProperty('--tilt-x', (3 - ny * 4.5).toFixed(2) + 'deg');
          });
        };

        const onOver = (e) => {
          const hit = e.target && e.target.closest('a, button, summary, .bl-chamber');
          document.body.classList.toggle('bl-cursor-hover', !!hit);
        };
        const onDown = () => document.body.classList.add('bl-cursor-down');
        const onUp = () => document.body.classList.remove('bl-cursor-down');
        const onLeave = () => document.body.classList.remove('bl-cursor-active');

        window.addEventListener('pointermove', onMove, { passive: true });
        document.addEventListener('pointerover', onOver, { passive: true });
        window.addEventListener('pointerdown', onDown, { passive: true });
        window.addEventListener('pointerup', onUp, { passive: true });
        document.addEventListener('pointerleave', onLeave, { passive: true });

        state.listeners.push(() => {
          window.removeEventListener('pointermove', onMove);
          document.removeEventListener('pointerover', onOver);
          window.removeEventListener('pointerdown', onDown);
          window.removeEventListener('pointerup', onUp);
          document.removeEventListener('pointerleave', onLeave);
        });

        // Specular spotlight on lower glass cards
        document.querySelectorAll('.bl-card').forEach((card) => {
          const onCardMove = (e) => {
            const r = card.getBoundingClientRect();
            card.style.setProperty('--mx', (e.clientX - r.left).toFixed(1) + 'px');
            card.style.setProperty('--my', (e.clientY - r.top).toFixed(1) + 'px');
          };
          card.addEventListener('pointermove', onCardMove, { passive: true });
          state.listeners.push(() => card.removeEventListener('pointermove', onCardMove));
        });
      }

      const revealVisible = () => {
        const vh = window.innerHeight || document.documentElement.clientHeight || 900;
        document.querySelectorAll('[data-sc-curtain]').forEach((el) => {
          if (el.classList.contains('is-revealed')) return;
          const r = el.getBoundingClientRect();
          if (r.top < vh * 0.96) el.classList.add('is-revealed');
        });
      };

      const startCounter = (el) => {
        if (!el.dataset.countTo || el.dataset.counted === '1') return;
        el.dataset.counted = '1';
        const target = parseFloat(el.dataset.countTo);
        const decimals = parseInt(el.dataset.countDecimals || '0', 10);
        const suffix = el.dataset.countSuffix || '';
        const start = performance.now();
        const dur = 750;
        const step = (ts) => {
          const t = Math.min(1, (ts - start) / dur);
          const ease = 1 - Math.pow(1 - t, 3);
          el.textContent = (t >= 1 ? target.toFixed(decimals) : (target * ease).toFixed(decimals)) + suffix;
          if (t < 1) requestAnimationFrame(step);
        };
        requestAnimationFrame(step);
      };

      // 3. Scroll Choreography (4-Act Z-Space Flythrough + Word-by-Word Manifesto)
      const updateScroll = () => {
        const scrollY = window.scrollY || window.pageYOffset || 0;
        const maxDoc = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);

        if (topProgress) {
          topProgress.style.transform = `scaleX(${Math.min(1, Math.max(0, scrollY / maxDoc)).toFixed(4)})`;
        }

        if (pinTrack) {
          const rect = pinTrack.getBoundingClientRect();
          const span = Math.max(1, pinTrack.offsetHeight - window.innerHeight);
          const raw = Math.min(1, Math.max(0, -rect.top / span));
          state.targetStageP = reducedMotion ? 0 : raw;
          const past = -rect.top > span * 0.98;
          if (past !== state.isPastStage) {
            state.isPastStage = past;
            document.body.classList.toggle('bl-past-stage', past);
          }

          const actIdx = reducedMotion ? 0 : Math.min(3, Math.floor(raw * 4));

          if (actIdx !== state.activeAct) {
            state.activeAct = actIdx;
            corridorFrames.forEach((fr, i) => fr.classList.toggle('is-active', i === actIdx));
            chambers.forEach((ch, i) => {
              ch.classList.toggle('is-active', i === actIdx);
              ch.classList.toggle('is-past', i < actIdx);
            });
            if (typeof global.onBrineLockPhaseChange === 'function') {
              global.onBrineLockPhaseChange(actIdx);
            }
          }
        }

        if (manifestoTrack && words.length > 0 && !reducedMotion) {
          const mRect = manifestoTrack.getBoundingClientRect();
          const mSpan = Math.max(1, manifestoTrack.offsetHeight - window.innerHeight);
          const mP = Math.min(1, Math.max(0, -mRect.top / mSpan));
          const litCount = Math.floor(mP * (words.length + 2));
          for (let i = 0; i < words.length; i++) {
            words[i].classList.toggle('is-lit', i < litCount);
          }
        }

        if (!reducedMotion) revealVisible();
      };

      window.addEventListener('scroll', updateScroll, { passive: true });
      state.listeners.push(() => window.removeEventListener('scroll', updateScroll));

      // 4. Ambient Optical Dust Canvas
      let ctx = null;
      let particles = [];
      const setupDust = () => {
        if (!dustCanvas || reducedMotion) return;
        const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
        dustCanvas.width = Math.floor(window.innerWidth * dpr);
        dustCanvas.height = Math.floor(window.innerHeight * dpr);
        ctx = dustCanvas.getContext('2d');
        ctx.scale(dpr, dpr);
        const count = window.innerWidth < 768 ? 16 : 34;
        particles = Array.from({ length: count }, () => ({
          x: Math.random() * window.innerWidth,
          y: Math.random() * window.innerHeight,
          r: 0.7 + Math.random() * 1.6,
          vx: (Math.random() - 0.5) * 0.14,
          vy: -0.06 - Math.random() * 0.16,
          a: 0.10 + Math.random() * 0.28,
          lime: Math.random() > 0.45
        }));
      };
      setupDust();
      window.addEventListener('resize', setupDust, { passive: true });
      state.listeners.push(() => window.removeEventListener('resize', setupDust));

      // 5. RAF Loop: Spring Physics Cursor + Ambient Dust + Lenis
      const tick = (now) => {
        if (state.lenis) state.lenis.raf(now);
        state.stageP += (state.targetStageP - state.stageP) * 0.065;
        if (corridorRig && !reducedMotion) {
          const scale = 1.01 + state.stageP * 0.095;
          const px = ((state.mouseX / window.innerWidth) - 0.5) * -16;
          const py = ((state.mouseY / window.innerHeight) - 0.5) * -10 - state.stageP * 14;
          corridorRig.style.transform = `translate3d(${px.toFixed(1)}px, ${py.toFixed(1)}px, 0) scale(${scale.toFixed(4)})`;
        }

        // True damped spring physics for outer cursor ring
        if (ringEl && isFinePointer && !reducedMotion) {
          const stiffness = 0.18;
          const damping = 0.72;
          const ax = (state.mouseX - state.ringX) * stiffness;
          const ay = (state.mouseY - state.ringY) * stiffness;
          state.ringVx = (state.ringVx + ax) * damping;
          state.ringVy = (state.ringVy + ay) * damping;
          state.ringX += state.ringVx;
          state.ringY += state.ringVy;
          ringEl.style.transform = `translate3d(${state.ringX.toFixed(1)}px, ${state.ringY.toFixed(1)}px, 0)`;
        }

        if (ctx && !reducedMotion) {
          const w = window.innerWidth;
          const h = window.innerHeight;
          ctx.clearRect(0, 0, w, h);
          for (let i = 0; i < particles.length; i++) {
            const pt = particles[i];
            pt.x += pt.vx;
            pt.y += pt.vy;
            if (pt.y < -10) { pt.y = h + 10; pt.x = Math.random() * w; }
            if (pt.x < -10) pt.x = w + 10;
            if (pt.x > w + 10) pt.x = -10;
            ctx.beginPath();
            ctx.arc(pt.x, pt.y, pt.r, 0, Math.PI * 2);
            ctx.fillStyle = pt.lime ? `rgba(132, 204, 22, ${pt.a})` : `rgba(244, 244, 245, ${pt.a * 0.65})`;
            ctx.fill();
          }
        }

        if (!reducedMotion) state.rafId = window.requestAnimationFrame(tick);
      };

      // 6. Clip-Path Curtain Reveals + Smooth Counter Roll-Up
      if ('IntersectionObserver' in window && !reducedMotion) {
        const io = new IntersectionObserver((entries) => {
          entries.forEach((entry) => {
            if (!entry.isIntersecting) return;
            const el = entry.target;
            el.classList.add('is-revealed');
            startCounter(el);
            io.unobserve(el);
          });
        }, { threshold: 0.06 });

        document.querySelectorAll('[data-sc-curtain], [data-count-to]').forEach((el) => {
          if (el.hasAttribute('data-sc-curtain') && el.dataset.stagger) {
            el.style.transitionDelay = `${parseInt(el.dataset.stagger, 10) * 70}ms`;
          }
          io.observe(el);
        });
      } else {
        document.querySelectorAll('[data-sc-curtain]').forEach((el) => el.classList.add('is-revealed'));
      }

      updateScroll();
      if (!reducedMotion) state.rafId = window.requestAnimationFrame(tick);
    },

    unmount() {
      const s = this._state;
      if (!s) return;
      if (s.rafId) window.cancelAnimationFrame(s.rafId);
      if (s.lenis && typeof s.lenis.destroy === 'function') s.lenis.destroy();
      s.listeners.forEach((fn) => { try { fn(); } catch (e) {} });
      this._state = null;
    }
  };

  global.BrineLockMotion = BrineLockMotion;
})(window);
