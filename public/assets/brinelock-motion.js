/*
 * BrineLock Interactive Motion Runtime
 * Publishes --bl-p (0..1) on [data-bl-act] and drives parallax, pin cues, pan rails,
 * reveal wipes, flow entry stagger, and pointer devices (tilt, magnet, spotlight).
 */
(function (global) {
  "use strict";

  function clamp(v, min, max) {
    return Math.max(min, Math.min(max, v));
  }

  function mount(root) {
    root = root || document.body;
    var reducedMotion =
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var finePointer =
      window.matchMedia &&
      window.matchMedia("(hover: hover) and (pointer: fine)").matches;

    // 1. Apply span custom properties
    var acts = Array.prototype.slice.call(root.querySelectorAll("[data-bl-act]"));
    acts.forEach(function (act) {
      var span = parseFloat(act.getAttribute("data-bl-span") || "2.5");
      if (!isNaN(span)) {
        act.style.setProperty("--bl-span", String(span));
      }
    });

    // 2. Flow sections (data-bl-in + data-bl-stagger)
    var inNodes = Array.prototype.slice.call(root.querySelectorAll("[data-bl-in]"));
    inNodes.forEach(function (node) {
      var stagger = parseInt(node.getAttribute("data-bl-stagger") || "65", 10);
      var children = Array.prototype.slice.call(node.children);
      children.forEach(function (ch, idx) {
        ch.style.transitionDelay = idx * stagger + "ms";
      });
    });

    if ("IntersectionObserver" in window && !reducedMotion) {
      var io = new IntersectionObserver(
        function (entries) {
          entries.forEach(function (entry) {
            if (entry.isIntersecting) {
              entry.target.classList.add("bl-in-visible");
              io.unobserve(entry.target);
            }
          });
        },
        { threshold: 0.14 }
      );
      inNodes.forEach(function (n) {
        io.observe(n);
      });
    } else {
      inNodes.forEach(function (n) {
        n.classList.add("bl-in-visible");
      });
    }

    // 3. Pointer devices: tilt, magnet, spotlight (desktop fine pointer only)
    if (finePointer && !reducedMotion) {
      var tilts = Array.prototype.slice.call(root.querySelectorAll("[data-bl-tilt]"));
      tilts.forEach(function (el) {
        var maxDeg = parseFloat(el.getAttribute("data-bl-tilt") || "6");
        el.addEventListener("pointermove", function (e) {
          var rect = el.getBoundingClientRect();
          var nx = (e.clientX - rect.left) / rect.width - 0.5;
          var ny = (e.clientY - rect.top) / rect.height - 0.5;
          var rx = (-ny * maxDeg).toFixed(2);
          var ry = (nx * maxDeg).toFixed(2);
          el.style.transform =
            "perspective(900px) rotateX(" + rx + "deg) rotateY(" + ry + "deg)";
        });
        el.addEventListener("pointerleave", function () {
          el.style.transform = "perspective(900px) rotateX(0deg) rotateY(0deg)";
        });
      });

      var magnets = Array.prototype.slice.call(root.querySelectorAll("[data-bl-magnet]"));
      magnets.forEach(function (el) {
        var strength = parseFloat(el.getAttribute("data-bl-magnet") || "0.24");
        el.addEventListener("pointermove", function (e) {
          var rect = el.getBoundingClientRect();
          var dx = (e.clientX - (rect.left + rect.width / 2)) * strength;
          var dy = (e.clientY - (rect.top + rect.height / 2)) * strength;
          el.style.transform = "translate3d(" + dx.toFixed(1) + "px, " + dy.toFixed(1) + "px, 0)";
        });
        el.addEventListener("pointerleave", function () {
          el.style.transform = "translate3d(0, 0, 0)";
        });
      });

      var spots = Array.prototype.slice.call(root.querySelectorAll("[data-bl-spotlight]"));
      spots.forEach(function (el) {
        el.addEventListener("pointermove", function (e) {
          var rect = el.getBoundingClientRect();
          el.style.setProperty("--bl-mx", (e.clientX - rect.left).toFixed(0) + "px");
          el.style.setProperty("--bl-my", (e.clientY - rect.top).toFixed(0) + "px");
        });
      });
    }

    if (reducedMotion) {
      return;
    }

    // 4. Scroll timeline rAF loop
    var parallaxLayers = Array.prototype.slice.call(root.querySelectorAll("[data-bl-parallax]"));

    function tick() {
      var vh = window.innerHeight || 1;

      // Update parallax layers relative to viewport center
      parallaxLayers.forEach(function (layer) {
        var rate = parseFloat(layer.getAttribute("data-bl-parallax") || "0");
        var rect = layer.parentElement
          ? layer.parentElement.getBoundingClientRect()
          : layer.getBoundingClientRect();
        var p = clamp((vh - rect.top) / (vh + rect.height), 0, 1);
        var ty = rate * (p - 0.5) * 100;
        layer.style.transform = "translate3d(0, " + ty.toFixed(1) + "px, 0)";
      });

      // Update each scroll act
      acts.forEach(function (act) {
        var rect = act.getBoundingClientRect();
        var scrollable = Math.max(1, rect.height - vh);
        var p = clamp(-rect.top / scrollable, 0, 1);
        act.style.setProperty("--bl-p", p.toFixed(4));

        // Cues inside this act
        var cues = Array.prototype.slice.call(act.querySelectorAll("[data-bl-cue]"));
        cues.forEach(function (cue) {
          var raw = (cue.getAttribute("data-bl-cue") || "0 1").trim().split(/\s+/);
          var start = parseFloat(raw[0] || "0");
          var end = raw.length > 1 ? parseFloat(raw[1]) : 1.0;
          var holdToEnd = raw.length === 1;
          var opacity = 0;
          var ty = 18;

          if (p >= start && p <= end) {
            var span = Math.max(0.01, end - start);
            var local = (p - start) / span;
            if (local < 0.2) {
              opacity = local / 0.2;
              ty = (1 - opacity) * 16;
            } else if (!holdToEnd && local > 0.82) {
              opacity = (1 - local) / 0.18;
              ty = -(1 - opacity) * 14;
            } else {
              opacity = 1;
              ty = 0;
            }
          } else if (holdToEnd && p > start) {
            opacity = 1;
            ty = 0;
          }
          cue.style.opacity = clamp(opacity, 0, 1).toFixed(3);
          cue.style.transform = "translate3d(0, " + ty.toFixed(1) + "px, 0)";
        });

        // Horizontal pan rails inside this act
        if (act.getAttribute("data-bl-act") === "pan" && window.innerWidth > 860) {
          var rail = act.querySelector("[data-bl-pan]");
          if (rail) {
            var overflow = Math.max(0, rail.scrollWidth - window.innerWidth + 96);
            var tx = -overflow * p;
            rail.style.transform = "translate3d(" + tx.toFixed(1) + "px, 0, 0)";
          }
        }

        // Dispatch custom event for bespoke signature interactions
        if (act.hasAttribute("data-bl-signature")) {
          act.dispatchEvent(new CustomEvent("bl:act-progress", { detail: { progress: p } }));
        }
      });
    }

    var ticking = false;
    function onScroll() {
      if (!ticking) {
        ticking = true;
        window.requestAnimationFrame(function () {
          tick();
          ticking = false;
        });
      }
    }

    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onScroll, { passive: true });
    tick();
  }

  global.BrineLockMotion = { mount: mount };
})(window);
