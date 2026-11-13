/*
 * BrineLock Interactive Motion Runtime
 * Features:
 * 1. Frame-rate-independent exponentially damped scroll interpolation (lerp = 0.075)
 *    so mousewheel notches and trackpad flicks glide smoothly without erratic jumps.
 * 2. Interactive Ambient Background Topology Canvas (#bl-ambient-canvas) with live
 *    cryptographic nodes and flowing telemetry packets that respond to scroll & pointer.
 * 3. Scroll-synced End-to-End Request Flow Pipeline (#request-flow-pipeline) with
 *    progressive conduit fill and active stage illumination.
 */
(function (global) {
  "use strict";

  function clamp(v, min, max) {
    return Math.max(min, Math.min(max, v));
  }

  function smoothstep(edge0, edge1, x) {
    var t = clamp((x - edge0) / Math.max(0.0001, edge1 - edge0), 0, 1);
    return t * t * (3 - 2 * t);
  }

  function initAmbientCanvas(reducedMotion) {
    var canvas = document.getElementById("bl-ambient-canvas");
    if (!canvas || !canvas.getContext) return null;
    var ctx = canvas.getContext("2d");
    var width = 0;
    var height = 0;
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    var nodes = [];
    var packets = [];
    var pointerX = -9999;
    var pointerY = -9999;

    function resize() {
      width = window.innerWidth || 1280;
      height = window.innerHeight || 800;
      canvas.width = width * dpr;
      canvas.height = height * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      var count = Math.max(18, Math.min(38, Math.floor((width * height) / 42000)));
      nodes = [];
      for (var i = 0; i < count; i++) {
        nodes.push({
          x: Math.random() * width,
          y: Math.random() * height,
          vx: (Math.random() - 0.5) * 0.22,
          vy: (Math.random() - 0.5) * 0.22,
          r: 1.4 + Math.random() * 1.4,
          isAccent: i % 7 === 0
        });
      }
      packets = [];
      for (var j = 0; j < 8; j++) {
        packets.push({
          fromIdx: j % nodes.length,
          toIdx: (j * 3 + 1) % nodes.length,
          t: Math.random(),
          speed: 0.003 + Math.random() * 0.0035
        });
      }
    }

    resize();
    window.addEventListener("resize", resize, { passive: true });
    window.addEventListener(
      "pointermove",
      function (e) {
        pointerX = e.clientX;
        pointerY = e.clientY;
      },
      { passive: true }
    );

    function renderFrame(scrollOffset) {
      ctx.clearRect(0, 0, width, height);

      // Subtle architectural perspective grid with gentle parallax shift
      var gridSize = 64;
      var offsetY = -(scrollOffset * 0.18) % gridSize;
      ctx.strokeStyle = "rgba(255, 255, 255, 0.024)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      for (var gx = 0; gx < width; gx += gridSize) {
        ctx.moveTo(gx, 0);
        ctx.lineTo(gx, height);
      }
      for (var gy = offsetY; gy < height; gy += gridSize) {
        ctx.moveTo(0, gy);
        ctx.lineTo(width, gy);
      }
      ctx.stroke();

      // Update and draw nodes & constellation links
      for (var i = 0; i < nodes.length; i++) {
        var n = nodes[i];
        if (!reducedMotion) {
          n.x += n.vx;
          n.y += n.vy;
          if (n.x < 0) n.x = width;
          if (n.x > width) n.x = 0;
          if (n.y < 0) n.y = height;
          if (n.y > height) n.y = 0;
        }
        var drawY = (n.y - scrollOffset * 0.08 % height + height) % height;
        n.drawY = drawY;

        for (var j = i + 1; j < nodes.length; j++) {
          var m = nodes[j];
          var mDrawY = (m.y - scrollOffset * 0.08 % height + height) % height;
          var dx = n.x - m.x;
          var dy = drawY - mDrawY;
          var dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < 175) {
            var alpha = (1 - dist / 175) * 0.09;
            ctx.strokeStyle = "rgba(244, 244, 245, " + alpha.toFixed(3) + ")";
            ctx.beginPath();
            ctx.moveTo(n.x, drawY);
            ctx.lineTo(m.x, mDrawY);
            ctx.stroke();
          }
        }

        // Subtle pointer proximity highlight
        var pdx = n.x - pointerX;
        var pdy = drawY - pointerY;
        var pdist = Math.sqrt(pdx * pdx + pdy * pdy);
        if (pdist < 190) {
          var pAlpha = (1 - pdist / 190) * 0.16;
          ctx.strokeStyle = "rgba(132, 204, 22, " + pAlpha.toFixed(3) + ")";
          ctx.beginPath();
          ctx.moveTo(n.x, drawY);
          ctx.lineTo(pointerX, pointerY);
          ctx.stroke();
        }

        ctx.fillStyle = n.isAccent
          ? "rgba(132, 204, 22, 0.45)"
          : "rgba(244, 244, 245, 0.25)";
        ctx.beginPath();
        ctx.arc(n.x, drawY, n.r, 0, Math.PI * 2);
        ctx.fill();
      }

      // Draw travelling telemetry packets along node edges
      if (!reducedMotion) {
        for (var k = 0; k < packets.length; k++) {
          var pkt = packets[k];
          pkt.t += pkt.speed;
          if (pkt.t >= 1) {
            pkt.t = 0;
            pkt.fromIdx = pkt.toIdx;
            pkt.toIdx = (pkt.toIdx + 1 + Math.floor(Math.random() * 4)) % nodes.length;
          }
          var a = nodes[pkt.fromIdx];
          var b = nodes[pkt.toIdx];
          if (a && b && typeof a.drawY === "number" && typeof b.drawY === "number") {
            var px = a.x + (b.x - a.x) * pkt.t;
            var py = a.drawY + (b.drawY - a.drawY) * pkt.t;
            ctx.fillStyle = "rgba(132, 204, 22, 0.65)";
            ctx.beginPath();
            ctx.arc(px, py, 2.2, 0, Math.PI * 2);
            ctx.fill();
          }
        }
      }
    }

    return { renderFrame: renderFrame };
  }

  function mount(root) {
    root = root || document.body;
    var reducedMotion =
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var finePointer =
      window.matchMedia &&
      window.matchMedia("(hover: hover) and (pointer: fine)").matches;

    var ambient = initAmbientCanvas(reducedMotion);

    // 1. Apply span custom properties
    var acts = Array.prototype.slice.call(root.querySelectorAll("[data-bl-act]"));
    var actState = acts.map(function (act) {
      var span = parseFloat(act.getAttribute("data-bl-span") || "3.0");
      if (!isNaN(span)) {
        act.style.setProperty("--bl-span", String(span));
      }
      return { el: act, smoothP: 0, targetP: 0 };
    });

    // 2. Flow sections (data-bl-in + data-bl-stagger)
    var inNodes = Array.prototype.slice.call(root.querySelectorAll("[data-bl-in]"));
    inNodes.forEach(function (node) {
      var stagger = parseInt(node.getAttribute("data-bl-stagger") || "75", 10);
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
        { threshold: 0.12 }
      );
      inNodes.forEach(function (n) {
        io.observe(n);
      });
    } else {
      inNodes.forEach(function (n) {
        n.classList.add("bl-in-visible");
      });
    }

    // 3. Pointer devices: damped tilt, magnet, spotlight
    if (finePointer && !reducedMotion) {
      var tilts = Array.prototype.slice.call(root.querySelectorAll("[data-bl-tilt]"));
      tilts.forEach(function (el) {
        var maxDeg = parseFloat(el.getAttribute("data-bl-tilt") || "4.5");
        el.style.transition = "transform 0.35s cubic-bezier(0.22, 1, 0.36, 1)";
        el.addEventListener("pointermove", function (e) {
          var rect = el.getBoundingClientRect();
          var nx = (e.clientX - rect.left) / rect.width - 0.5;
          var ny = (e.clientY - rect.top) / rect.height - 0.5;
          var rx = (-ny * maxDeg).toFixed(2);
          var ry = (nx * maxDeg).toFixed(2);
          el.style.transform =
            "perspective(1000px) rotateX(" + rx + "deg) rotateY(" + ry + "deg)";
        });
        el.addEventListener("pointerleave", function () {
          el.style.transform = "perspective(1000px) rotateX(0deg) rotateY(0deg)";
        });
      });

      var magnets = Array.prototype.slice.call(root.querySelectorAll("[data-bl-magnet]"));
      magnets.forEach(function (el) {
        var strength = parseFloat(el.getAttribute("data-bl-magnet") || "0.2");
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
      if (ambient) ambient.renderFrame(0);
      return;
    }

    // 4. Damped Scroll Timeline Engine (Butter-smooth lerp)
    var parallaxLayers = Array.prototype.slice.call(root.querySelectorAll("[data-bl-parallax]")).map(function (el) {
      return {
        el: el,
        rate: parseFloat(el.getAttribute("data-bl-parallax") || "0"),
        smoothY: 0
      };
    });

    var flowSection = document.getElementById("request-flow-pipeline");
    var flowProgressBar = document.getElementById("flow-conduit-fill");
    var flowPacketOrb = document.getElementById("flow-packet-orb");
    var flowCards = Array.prototype.slice.call(root.querySelectorAll("[data-flow-step]"));
    var flowDots = Array.prototype.slice.call(root.querySelectorAll("[data-flow-dot]"));
    var smoothFlowP = 0;
    var smoothScrollY = window.scrollY || 0;

    function animate() {
      var vh = window.innerHeight || 1;
      var targetScrollY = window.scrollY || 0;
      smoothScrollY += (targetScrollY - smoothScrollY) * 0.085;

      if (ambient) {
        ambient.renderFrame(smoothScrollY);
      }

      // Smoothly interpolate parallax planes
      parallaxLayers.forEach(function (item) {
        var rect = item.el.parentElement
          ? item.el.parentElement.getBoundingClientRect()
          : item.el.getBoundingClientRect();
        var rawP = clamp((vh - rect.top) / (vh + rect.height), 0, 1);
        var targetY = item.rate * (rawP - 0.5) * 75;
        item.smoothY += (targetY - item.smoothY) * 0.085;
        item.el.style.transform = "translate3d(0, " + item.smoothY.toFixed(2) + "px, 0)";
      });

      // Smoothly drive End-to-End Request Flow Pipeline (#request-flow-pipeline)
      if (flowSection) {
        var fRect = flowSection.getBoundingClientRect();
        var fTotal = Math.max(1, fRect.height - vh * 0.35);
        var rawFlowP = clamp((vh * 0.62 - fRect.top) / fTotal, 0, 1);
        smoothFlowP += (rawFlowP - smoothFlowP) * 0.08;
        var pct = (smoothFlowP * 100).toFixed(2) + "%";
        if (flowProgressBar) {
          flowProgressBar.style.height = pct;
        }
        if (flowPacketOrb) {
          flowPacketOrb.style.top = pct;
        }
        var totalSteps = flowCards.length || 5;
        flowCards.forEach(function (card, idx) {
          var threshold = idx / Math.max(1, totalSteps - 0.65);
          if (smoothFlowP >= threshold - 0.05) {
            card.classList.add("flow-node-active");
          } else {
            card.classList.remove("flow-node-active");
          }
        });
        flowDots.forEach(function (dot, idx) {
          var threshold = idx / Math.max(1, totalSteps - 0.65);
          if (smoothFlowP >= threshold - 0.05) {
            dot.classList.add("flow-dot-active");
          } else {
            dot.classList.remove("flow-dot-active");
          }
        });
      }

      // Smoothly interpolate each pinned/panned scroll act
      actState.forEach(function (st) {
        var act = st.el;
        var rect = act.getBoundingClientRect();
        var scrollable = Math.max(1, rect.height - vh);
        st.targetP = clamp(-rect.top / scrollable, 0, 1);
        st.smoothP += (st.targetP - st.smoothP) * 0.075;
        var p = st.smoothP;

        act.style.setProperty("--bl-p", p.toFixed(4));

        // Cues inside this act using smoothstep S-curve
        var cues = Array.prototype.slice.call(act.querySelectorAll("[data-bl-cue]"));
        cues.forEach(function (cue) {
          var raw = (cue.getAttribute("data-bl-cue") || "0 1").trim().split(/\s+/);
          var start = parseFloat(raw[0] || "0");
          var end = raw.length > 1 ? parseFloat(raw[1]) : 1.0;
          var holdToEnd = raw.length === 1;
          var opacity = 0;
          var ty = 14;

          if (p >= start && p <= end) {
            var span = Math.max(0.01, end - start);
            var local = (p - start) / span;
            if (local < 0.28) {
              opacity = smoothstep(0, 0.28, local);
              ty = (1 - opacity) * 14;
            } else if (!holdToEnd && local > 0.75) {
              opacity = 1 - smoothstep(0.75, 1.0, local);
              ty = -(1 - opacity) * 12;
            } else {
              opacity = 1;
              ty = 0;
            }
          } else if (holdToEnd && p > start) {
            opacity = 1;
            ty = 0;
          }
          cue.style.opacity = clamp(opacity, 0, 1).toFixed(3);
          cue.style.transform = "translate3d(0, " + ty.toFixed(2) + "px, 0)";
        });

        // Horizontal pan rails with damped p
        if (act.getAttribute("data-bl-act") === "pan" && window.innerWidth > 860) {
          var rail = act.querySelector("[data-bl-pan]");
          if (rail) {
            var overflow = Math.max(0, rail.scrollWidth - window.innerWidth + 96);
            var easedP = smoothstep(0.04, 0.96, p);
            var tx = -overflow * easedP;
            rail.style.transform = "translate3d(" + tx.toFixed(2) + "px, 0, 0)";
          }
        }

        if (act.hasAttribute("data-bl-signature")) {
          act.dispatchEvent(new CustomEvent("bl:act-progress", { detail: { progress: p } }));
        }
      });

      window.requestAnimationFrame(animate);
    }

    window.requestAnimationFrame(animate);
  }

  global.BrineLockMotion = { mount: mount };
})(window);
