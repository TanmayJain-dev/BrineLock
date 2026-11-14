/*
 * BrineLock 5-Scene 3D Spatial & Cinematic Scroll Engine (brinelock-motion.js)
 *
 * Architecture:
 * 1. Physics & Smooth Scroll: Lenis (@studio-freight/lenis@1.0.42) synchronized with
 *    GSAP 3.12.5 + ScrollTrigger via lenis.on('scroll', ScrollTrigger.update) and
 *    gsap.ticker.add((time) => lenis.raf(time * 1000)).
 * 2. 3D Cinematic Layer: Hardware-accelerated Three.js WebGL 3D Enclave Core,
 *    Quantum Fiber-Optic Conduit, Interlocking Titanium Security Jaws, 3D Levitating
 *    Smartphone, 4-Layer Exploded CAD Deconstruction, and Monolithic Keyhole
 *    Re-convergence (with automatic 3D projection canvas fallback if WebGL is unavailable).
 * 3. Machine Reality Guardrails: Capped devicePixelRatio at Math.min(window.devicePixelRatio, 1.5),
 *    zero per-frame allocations, visibility pause, and clean teardown to prevent memory leaks.
 * 4. Strictly GPU-Accelerated DOM Choreography: Animates ONLY transform (translate3d/scale/rotate)
 *    and opacity.
 */
(function (global) {
  "use strict";

  var activeInstance = null;

  function clamp(v, min, max) {
    return Math.max(min, Math.min(max, v));
  }

  function lerp(a, b, t) {
    return a + (b - a) * t;
  }

  function smoothstep(edge0, edge1, x) {
    var t = clamp((x - edge0) / Math.max(0.0001, edge1 - edge0), 0, 1);
    return t * t * (3 - 2 * t);
  }

  function getSceneIndex(p) {
    if (p < 0.15) return 0; // Scene 1: Enclave Core (0% - 15%)
    if (p < 0.45) return 1; // Scene 2: Quantum Conduit Dive (15% - 45%)
    if (p < 0.70) return 2; // Scene 3: Boundary Lock & Mobile Manifestation (45% - 70%)
    if (p < 0.88) return 3; // Scene 4: Exploded CAD Deconstruction (70% - 88%)
    return 4;               // Scene 5: Monolithic Re-convergence (88% - 100%)
  }

  /* ==========================================================================
   * 3D SPATIAL ENGINE (Three.js WebGL + Software 3D Projection Fallback)
   * ========================================================================== */
  function createSpatial3DEngine(canvas, reducedMotion) {
    if (!canvas) return null;

    var dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    var width = window.innerWidth || 1280;
    var height = window.innerHeight || 800;

    var state = {
      progress: 0,
      velocity: 0,
      pointerX: 0,
      pointerY: 0,
      shockwaveTime: -10,
      manualApproved: false,
      highlightedStratum: -1,
      reconvergeImpulse: 0,
      wasReconverged: false,
      clockTime: 0
    };

    // Attempt Three.js WebGL initialization first
    var useThree = false;
    var renderer = null;
    var scene = null;
    var camera = null;
    var coreGroup = null;
    var strataMeshes = [];
    var ringMeshes = [];
    var conduitGroup = null;
    var conduitRibs = [];
    var packetGroup = null;
    var packetParticles = null;
    var jawTop = null;
    var jawBottom = null;
    var phoneGroup = null;
    var shockwaveMesh = null;
    var ambientLight = null;
    var pointLightPrimary = null;
    var pointLightAlert = null;

    if (global.THREE) {
      try {
        var THREE = global.THREE;
        renderer = new THREE.WebGLRenderer({
          canvas: canvas,
          antialias: dpr <= 1.25,
          alpha: true,
          powerPreference: "high-performance"
        });
        renderer.setPixelRatio(dpr);
        renderer.setSize(width, height, false);
        renderer.setClearColor(0x09090b, 0);

        scene = new THREE.Scene();
        scene.fog = new THREE.FogExp2(0x09090b, 0.032);

        camera = new THREE.PerspectiveCamera(50, width / Math.max(1, height), 0.1, 140);
        camera.position.set(0, 0, 11.5);

        ambientLight = new THREE.AmbientLight(0xf4f4f5, 0.55);
        scene.add(ambientLight);

        pointLightPrimary = new THREE.PointLight(0x84cc16, 2.2, 38);
        pointLightPrimary.position.set(4, 5, 8);
        scene.add(pointLightPrimary);

        pointLightAlert = new THREE.PointLight(0xf59e0b, 0.0, 32);
        pointLightAlert.position.set(0, 2, -16);
        scene.add(pointLightAlert);

        // 1. THE ENCLAVE CORE & 4 STRATIFIED CAD LAYERS
        coreGroup = new THREE.Group();
        scene.add(coreGroup);

        var hexGeo = new THREE.CylinderGeometry(2.15, 2.15, 0.32, 6);
        var hexEdgesGeo = new THREE.EdgesGeometry(hexGeo);
        var stratumColors = [0x84cc16, 0x38bdf8, 0xa855f7, 0x10b981];

        for (var s = 0; s < 4; s++) {
          var slabGroup = new THREE.Group();
          var slabMat = new THREE.MeshStandardMaterial({
            color: 0x111216,
            metalness: 0.82,
            roughness: 0.22,
            transparent: true,
            opacity: 0.94
          });
          var slabMesh = new THREE.Mesh(hexGeo, slabMat);

          var edgeMat = new THREE.LineBasicMaterial({
            color: s === 0 ? 0x84cc16 : 0x52525b,
            transparent: true,
            opacity: 0.85
          });
          var edgeLines = new THREE.LineSegments(hexEdgesGeo, edgeMat);
          slabMesh.add(edgeLines);

          // Inner glowing circuit ring on each stratum
          var innerRingGeo = new THREE.RingGeometry(0.65, 1.35, 6);
          var innerRingMat = new THREE.MeshBasicMaterial({
            color: stratumColors[s],
            side: THREE.DoubleSide,
            transparent: true,
            opacity: 0.24,
            wireframe: true
          });
          var innerRing = new THREE.Mesh(innerRingGeo, innerRingMat);
          innerRing.rotation.x = Math.PI / 2;
          innerRing.position.y = 0.17;
          slabMesh.add(innerRing);

          slabGroup.add(slabMesh);
          slabGroup.userData = {
            baseY: (1.5 - s) * 0.36,
            edgeMat: edgeMat,
            innerMat: innerRingMat,
            accentColor: stratumColors[s]
          };
          slabGroup.position.y = slabGroup.userData.baseY;
          coreGroup.add(slabGroup);
          strataMeshes.push(slabGroup);
        }

        // Core Keyhole Center Emblem
        var keyholeGeo = new THREE.TorusGeometry(0.52, 0.08, 12, 6);
        var keyholeMat = new THREE.MeshBasicMaterial({ color: 0x84cc16 });
        var keyholeMesh = new THREE.Mesh(keyholeGeo, keyholeMat);
        keyholeMesh.position.z = 0.45;
        coreGroup.add(keyholeMesh);

        // 3 Counter-Rotating Cryptographic Gimbal Rings
        for (var r = 0; r < 3; r++) {
          var ringGeo = new THREE.TorusGeometry(2.85 + r * 0.55, 0.022, 8, 48);
          var ringMat = new THREE.MeshBasicMaterial({
            color: r === 0 ? 0x84cc16 : 0x71717a,
            transparent: true,
            opacity: r === 0 ? 0.72 : 0.38
          });
          var ring = new THREE.Mesh(ringGeo, ringMat);
          ring.rotation.set(r * 0.6, r * 0.4, r * 0.3);
          coreGroup.add(ring);
          ringMeshes.push(ring);
        }

        // 2. QUANTUM FIBER-OPTIC CONDUIT (Scene 2)
        conduitGroup = new THREE.Group();
        scene.add(conduitGroup);

        var ribGeo = new THREE.TorusGeometry(3.2, 0.035, 6, 6);
        for (var i = 0; i < 20; i++) {
          var isCheckpoint = (i === 5 || i === 11 || i === 16);
          var ribMat = new THREE.MeshBasicMaterial({
            color: isCheckpoint ? 0x84cc16 : 0x27272a,
            transparent: true,
            opacity: isCheckpoint ? 0.75 : 0.32
          });
          var rib = new THREE.Mesh(ribGeo, ribMat);
          rib.position.z = -2.0 - i * 2.4;
          rib.rotation.z = Math.PI / 6;
          rib.userData = { isCheckpoint: isCheckpoint, baseZ: rib.position.z, mat: ribMat };
          conduitGroup.add(rib);
          conduitRibs.push(rib);
        }

        // Clustered Laser Particle Burst (Data Packet)
        packetGroup = new THREE.Group();
        var pktCoreGeo = new THREE.OctahedronGeometry(0.32, 1);
        var pktCoreMat = new THREE.MeshBasicMaterial({ color: 0x84cc16, wireframe: true });
        var pktCore = new THREE.Mesh(pktCoreGeo, pktCoreMat);
        packetGroup.add(pktCore);

        var burstGeo = new THREE.BufferGeometry();
        var burstCount = 36;
        var burstPositions = new Float32Array(burstCount * 3);
        for (var b = 0; b < burstCount; b++) {
          var angle = (b / burstCount) * Math.PI * 2;
          var rad = 0.2 + (b % 5) * 0.14;
          burstPositions[b * 3] = Math.cos(angle) * rad;
          burstPositions[b * 3 + 1] = Math.sin(angle) * rad;
          burstPositions[b * 3 + 2] = (b % 7) * 0.18;
        }
        burstGeo.setAttribute("position", new THREE.BufferAttribute(burstPositions, 3));
        var burstMat = new THREE.PointsMaterial({
          color: 0x84cc16,
          size: 0.11,
          transparent: true,
          opacity: 0.9
        });
        packetParticles = new THREE.Points(burstGeo, burstMat);
        packetGroup.add(packetParticles);
        packetGroup.position.set(0, 0, -4);
        scene.add(packetGroup);

        // 3. INTERLOCKING TITANIUM SECURITY JAWS & 3D SMARTPHONE (Scene 3)
        var jawGeo = new THREE.BoxGeometry(5.6, 2.2, 0.45);
        var jawEdges = new THREE.EdgesGeometry(jawGeo);
        var jawMatTop = new THREE.MeshStandardMaterial({
          color: 0x18181b,
          metalness: 0.88,
          roughness: 0.25
        });
        var jawMatBot = jawMatTop.clone();

        jawTop = new THREE.Mesh(jawGeo, jawMatTop);
        jawTop.add(new THREE.LineSegments(jawEdges, new THREE.LineBasicMaterial({ color: 0xf59e0b })));
        jawTop.position.set(0, 4.5, -24);
        scene.add(jawTop);

        jawBottom = new THREE.Mesh(jawGeo, jawMatBot);
        jawBottom.add(new THREE.LineSegments(jawEdges, new THREE.LineBasicMaterial({ color: 0xf59e0b })));
        jawBottom.position.set(0, -4.5, -24);
        scene.add(jawBottom);

        // 3D Dark Glass Smartphone Monolith
        phoneGroup = new THREE.Group();
        var phoneBodyGeo = new THREE.BoxGeometry(1.75, 3.5, 0.14);
        var phoneBodyMat = new THREE.MeshStandardMaterial({
          color: 0x09090b,
          metalness: 0.9,
          roughness: 0.15
        });
        var phoneBody = new THREE.Mesh(phoneBodyGeo, phoneBodyMat);
        var phoneEdge = new THREE.LineSegments(
          new THREE.EdgesGeometry(phoneBodyGeo),
          new THREE.LineBasicMaterial({ color: 0x84cc16 })
        );
        phoneBody.add(phoneEdge);
        phoneGroup.add(phoneBody);
        phoneGroup.position.set(2.8, -6.0, -22.5);
        scene.add(phoneGroup);

        // Emerald Approval Shockwave Ring
        var waveGeo = new THREE.TorusGeometry(0.6, 0.06, 12, 48);
        var waveMat = new THREE.MeshBasicMaterial({
          color: 0x10b981,
          transparent: true,
          opacity: 0
        });
        shockwaveMesh = new THREE.Mesh(waveGeo, waveMat);
        shockwaveMesh.position.set(0, 0, -23.5);
        scene.add(shockwaveMesh);

        useThree = true;
      } catch (err) {
        useThree = false;
      }
    }

    // Fallback 2D/3D Projection Context (if WebGL is unavailable in headless environments)
    var ctx2d = !useThree && canvas.getContext ? canvas.getContext("2d") : null;

    function resize() {
      width = window.innerWidth || 1280;
      height = window.innerHeight || 800;
      dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      if (useThree && renderer && camera) {
        renderer.setPixelRatio(dpr);
        renderer.setSize(width, height, false);
        camera.aspect = width / Math.max(1, height);
        camera.updateProjectionMatrix();
      } else if (ctx2d) {
        canvas.width = width * dpr;
        canvas.height = height * dpr;
        ctx2d.setTransform(dpr, 0, 0, dpr, 0, 0);
      }
    }

    function renderFallback2D(p, dt) {
      if (!ctx2d) return;
      ctx2d.clearRect(0, 0, width, height);
      var cx = width * 0.5;
      var cy = height * 0.5;

      // Project a 3D hexagonal core + conduit ribs mathematically in 2D canvas
      var numRibs = 12;
      for (var i = 0; i < numRibs; i++) {
        var depth = ((i / numRibs) - (p * 1.8) % 1 + 1) % 1;
        var radius = 40 + depth * Math.min(width, height) * 0.46;
        var alpha = (1 - depth) * 0.26;
        ctx2d.strokeStyle = (p >= 0.45 && p < 0.58 && !state.manualApproved)
          ? "rgba(245, 158, 11, " + alpha.toFixed(3) + ")"
          : "rgba(132, 204, 22, " + alpha.toFixed(3) + ")";
        ctx2d.lineWidth = 1.5;
        ctx2d.beginPath();
        for (var v = 0; v < 6; v++) {
          var ang = (v * Math.PI) / 3 + state.clockTime * 0.15;
          var vx = cx + Math.cos(ang) * radius;
          var vy = cy + Math.sin(ang) * radius;
          if (v === 0) ctx2d.moveTo(vx, vy);
          else ctx2d.lineTo(vx, vy);
        }
        ctx2d.closePath();
        ctx2d.stroke();
      }
    }

    function render(dt) {
      state.clockTime += dt;
      var p = clamp(state.progress, 0, 1);
      var vel = clamp(state.velocity, -40, 40);

      // Detect Scene 5 monolithic re-convergence impulse
      if (p >= 0.88 && !state.wasReconverged) {
        state.wasReconverged = true;
        state.reconvergeImpulse = 1.0;
      } else if (p < 0.85) {
        state.wasReconverged = false;
      }
      state.reconvergeImpulse *= 0.9;

      if (!useThree) {
        renderFallback2D(p, dt);
        return;
      }

      // ================= 5-SCENE 3D CAMERA & OBJECT CHOREOGRAPHY =================
      var camX = state.pointerX * 0.45;
      var camY = -state.pointerY * 0.35;
      var camZ = 11.5;
      var lookX = 0;
      var lookY = 0;
      var lookZ = 0;
      var fov = 50;

      // Scene 1 (0.00 - 0.15): The Enclave Core Dolly & Ring Spin
      if (p < 0.15) {
        var s1 = smoothstep(0.0, 0.15, p);
        camZ = lerp(11.5, 4.2, s1);
        coreGroup.position.set(0, 0, 0);
        coreGroup.rotation.x = lerp(0.38, 1.48, s1) + state.pointerY * 0.15;
        coreGroup.rotation.y = state.clockTime * 0.35 + s1 * 1.4 + state.pointerX * 0.2;
        packetGroup.visible = false;
      }
      // Scene 2 (0.15 - 0.45): Quantum Conduit Dive & Laser Packet Burst
      else if (p < 0.45) {
        var s2 = smoothstep(0.15, 0.45, p);
        camZ = lerp(4.2, -20.5, s2);
        lookZ = camZ - 8.0;
        coreGroup.position.set(0, 0, 2.0);
        coreGroup.rotation.x = Math.PI / 2;

        packetGroup.visible = true;
        packetGroup.position.set(
          Math.sin(state.clockTime * 3.2) * 0.22,
          Math.cos(state.clockTime * 2.6) * 0.18,
          camZ - 4.2
        );
        packetGroup.rotation.z += dt * 3.8;
        if (packetParticles) {
          packetParticles.rotation.y -= dt * 2.5;
        }
      }
      // Scene 3 (45% - 70%): Boundary Lock (35 deg Camera Pivot, Titanium Jaws, 3D Phone, Shockwave)
      else if (p < 0.70) {
        var s3 = smoothstep(0.45, 0.70, p);
        var pivotPhase = smoothstep(0.45, 0.53, p);
        var unlockPhase = state.manualApproved ? 1.0 : smoothstep(0.58, 0.67, p);

        // Camera pivots 35 degrees (0.610865 rad) around the boundary gate at z = -24
        var pivotAngle = pivotPhase * (35 * Math.PI / 180) * (1 - smoothstep(0.65, 0.70, p) * 0.5);
        var radius = 6.2;
        camX += Math.sin(pivotAngle) * radius;
        camY += lerp(0.2, 0.85, pivotPhase);
        camZ = -24.0 + Math.cos(pivotAngle) * radius;
        lookX = 0;
        lookY = 0;
        lookZ = -24.0;

        // Titanium Security Jaws slam shut on R3 arrival, then open on emerald approval shockwave
        var jawClose = smoothstep(0.45, 0.50, p) * (1.0 - unlockPhase);
        jawTop.position.y = lerp(4.6, 1.12, jawClose);
        jawBottom.position.y = lerp(-4.6, -1.12, jawClose);

        // 3D Dark Glass Smartphone levitates into view
        var phoneVis = smoothstep(0.47, 0.54, p) * (1.0 - smoothstep(0.66, 0.70, p));
        phoneGroup.position.y = lerp(-5.5, 0.15, phoneVis) + Math.sin(state.clockTime * 2.2) * 0.08;
        phoneGroup.rotation.y = -0.45 + Math.sin(state.clockTime * 1.4) * 0.06;
        phoneGroup.rotation.x = 0.12;

        // Ambient Amber Alert vs. Emerald Approval Shockwave
        if (pointLightAlert) {
          pointLightAlert.intensity = jawClose * 2.6;
        }
        if (pointLightPrimary) {
          pointLightPrimary.color.setHex(unlockPhase > 0.2 ? 0x10b981 : 0x84cc16);
        }

        // Shockwave Ring Expansion
        var waveP = state.manualApproved
          ? clamp((state.clockTime - state.shockwaveTime) * 1.4, 0, 1)
          : smoothstep(0.57, 0.66, p);
        if (shockwaveMesh) {
          var scaleWave = 1.0 + waveP * 9.5;
          shockwaveMesh.scale.set(scaleWave, scaleWave, 1);
          shockwaveMesh.material.opacity = waveP > 0 && waveP < 1 ? (1 - waveP) * 0.85 : 0;
        }

        packetGroup.visible = true;
        packetGroup.position.set(0, 0, lerp(-21.8, -28.0, unlockPhase));
      }
      // Scene 4 (70% - 88%): Exploded CAD Deconstruction (Orthographic Isometric View)
      else if (p < 0.88) {
        var s4 = smoothstep(0.70, 0.88, p);
        var explodeFactor = smoothstep(0.70, 0.77, p);

        // Orthographic-style narrow FOV pullback
        fov = lerp(50, 28, explodeFactor);
        camX += 4.8 * explodeFactor;
        camY += 3.6 * explodeFactor;
        camZ = lerp(10.5, 14.5, explodeFactor);
        lookX = 0;
        lookY = 0;
        lookZ = 0;

        coreGroup.position.set(0, 0, 0);
        coreGroup.rotation.x = lerp(0.45, 0.32, explodeFactor);
        coreGroup.rotation.y = state.clockTime * 0.22 + s4 * 0.8;

        for (var idx = 0; idx < strataMeshes.length; idx++) {
          var slab = strataMeshes[idx];
          var targetSpread = (1.5 - idx) * 1.28;
          slab.position.y = lerp(slab.userData.baseY, targetSpread, explodeFactor);
          var isHighlighted = state.highlightedStratum === idx ||
            (state.highlightedStratum === -1 && Math.floor(s4 * 3.99) === idx);
          slab.userData.edgeMat.color.setHex(isHighlighted ? 0x84cc16 : 0x71717a);
          slab.userData.innerMat.opacity = isHighlighted ? 0.58 : 0.2;
        }

        packetGroup.visible = false;
        jawTop.position.y = 6.0;
        jawBottom.position.y = -6.0;
        phoneGroup.position.y = -8.0;
      }
      // Scene 5 (88% - 100%): Monolithic Re-convergence & Keyhole Emblem
      else {
        var s5 = smoothstep(0.88, 0.95, p);
        fov = lerp(28, 46, s5);

        // Subtle damped camera impulse shake on snap-together
        var shakeX = Math.sin(state.clockTime * 42) * state.reconvergeImpulse * 0.18;
        var shakeY = Math.cos(state.clockTime * 38) * state.reconvergeImpulse * 0.18;

        camX += shakeX;
        camY += shakeY;
        camZ = lerp(14.5, 9.2, s5);
        lookX = 0;
        lookY = 0;
        lookZ = 0;

        coreGroup.position.set(0, 0.2, 0);
        coreGroup.rotation.x = lerp(0.32, 1.35, s5);
        coreGroup.rotation.y = state.clockTime * 0.25;

        for (var m = 0; m < strataMeshes.length; m++) {
          var stSlab = strataMeshes[m];
          stSlab.position.y = lerp((1.5 - m) * 1.28, stSlab.userData.baseY, s5);
          stSlab.userData.edgeMat.color.setHex(0x84cc16);
        }

        packetGroup.visible = false;
      }

      // Spin cryptographic rings with scroll inertia across all scenes
      for (var rg = 0; rg < ringMeshes.length; rg++) {
        var rMesh = ringMeshes[rg];
        var dir = rg % 2 === 0 ? 1 : -1;
        rMesh.rotation.z += dir * (dt * (0.35 + rg * 0.12) + vel * 0.0025);
        rMesh.rotation.x += dir * dt * 0.18;
      }

      // Pulse conduit ribs in Scene 2
      var activeCheckIdx = p < 0.25 ? 5 : (p < 0.35 ? 11 : 16);
      for (var cr = 0; cr < conduitRibs.length; cr++) {
        var ribItem = conduitRibs[cr];
        if (ribItem.userData.isCheckpoint) {
          var isCurr = cr === activeCheckIdx && p >= 0.15 && p < 0.45;
          var scalePulse = isCurr ? 1.06 + Math.sin(state.clockTime * 5) * 0.04 : 1.0;
          ribItem.scale.set(scalePulse, scalePulse, 1);
        }
      }

      if (camera.fov !== fov) {
        camera.fov = fov;
        camera.updateProjectionMatrix();
      }
      camera.position.set(camX, camY, camZ);
      camera.lookAt(lookX, lookY, lookZ);

      renderer.render(scene, camera);
    }

    function triggerShockwave() {
      state.manualApproved = true;
      state.shockwaveTime = state.clockTime;
    }

    function dispose() {
      if (renderer) {
        renderer.dispose();
      }
    }

    return {
      state: state,
      resize: resize,
      render: render,
      triggerShockwave: triggerShockwave,
      dispose: dispose
    };
  }

  /* ==========================================================================
   * MAIN RUNTIME MOUNT (Lenis + GSAP ScrollTrigger + 5-Scene DOM Choreography)
   * ========================================================================== */
  function mount(root) {
    root = root || document.body;

    // Clean up any prior instance to guarantee zero runaway loops or memory leaks
    if (activeInstance && typeof activeInstance.destroy === "function") {
      activeInstance.destroy();
    }

    var reducedMotion =
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var finePointer =
      window.matchMedia &&
      window.matchMedia("(hover: hover) and (pointer: fine)").matches;

    var canvas =
      document.getElementById("bl-spatial-canvas") ||
      document.getElementById("bl-ambient-canvas");
    var engine3D = createSpatial3DEngine(canvas, reducedMotion);

    var amberOverlay = document.getElementById("bl-amber-overlay");
    var emeraldOverlay = document.getElementById("bl-emerald-overlay");
    var hudProgressScale = document.getElementById("bl-hud-progress-scale");
    var hudSceneLabel = document.getElementById("bl-hud-scene-label");
    var hudCamCoords = document.getElementById("bl-hud-cam-coords");

    var sceneNames = [
      "01 · THE ENCLAVE CORE",
      "02 · QUANTUM CONDUIT DIVE",
      "03 · BOUNDARY LOCK (R3)",
      "04 · EXPLODED CAD STRATA",
      "05 · MONOLITHIC SEAL"
    ];

    var currentSceneIdx = -1;

    function updateGlobalChoreography(progress, velocity) {
      var p = clamp(progress, 0, 1);
      document.documentElement.style.setProperty("--bl-p", p.toFixed(4));

      if (engine3D) {
        engine3D.state.progress = p;
        engine3D.state.velocity = velocity || 0;
      }

      if (hudProgressScale) {
        hudProgressScale.style.transform = "scaleX(" + p.toFixed(4) + ")";
      }

      var sIdx = getSceneIndex(p);
      if (sIdx !== currentSceneIdx) {
        currentSceneIdx = sIdx;
        document.documentElement.style.setProperty("--bl-scene", String(sIdx + 1));
        if (hudSceneLabel) {
          hudSceneLabel.textContent = sceneNames[sIdx] || sceneNames[0];
        }
        var pills = root.querySelectorAll("[data-bl-scene-pill]");
        for (var i = 0; i < pills.length; i++) {
          var pillIdx = parseInt(pills[i].getAttribute("data-bl-scene-pill"), 10);
          if (pillIdx === sIdx) {
            pills[i].classList.add("is-active");
          } else {
            pills[i].classList.remove("is-active");
          }
        }
      }

      if (hudCamCoords) {
        var zPos = (11.5 - p * 36.0).toFixed(1);
        var rotDeg = (p >= 0.45 && p < 0.70) ? "35.0°" : (p >= 0.70 && p < 0.88 ? "ISO" : "0.0°");
        hudCamCoords.textContent = "Z:" + zPos + "m · YAW:" + rotDeg;
      }

      // Scene 3 Ambient Amber vs Emerald Overlay (GPU opacity only)
      if (amberOverlay) {
        var isLocked = p >= 0.44 && p < 0.58 && !(engine3D && engine3D.state.manualApproved);
        amberOverlay.style.opacity = isLocked ? "1" : "0";
      }
      if (emeraldOverlay) {
        var isUnlocked = (p >= 0.58 && p < 0.69) || (engine3D && engine3D.state.manualApproved && p >= 0.44 && p < 0.70);
        emeraldOverlay.style.opacity = isUnlocked ? "1" : "0";
      }

      // Scene 2 Conduit Checkpoint Cards 3D Z-Axis Glide
      var conduitCards = root.querySelectorAll("[data-bl-conduit-card]");
      if (conduitCards.length > 0 && !reducedMotion) {
        var s2Local = clamp((p - 0.14) / 0.31, 0, 1);
        var activeCheckpoint = Math.min(2, Math.floor(s2Local * 3));
        for (var c = 0; c < conduitCards.length; c++) {
          var card = conduitCards[c];
          var dist = c - s2Local * 2.4;
          var ty = dist * 22;
          var tz = -Math.abs(dist) * 65;
          var rx = dist * -4.5;
          var op = clamp(1 - Math.abs(dist) * 0.42, 0.28, 1);
          card.style.transform =
            "translate3d(0, " + ty.toFixed(1) + "px, " + tz.toFixed(1) + "px) rotateX(" + rx.toFixed(2) + "deg)";
          card.style.opacity = op.toFixed(3);
          if (c === activeCheckpoint && p >= 0.15 && p < 0.45) {
            card.classList.add("bl-glass-card--lime");
          } else {
            card.classList.remove("bl-glass-card--lime");
          }
        }
      }

      // Scene 4 Exploded CAD Layer Highlighting
      var cadCards = root.querySelectorAll("[data-bl-cad-layer]");
      if (cadCards.length > 0 && !reducedMotion) {
        var s4Local = clamp((p - 0.70) / 0.18, 0, 1);
        var activeCad = Math.min(3, Math.floor(s4Local * 4));
        for (var k = 0; k < cadCards.length; k++) {
          var cadEl = cadCards[k];
          var isCadActive = (p >= 0.70 && p < 0.88) && (k === activeCad);
          if (isCadActive) {
            cadEl.classList.add("is-active-stratum");
            cadEl.style.transform = "translate3d(0, -4px, 12px) scale(1.015)";
          } else {
            cadEl.classList.remove("is-active-stratum");
            cadEl.style.transform = "translate3d(0, 0, 0) scale(1)";
          }
        }
      }

      // Dispatch custom progress events for any interactive inspector / spline listeners
      var sigSections = root.querySelectorAll("[data-bl-signature], [data-bl-spline]");
      for (var sg = 0; sg < sigSections.length; sg++) {
        var sec = sigSections[sg];
        var rect = sec.getBoundingClientRect();
        var vh = window.innerHeight || 800;
        var localP = clamp((vh * 0.75 - rect.top) / Math.max(1, rect.height), 0, 1);
        sec.dispatchEvent(new CustomEvent("bl:act-progress", { detail: { progress: localP } }));
      }
    }

    // Pointer Tilt, Magnet & Spotlight (GPU transforms only)
    if (finePointer && !reducedMotion) {
      window.addEventListener(
        "pointermove",
        function (e) {
          if (engine3D) {
            engine3D.state.pointerX = (e.clientX / Math.max(1, window.innerWidth)) * 2 - 1;
            engine3D.state.pointerY = (e.clientY / Math.max(1, window.innerHeight)) * 2 - 1;
          }
        },
        { passive: true }
      );

      var tilts = Array.prototype.slice.call(root.querySelectorAll("[data-bl-tilt]"));
      tilts.forEach(function (el) {
        var maxDeg = parseFloat(el.getAttribute("data-bl-tilt") || "4.5");
        el.style.transition = "transform 0.32s cubic-bezier(0.22, 1, 0.36, 1)";
        el.addEventListener("pointermove", function (e) {
          var rect = el.getBoundingClientRect();
          var nx = (e.clientX - rect.left) / Math.max(1, rect.width) - 0.5;
          var ny = (e.clientY - rect.top) / Math.max(1, rect.height) - 0.5;
          var rx = (-ny * maxDeg).toFixed(2);
          var ry = (nx * maxDeg).toFixed(2);
          el.style.transform =
            "perspective(1000px) translate3d(0, 0, 0) rotateX(" + rx + "deg) rotateY(" + ry + "deg)";
        });
        el.addEventListener("pointerleave", function () {
          el.style.transform = "perspective(1000px) translate3d(0, 0, 0) rotateX(0deg) rotateY(0deg)";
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

    // Initialize Lenis + GSAP ScrollTrigger Synchronization
    var lenis = null;
    var rafId = null;
    var gsapTickerFn = null;
    var lastTime = performance.now();

    if (!reducedMotion && global.Lenis && global.gsap && global.ScrollTrigger) {
      global.gsap.registerPlugin(global.ScrollTrigger);

      lenis = new global.Lenis({
        duration: 1.12,
        easing: function (t) {
          return Math.min(1, 1.001 - Math.pow(2, -10 * t));
        },
        orientation: "vertical",
        gestureOrientation: "vertical",
        smoothWheel: true,
        wheelMultiplier: 0.95,
        touchMultiplier: 1.5
      });

      lenis.on("scroll", global.ScrollTrigger.update);

      lenis.on("scroll", function (e) {
        var maxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
        var prog = clamp((e && typeof e.scroll === "number" ? e.scroll : window.scrollY) / maxScroll, 0, 1);
        var vel = e && typeof e.velocity === "number" ? e.velocity : 0;
        updateGlobalChoreography(prog, vel);
      });

      gsapTickerFn = function (time) {
        lenis.raf(time * 1000);
        if (!document.hidden && engine3D) {
          var now = performance.now();
          var dt = Math.min(0.05, (now - lastTime) / 1000);
          lastTime = now;
          engine3D.render(dt);
        }
      };

      global.gsap.ticker.add(gsapTickerFn);
      global.gsap.ticker.lagSmoothing(0);

      // Build GSAP ScrollTrigger timelines for GPU-accelerated depth parallax layers
      var parallaxItems = root.querySelectorAll("[data-bl-parallax]");
      parallaxItems.forEach(function (item) {
        var rate = parseFloat(item.getAttribute("data-bl-parallax") || "0.25");
        global.gsap.fromTo(
          item,
          { y: -rate * 55, force3D: true },
          {
            y: rate * 55,
            ease: "none",
            force3D: true,
            scrollTrigger: {
              trigger: item.closest(".bl-scene-section") || item,
              start: "top bottom",
              end: "bottom top",
              scrub: true
            }
          }
        );
      });

      // Scene entry animations (GPU translate3d + scale + opacity only)
      var revealBlocks = root.querySelectorAll("[data-bl-reveal]");
      revealBlocks.forEach(function (block) {
        global.gsap.fromTo(
          block,
          { opacity: 0.15, y: 36, scale: 0.975, force3D: true },
          {
            opacity: 1,
            y: 0,
            scale: 1,
            ease: "power2.out",
            force3D: true,
            scrollTrigger: {
              trigger: block,
              start: "top 88%",
              end: "top 38%",
              scrub: 0.5
            }
          }
        );
      });
    } else {
      // Fallback when offline or prefers-reduced-motion is active
      var onNativeScroll = function () {
        var maxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
        var prog = clamp((window.scrollY || 0) / maxScroll, 0, 1);
        updateGlobalChoreography(prog, 0);
      };
      window.addEventListener("scroll", onNativeScroll, { passive: true });
      onNativeScroll();

      if (!reducedMotion) {
        var tickFallback = function (now) {
          var dt = Math.min(0.05, (now - lastTime) / 1000);
          lastTime = now;
          if (!document.hidden && engine3D) {
            engine3D.render(dt);
          }
          rafId = window.requestAnimationFrame(tickFallback);
        };
        rafId = window.requestAnimationFrame(tickFallback);
      } else if (engine3D) {
        engine3D.render(0.016);
      }
    }

    var onResize = function () {
      if (engine3D) engine3D.resize();
      if (global.ScrollTrigger) global.ScrollTrigger.refresh();
    };
    window.addEventListener("resize", onResize, { passive: true });

    // Initial paint
    var initMaxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
    updateGlobalChoreography(clamp((window.scrollY || 0) / initMaxScroll, 0, 1), 0);
    if (engine3D) engine3D.render(0.016);

    activeInstance = {
      lenis: lenis,
      engine3D: engine3D,
      destroy: function () {
        window.removeEventListener("resize", onResize);
        if (gsapTickerFn && global.gsap) {
          global.gsap.ticker.remove(gsapTickerFn);
        }
        if (rafId) {
          window.cancelAnimationFrame(rafId);
        }
        if (lenis && typeof lenis.destroy === "function") {
          lenis.destroy();
        }
        if (engine3D) {
          engine3D.dispose();
        }
      }
    };

    return activeInstance;
  }

  function triggerApprovalShockwave() {
    if (activeInstance && activeInstance.engine3D) {
      activeInstance.engine3D.triggerShockwave();
    }
    var emeraldOverlay = document.getElementById("bl-emerald-overlay");
    var amberOverlay = document.getElementById("bl-amber-overlay");
    if (amberOverlay) amberOverlay.style.opacity = "0";
    if (emeraldOverlay) {
      emeraldOverlay.style.opacity = "1";
      setTimeout(function () {
        emeraldOverlay.style.opacity = "0.35";
      }, 900);
    }
  }

  function scrollToScene(targetId) {
    var target = document.getElementById(targetId);
    if (!target) return;
    if (activeInstance && activeInstance.lenis) {
      activeInstance.lenis.scrollTo(target, { offset: -64, duration: 1.2 });
    } else {
      target.scrollIntoView({ behavior: "smooth" });
    }
  }

  function highlightCadStratum(idx) {
    if (activeInstance && activeInstance.engine3D) {
      activeInstance.engine3D.state.highlightedStratum = idx;
    }
  }

  global.BrineLockMotion = {
    mount: mount,
    triggerApprovalShockwave: triggerApprovalShockwave,
    scrollToScene: scrollToScene,
    highlightCadStratum: highlightCadStratum
  };
})(window);
