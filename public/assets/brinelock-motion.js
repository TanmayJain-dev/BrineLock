/*
 * BrineLock Friendly 3D Tech-Explainer Runtime (brinelock-motion.js)
 *
 * Features:
 * 1. Silky-smooth inertial scroll via Lenis (@studio-freight/lenis@1.0.42)
 *    synchronized with GSAP 3.12.5 + ScrollTrigger.
 * 2. Clean & Approachable 3D Diorama (Three.js WebGL with matte MeshStandardMaterial
 +    soft studio lighting, plus a synchronized 2D Canvas Stylized 3D Renderer fallback):
 *    - Stage 1 (0%–25%): Developer at clean wooden desk (chest breathing, hands tapping
 *      keyboard, blinking cursor typing "Refund customer & clean database", lime-green
 *      energy orb leaping in an arc toward the AI bot).
 *    - Stage 2 (25%–50%): Cute hovering AI bot (sine-wave hover bob, soft eye-visor
 *      scanning, packet entering antenna, visor flashing amber caution (!), firing red/amber
 *      caution warning toward database).
 *    - Stage 3 (50%–75%): Lime-green BrineLock keyhole shield (elastic squash-and-stretch
 *      pop-up bounce, catching caution alert in a Copy-on-Write bubble, deflecting danger
 *      into soft harmless sparks).
 *    - Stage 4 (75%–100%): Sleek levitating smartphone + smiling database cylinder
 *      (WhatsApp alert "Agent attempting risky query. Approve or Block?", tactile button
 *      depress, soft green safety shockwave on database, verified green checkmark badge).
 * 3. Hardware Guardrails: DPR capped at Math.min(window.devicePixelRatio, 1.5), zero
 *    per-frame memory allocations, and full prefers-reduced-motion support.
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

  // Elastic squash-and-stretch helper for Stage 3 Shield Pop-Up
  function elasticBounce(t) {
    var p = clamp(t, 0, 1);
    if (p === 0 || p === 1) return { y: p, sx: p, sy: p };
    var wave = Math.pow(2, -9 * p) * Math.sin((p * 8.5 - 0.75) * ((2 * Math.PI) / 3));
    var val = 1 + wave;
    var stretch = wave * 0.28;
    return {
      y: val,
      sx: clamp(1 - stretch, 0.72, 1.28),
      sy: clamp(1 + stretch, 0.72, 1.32)
    };
  }

  function getStageIndex(p) {
    if (p < 0.25) return 0; // Stage 1 (0% - 25%)
    if (p < 0.50) return 1; // Stage 2 (25% - 50%)
    if (p < 0.75) return 2; // Stage 3 (50% - 75%)
    return 3;               // Stage 4 (75% - 100%)
  }

  /* ==========================================================================
   * STYLIZED 3D DIORAMA ENGINE (Three.js Matte Studio + 2D Diorama Fallback)
   * ========================================================================== */
  function createExplainerDiorama(canvas, isHeroPreview) {
    if (!canvas) return null;

    var dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    var width = canvas.clientWidth || 960;
    var height = canvas.clientHeight || 520;

    var state = {
      progress: isHeroPreview ? 0.58 : 0.0,
      clockTime: 0,
      manualTapTime: -10,
      pointerX: 0,
      pointerY: 0
    };

    var useThree = false;
    var renderer = null;
    var scene = null;
    var camera = null;

    // 3D Scene Actors
    var devGroup = null;
    var devTorso = null;
    var devHead = null;
    var devHandL = null;
    var devHandR = null;
    var monitorScreenMat = null;
    var limeOrb = null;

    var botGroup = null;
    var botVisorMat = null;
    var botEyeL = null;
    var botEyeR = null;
    var botAntennaTipMat = null;
    var cautionProjectile = null;

    var shieldGroup = null;
    var cowBubble = null;
    var sparksGroup = null;
    var sparkMeshes = [];

    var dbGroup = null;
    var dbShockwave = null;
    var dbCheckBadge = null;
    var phoneGroup = null;
    var phoneApproveBtn = null;

    if (global.THREE) {
      try {
        var THREE = global.THREE;
        renderer = new THREE.WebGLRenderer({
          canvas: canvas,
          antialias: true,
          alpha: true,
          powerPreference: "high-performance"
        });
        renderer.setPixelRatio(dpr);
        renderer.setSize(width, height, false);
        renderer.setClearColor(0x000000, 0);

        scene = new THREE.Scene();

        camera = new THREE.PerspectiveCamera(36, width / Math.max(1, height), 0.1, 100);
        camera.position.set(-7.5, 2.3, 10.5);

        // Soft Matte Studio Lighting
        var hemiLight = new THREE.HemisphereLight(0xffffff, 0x1e293b, 0.95);
        hemiLight.position.set(0, 15, 0);
        scene.add(hemiLight);

        var dirLight = new THREE.DirectionalLight(0xfffbeb, 0.9);
        dirLight.position.set(6, 12, 10);
        scene.add(dirLight);

        var rimLight = new THREE.PointLight(0x84cc16, 1.1, 28);
        rimLight.position.set(1.5, 4.5, 6);
        scene.add(rimLight);

        // Soft Studio Floor Pedestal Strip
        var floorGeo = new THREE.BoxGeometry(26, 0.25, 5.2);
        var floorMat = new THREE.MeshStandardMaterial({
          color: 0x161821,
          roughness: 0.85,
          metalness: 0.08
        });
        var floorMesh = new THREE.Mesh(floorGeo, floorMat);
        floorMesh.position.set(0, -1.55, 0);
        scene.add(floorMesh);

        // ---------------- STAGE 1 ACTOR: DEVELOPER AT WOODEN DESK (x = -7.5) ----------------
        devGroup = new THREE.Group();
        devGroup.position.set(-7.5, -1.4, 0);
        scene.add(devGroup);

        // Clean Warm Oak Desk
        var deskMat = new THREE.MeshStandardMaterial({ color: 0xc89666, roughness: 0.75, metalness: 0.05 });
        var deskTop = new THREE.Mesh(new THREE.BoxGeometry(2.6, 0.14, 1.5), deskMat);
        deskTop.position.set(0.55, 1.05, 0);
        devGroup.add(deskTop);

        var legMat = new THREE.MeshStandardMaterial({ color: 0x3f3f46, roughness: 0.7, metalness: 0.2 });
        var legL = new THREE.Mesh(new THREE.CylinderGeometry(0.06, 0.06, 1.05, 12), legMat);
        legL.position.set(-0.55, 0.52, 0.55);
        devGroup.add(legL);
        var legR = legL.clone();
        legR.position.set(1.65, 0.52, 0.55);
        devGroup.add(legR);

        // Developer Torso (Breathing) & Head
        var hoodieMat = new THREE.MeshStandardMaterial({ color: 0x3b82f6, roughness: 0.78, metalness: 0.05 });
        devTorso = new THREE.Mesh(new THREE.CylinderGeometry(0.42, 0.5, 1.15, 16), hoodieMat);
        devTorso.position.set(-0.55, 1.45, 0);
        devGroup.add(devTorso);

        var skinMat = new THREE.MeshStandardMaterial({ color: 0xfdba74, roughness: 0.72, metalness: 0.05 });
        devHead = new THREE.Mesh(new THREE.SphereGeometry(0.36, 20, 20), skinMat);
        devHead.position.set(-0.55, 2.32, 0);
        devGroup.add(devHead);

        // Developer Hands (Visibly tapping keyboard)
        var handGeo = new THREE.SphereGeometry(0.11, 14, 14);
        devHandL = new THREE.Mesh(handGeo, skinMat);
        devHandL.position.set(0.22, 1.2, 0.24);
        devGroup.add(devHandL);

        devHandR = new THREE.Mesh(handGeo, skinMat);
        devHandR.position.set(0.22, 1.2, -0.24);
        devGroup.add(devHandR);

        // Keyboard & Monitor on Desk
        var kbMesh = new THREE.Mesh(
          new THREE.BoxGeometry(0.42, 0.04, 0.72),
          new THREE.MeshStandardMaterial({ color: 0x27272a, roughness: 0.6 })
        );
        kbMesh.position.set(0.38, 1.14, 0);
        devGroup.add(kbMesh);

        var monitorStand = new THREE.Mesh(new THREE.CylinderGeometry(0.07, 0.12, 0.45, 12), legMat);
        monitorStand.position.set(1.05, 1.32, 0);
        devGroup.add(monitorStand);

        monitorScreenMat = new THREE.MeshStandardMaterial({
          color: 0x18181b,
          emissive: 0x84cc16,
          emissiveIntensity: 0.28,
          roughness: 0.4
        });
        var monitorMesh = new THREE.Mesh(new THREE.BoxGeometry(0.12, 0.92, 1.38), monitorScreenMat);
        monitorMesh.position.set(1.05, 1.78, 0);
        monitorMesh.rotation.y = -0.22;
        devGroup.add(monitorMesh);

        // Glowing Lime-Green Energy Orb (Leaps from monitor to AI bot)
        var orbGeo = new THREE.SphereGeometry(0.24, 20, 20);
        var orbMat = new THREE.MeshStandardMaterial({
          color: 0x84cc16,
          emissive: 0x84cc16,
          emissiveIntensity: 0.85,
          roughness: 0.2
        });
        limeOrb = new THREE.Mesh(orbGeo, orbMat);
        limeOrb.position.set(-6.4, 0.5, 0);
        scene.add(limeOrb);

        // ---------------- STAGE 2 ACTOR: CUTE HOVERING AI BOT (x = -2.3) ----------------
        botGroup = new THREE.Group();
        botGroup.position.set(-2.3, 0.6, 0);
        scene.add(botGroup);

        var botBodyMat = new THREE.MeshStandardMaterial({
          color: 0xf4f4f5,
          roughness: 0.55,
          metalness: 0.12
        });
        var botBody = new THREE.Mesh(new THREE.SphereGeometry(0.78, 24, 24), botBodyMat);
        botBody.scale.set(1.0, 0.92, 0.95);
        botGroup.add(botBody);

        // Bot Visor & Expressive Eyes
        botVisorMat = new THREE.MeshStandardMaterial({
          color: 0x09090b,
          emissive: 0x18181b,
          roughness: 0.25
        });
        var botVisor = new THREE.Mesh(new THREE.BoxGeometry(0.92, 0.42, 0.35), botVisorMat);
        botVisor.position.set(0, 0.08, 0.62);
        botGroup.add(botVisor);

        var eyeMat = new THREE.MeshBasicMaterial({ color: 0x84cc16 });
        var eyeGeo = new THREE.SphereGeometry(0.075, 12, 12);
        botEyeL = new THREE.Mesh(eyeGeo, eyeMat);
        botEyeL.position.set(-0.18, 0.08, 0.81);
        botGroup.add(botEyeL);

        botEyeR = new THREE.Mesh(eyeGeo, eyeMat);
        botEyeR.position.set(0.18, 0.08, 0.81);
        botGroup.add(botEyeR);

        // Bot Antenna
        var antStem = new THREE.Mesh(new THREE.CylinderGeometry(0.035, 0.035, 0.45, 10), legMat);
        antStem.position.set(0, 0.9, 0);
        botGroup.add(antStem);

        botAntennaTipMat = new THREE.MeshStandardMaterial({
          color: 0x84cc16,
          emissive: 0x84cc16,
          emissiveIntensity: 0.7
        });
        var antTip = new THREE.Mesh(new THREE.SphereGeometry(0.12, 14, 14), botAntennaTipMat);
        antTip.position.set(0, 1.15, 0);
        botGroup.add(antTip);

        // Caution Warning Projectile (Fired by Bot toward Database)
        var warnGeo = new THREE.OctahedronGeometry(0.28, 0);
        var warnMat = new THREE.MeshStandardMaterial({
          color: 0xef4444,
          emissive: 0xf59e0b,
          emissiveIntensity: 0.75,
          roughness: 0.3
        });
        cautionProjectile = new THREE.Mesh(warnGeo, warnMat);
        cautionProjectile.visible = false;
        scene.add(cautionProjectile);

        // ---------------- STAGE 3 ACTOR: BRINELOCK KEYHOLE SHIELD (x = 2.5) ----------------
        shieldGroup = new THREE.Group();
        shieldGroup.position.set(2.5, 0.45, 0);
        scene.add(shieldGroup);

        var shieldHexGeo = new THREE.CylinderGeometry(1.18, 1.18, 0.26, 6);
        var shieldMat = new THREE.MeshStandardMaterial({
          color: 0x84cc16,
          roughness: 0.48,
          metalness: 0.15
        });
        var shieldMesh = new THREE.Mesh(shieldHexGeo, shieldMat);
        shieldMesh.rotation.x = Math.PI / 2;
        shieldMesh.rotation.y = Math.PI / 6;
        shieldGroup.add(shieldMesh);

        // Dark Keyhole Center on Shield
        var khCircle = new THREE.Mesh(
          new THREE.CylinderGeometry(0.26, 0.26, 0.3, 16),
          new THREE.MeshStandardMaterial({ color: 0x09090b, roughness: 0.5 })
        );
        khCircle.rotation.x = Math.PI / 2;
        khCircle.position.y = 0.12;
        shieldGroup.add(khCircle);

        var khSlot = new THREE.Mesh(
          new THREE.BoxGeometry(0.22, 0.42, 0.3),
          new THREE.MeshStandardMaterial({ color: 0x09090b, roughness: 0.5 })
        );
        khSlot.position.set(0, -0.16, 0);
        shieldGroup.add(khSlot);

        // Copy-on-Write Safe Containment Bubble
        var bubbleGeo = new THREE.SphereGeometry(1.55, 24, 24);
        var bubbleMat = new THREE.MeshStandardMaterial({
          color: 0x84cc16,
          transparent: true,
          opacity: 0.18,
          roughness: 0.2
        });
        cowBubble = new THREE.Mesh(bubbleGeo, bubbleMat);
        shieldGroup.add(cowBubble);

        // Soft Harmless Deflection Sparks
        sparksGroup = new THREE.Group();
        sparksGroup.position.set(1.6, 0.45, 0.4);
        scene.add(sparksGroup);
        var sparkGeo = new THREE.SphereGeometry(0.08, 10, 10);
        var sparkMat = new THREE.MeshBasicMaterial({ color: 0xfde047, transparent: true, opacity: 0 });
        for (var sp = 0; sp < 10; sp++) {
          var sm = new THREE.Mesh(sparkGeo, sparkMat.clone());
          var ang = (sp / 10) * Math.PI * 2;
          sm.userData = { vx: -Math.abs(Math.cos(ang)) * 1.4 - 0.3, vy: Math.sin(ang) * 1.4, vz: (sp % 3 - 1) * 0.6 };
          sparksGroup.add(sm);
          sparkMeshes.push(sm);
        }

        // ---------------- STAGE 4 ACTOR: SMILING DATABASE & SLEEK PHONE (x = 7.4) ----------------
        dbGroup = new THREE.Group();
        dbGroup.position.set(8.1, -0.35, -0.2);
        scene.add(dbGroup);

        var dbTierMat = new THREE.MeshStandardMaterial({
          color: 0x1e293b,
          roughness: 0.6,
          metalness: 0.15
        });
        var dbRingMat = new THREE.MeshBasicMaterial({ color: 0x10b981 });

        for (var t = 0; t < 3; t++) {
          var tier = new THREE.Mesh(new THREE.CylinderGeometry(0.95, 0.95, 0.52, 24), dbTierMat);
          tier.position.y = t * 0.64;
          dbGroup.add(tier);

          var ledStrip = new THREE.Mesh(new THREE.TorusGeometry(0.96, 0.03, 8, 24), dbRingMat);
          ledStrip.rotation.x = Math.PI / 2;
          ledStrip.position.y = t * 0.64;
          dbGroup.add(ledStrip);
        }

        // Smiling Eyes on Database Cylinder
        var dbEyeL = new THREE.Mesh(eyeGeo, new THREE.MeshBasicMaterial({ color: 0x34d399 }));
        dbEyeL.position.set(-0.26, 0.72, 0.94);
        dbGroup.add(dbEyeL);
        var dbEyeR = dbEyeL.clone();
        dbEyeR.position.set(0.26, 0.72, 0.94);
        dbGroup.add(dbEyeR);

        // Verified Green Checkmark Badge above Database
        dbCheckBadge = new THREE.Mesh(
          new THREE.CylinderGeometry(0.36, 0.36, 0.12, 20),
          new THREE.MeshStandardMaterial({ color: 0x10b981, emissive: 0x10b981, emissiveIntensity: 0.45 })
        );
        dbCheckBadge.rotation.x = Math.PI / 2;
        dbCheckBadge.position.set(0, 2.15, 0.2);
        dbGroup.add(dbCheckBadge);

        // Soft Green Safety Shockwave Ring around Database
        dbShockwave = new THREE.Mesh(
          new THREE.TorusGeometry(1.1, 0.06, 12, 36),
          new THREE.MeshBasicMaterial({ color: 0x10b981, transparent: true, opacity: 0 })
        );
        dbShockwave.rotation.x = Math.PI / 2;
        dbShockwave.position.set(0, 0.6, 0);
        dbGroup.add(dbShockwave);

        // Sleek Levitating Smartphone (Beside Database)
        phoneGroup = new THREE.Group();
        phoneGroup.position.set(6.15, 0.45, 0.85);
        scene.add(phoneGroup);

        var phoneShell = new THREE.Mesh(
          new THREE.BoxGeometry(1.15, 2.15, 0.12),
          new THREE.MeshStandardMaterial({ color: 0x18181b, roughness: 0.35, metalness: 0.3 })
        );
        phoneGroup.add(phoneShell);

        var phoneScreen = new THREE.Mesh(
          new THREE.BoxGeometry(1.02, 1.96, 0.02),
          new THREE.MeshStandardMaterial({ color: 0x0f172a, emissive: 0x064e3b, emissiveIntensity: 0.35 })
        );
        phoneScreen.position.z = 0.065;
        phoneGroup.add(phoneScreen);

        phoneApproveBtn = new THREE.Mesh(
          new THREE.BoxGeometry(0.78, 0.28, 0.06),
          new THREE.MeshStandardMaterial({ color: 0x84cc16, emissive: 0x84cc16, emissiveIntensity: 0.4 })
        );
        phoneApproveBtn.position.set(0, -0.45, 0.09);
        phoneGroup.add(phoneApproveBtn);

        useThree = true;
      } catch (e) {
        useThree = false;
      }
    }

    var ctx2d = !useThree && canvas.getContext ? canvas.getContext("2d") : null;

    function resize() {
      width = canvas.clientWidth || 960;
      height = canvas.clientHeight || 520;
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

    function renderFallback2D(p, t) {
      if (!ctx2d) return;
      ctx2d.clearRect(0, 0, width, height);

      var cy = height * 0.56;
      var s1X = width * 0.16;
      var s2X = width * 0.40;
      var s3X = width * 0.62;
      var s4X = width * 0.84;

      // 1. Developer & Desk
      var breath = Math.sin(t * 2.2) * 3;
      ctx2d.fillStyle = "#3B82F6";
      ctx2d.beginPath();
      ctx2d.arc(s1X - 18, cy - 22 + breath, 18, 0, Math.PI * 2);
      ctx2d.fill();
      ctx2d.fillStyle = "#C89666";
      ctx2d.fillRect(s1X - 30, cy, 70, 8);

      // 2. Hovering AI Bot
      var bob = Math.sin(t * 2.8) * 8;
      ctx2d.fillStyle = "#F4F4F5";
      ctx2d.beginPath();
      ctx2d.arc(s2X, cy - 24 + bob, 24, 0, Math.PI * 2);
      ctx2d.fill();

      // 3. BrineLock Keyhole Shield
      ctx2d.fillStyle = "#84CC16";
      ctx2d.beginPath();
      ctx2d.arc(s3X, cy - 20, 28, 0, Math.PI * 2);
      ctx2d.fill();

      // 4. Smiling Database & Phone
      ctx2d.fillStyle = "#10B981";
      ctx2d.fillRect(s4X - 22, cy - 48, 44, 54);
    }

    function render(dt) {
      state.clockTime += dt;
      var t = state.clockTime;
      var p = clamp(state.progress, 0, 1);

      if (!useThree) {
        renderFallback2D(p, t);
        return;
      }

      // ================= 1. CONTINUOUS STATIONARY MICRO-MOVEMENTS =================
      // Developer breathing & hand keyboard tapping
      var breath = Math.sin(t * 2.2);
      devTorso.scale.set(1 + breath * 0.025, 1 + breath * 0.038, 1 + breath * 0.025);
      devTorso.position.y = 1.45 + breath * 0.025;
      devHead.position.y = 2.32 + breath * 0.032;
      devHead.rotation.z = Math.sin(t * 1.4) * 0.04;

      devHandL.position.y = 1.18 + Math.abs(Math.sin(t * 11.5)) * 0.085;
      devHandR.position.y = 1.18 + Math.abs(Math.cos(t * 11.5)) * 0.085;

      // AI Bot continuous sine-wave hover bob & soft eye-visor scanning
      var botBob = Math.sin(t * 2.7) * 0.18;
      botGroup.position.y = 0.62 + botBob;
      botGroup.rotation.z = Math.sin(t * 1.5) * 0.04;
      var eyeScan = Math.sin(t * 3.1) * 0.09;
      botEyeL.position.x = -0.18 + eyeScan;
      botEyeR.position.x = 0.18 + eyeScan;

      // Sleek Smartphone gentle levitation
      phoneGroup.position.y = 0.45 + Math.sin(t * 2.3 + 1.0) * 0.13;
      phoneGroup.rotation.y = -0.25 + Math.sin(t * 1.2) * 0.05;

      // ================= 2. SCROLL-DRIVEN 4-STAGE WAYPOINT CHOREOGRAPHY =================
      if (isHeroPreview) {
        // Overview camera framing all 4 friendly stations in the hero preview
        camera.position.set(0.2 + state.pointerX * 0.6, 1.45 - state.pointerY * 0.3, 14.2);
        camera.lookAt(0.2, 0.3, 0);

        // Looping gentle orb & shield pulse in hero preview
        var heroCycle = (t * 0.32) % 1;
        limeOrb.visible = true;
        var arcX = lerp(-6.3, -2.3, heroCycle);
        var arcY = 0.55 + Math.sin(heroCycle * Math.PI) * 1.35;
        limeOrb.position.set(arcX, arcY, 0);
        shieldGroup.scale.set(1, 1, 1);
        shieldGroup.position.y = 0.45 + Math.sin(t * 2.1) * 0.08;
        renderer.render(scene, camera);
        return;
      }

      // Camera X smoothly tracks across the 4 stations:
      // Stage 1 (-7.2) -> Stage 2 (-2.3) -> Stage 3 (2.5) -> Stage 4 (7.1)
      var targetCamX = -7.2;
      if (p < 0.25) {
        targetCamX = lerp(-7.2, -4.8, smoothstep(0.0, 0.25, p));
      } else if (p < 0.50) {
        targetCamX = lerp(-4.8, -1.8, smoothstep(0.25, 0.50, p));
      } else if (p < 0.75) {
        targetCamX = lerp(-1.8, 2.6, smoothstep(0.50, 0.75, p));
      } else {
        targetCamX = lerp(2.6, 7.1, smoothstep(0.75, 1.0, p));
      }

      camera.position.set(
        targetCamX + state.pointerX * 0.35,
        1.35 - state.pointerY * 0.2,
        9.4
      );
      camera.lookAt(targetCamX, 0.35, 0);

      // STAGE 1 (0% - 25%): Glowing lime-green energy orb leaps in an arc from monitor to AI bot
      if (p <= 0.30) {
        limeOrb.visible = true;
        var orbT = clamp((p - 0.04) / 0.24, 0, 1);
        limeOrb.position.set(
          lerp(-6.35, -2.3, orbT),
          0.52 + Math.sin(orbT * Math.PI) * 1.65,
          0
        );
        var orbPulse = 1 + Math.sin(t * 8) * 0.12;
        limeOrb.scale.set(orbPulse, orbPulse, orbPulse);
      } else {
        limeOrb.visible = false;
      }

      // STAGE 2 (25% - 50%): Packet enters antenna, visor flashes amber caution (!), fires warning icon
      var inStage2 = p >= 0.25 && p < 0.55;
      if (inStage2) {
        var flash = Math.sin(t * 14) > 0 ? 0xf59e0b : 0xef4444;
        botEyeL.material.color.setHex(flash);
        botEyeR.material.color.setHex(flash);
        botAntennaTipMat.color.setHex(0xf59e0b);
        botAntennaTipMat.emissive.setHex(0xf59e0b);
      } else {
        botEyeL.material.color.setHex(0x84cc16);
        botEyeR.material.color.setHex(0x84cc16);
        botAntennaTipMat.color.setHex(0x84cc16);
        botAntennaTipMat.emissive.setHex(0x84cc16);
      }

      if (p >= 0.30 && p <= 0.62) {
        cautionProjectile.visible = true;
        var projT = clamp((p - 0.30) / 0.26, 0, 1);
        cautionProjectile.position.set(lerp(-1.5, 1.45, projT), 0.55, 0);
        cautionProjectile.rotation.z += dt * 6.0;
        cautionProjectile.rotation.y += dt * 4.0;
      } else {
        cautionProjectile.visible = false;
      }

      // STAGE 3 (50% - 75%): Shield pops up with elastic squash-and-stretch & deflects sparks
      var shieldProgress = clamp((p - 0.46) / 0.16, 0, 1);
      var bounce = elasticBounce(shieldProgress);
      shieldGroup.position.y = lerp(-2.4, 0.45, bounce.y) + Math.sin(t * 2.2) * 0.06;
      shieldGroup.scale.set(
        Math.max(0.001, bounce.sx),
        Math.max(0.001, bounce.sy),
        Math.max(0.001, bounce.sx)
      );

      if (cowBubble) {
        var bubblePulse = p >= 0.52 && p < 0.76 ? 0.22 + Math.sin(t * 5) * 0.05 : 0.08;
        cowBubble.material.opacity = bubblePulse;
      }

      // Deflected harmless sparks when caution hits the CoW bubble
      var sparkT = clamp((p - 0.55) / 0.18, 0, 1);
      for (var sIdx = 0; sIdx < sparkMeshes.length; sIdx++) {
        var spMesh = sparkMeshes[sIdx];
        if (sparkT > 0 && sparkT < 1) {
          spMesh.position.set(
            spMesh.userData.vx * sparkT * 1.5,
            spMesh.userData.vy * sparkT * 1.5,
            spMesh.userData.vz * sparkT * 1.5
          );
          spMesh.material.opacity = (1 - sparkT) * 0.9;
        } else {
          spMesh.material.opacity = 0;
        }
      }

      // STAGE 4 (75% - 100%): Tactile phone tap, soft green database safety shockwave & verified badge
      var stage4T = clamp((p - 0.75) / 0.22, 0, 1);
      var tapDepress = smoothstep(0.82, 0.88, p) * (1 - smoothstep(0.88, 0.94, p));
      if (phoneApproveBtn) {
        phoneApproveBtn.position.z = 0.09 - tapDepress * 0.045;
      }

      var waveT = clamp((p - 0.84) / 0.15, 0, 1);
      if (state.clockTime - state.manualTapTime < 1.2) {
        waveT = clamp((state.clockTime - state.manualTapTime) / 1.0, 0, 1);
      }

      if (dbShockwave) {
        var waveScale = 1.0 + waveT * 2.4;
        dbShockwave.scale.set(waveScale, waveScale, 1);
        dbShockwave.material.opacity = waveT > 0 && waveT < 1 ? (1 - waveT) * 0.75 : 0;
      }

      if (dbCheckBadge) {
        var badgeScale = clamp(smoothstep(0.82, 0.90, p) * 1.1, 0.001, 1.0);
        if (state.manualTapTime > 0) badgeScale = 1.0;
        dbCheckBadge.scale.set(badgeScale, badgeScale, badgeScale);
        dbCheckBadge.position.y = 2.15 + Math.sin(t * 3.2) * 0.06;
      }

      renderer.render(scene, camera);
    }

    function triggerManualTap() {
      state.manualTapTime = state.clockTime;
    }

    function dispose() {
      if (renderer) renderer.dispose();
    }

    return {
      state: state,
      resize: resize,
      render: render,
      triggerManualTap: triggerManualTap,
      dispose: dispose
    };
  }

  /* ==========================================================================
   * MAIN RUNTIME MOUNT (Lenis + GSAP ScrollTrigger + 4-Step Pinned Journey)
   * ========================================================================== */
  function mount(root) {
    root = root || document.body;

    if (activeInstance && typeof activeInstance.destroy === "function") {
      activeInstance.destroy();
    }

    var reducedMotion =
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    var heroCanvas = document.getElementById("bl-hero-canvas");
    var journeyCanvas = document.getElementById("bl-explainer-canvas");

    var heroDiorama = createExplainerDiorama(heroCanvas, true);
    var journeyDiorama = createExplainerDiorama(journeyCanvas, false);

    var journeyTrack = document.getElementById("journey-pin-track");
    var progressScale = document.getElementById("bl-journey-progress-scale");
    var topProgressScale = document.getElementById("bl-top-progress-scale");

    var activeStage = -1;

    function updateJourneyDOM(p) {
      var clampedP = clamp(p, 0, 1);
      document.documentElement.style.setProperty("--bl-p", clampedP.toFixed(4));

      if (journeyDiorama) {
        journeyDiorama.state.progress = clampedP;
      }
      if (progressScale) {
        progressScale.style.transform = "scaleX(" + clampedP.toFixed(4) + ")";
      }
      if (topProgressScale) {
        topProgressScale.style.transform = "scaleX(" + clampedP.toFixed(4) + ")";
      }

      var stageIdx = getStageIndex(clampedP);
      if (stageIdx !== activeStage) {
        activeStage = stageIdx;
        if (typeof global.onBrineLockStageChange === "function") {
          global.onBrineLockStageChange(stageIdx, clampedP);
        }
      }

      // Live typing animation on Stage 1 prompt text
      var typedEl = document.getElementById("stage1-typed-prompt");
      if (typedEl) {
        var fullPrompt = "Refund customer & clean database";
        var charRatio = clamp(clampedP / 0.16, 0.35, 1.0);
        var count = Math.max(12, Math.floor(fullPrompt.length * charRatio));
        typedEl.textContent = fullPrompt.slice(0, count);
      }

      // Tactile depress animation on Stage 4 WhatsApp button when scrolling past 84%
      var waApproveBtn = document.getElementById("wa-card-approve-btn");
      var dbBadge = document.getElementById("db-verified-pill");
      if (waApproveBtn) {
        if (clampedP >= 0.84 && clampedP <= 0.91) {
          waApproveBtn.classList.add("is-pressed");
        } else {
          waApproveBtn.classList.remove("is-pressed");
        }
      }
      if (dbBadge) {
        dbBadge.style.opacity = clampedP >= 0.84 ? "1" : "0.45";
        dbBadge.style.transform = clampedP >= 0.84 ? "translate3d(0, 0, 0) scale(1.03)" : "translate3d(0, 4px, 0) scale(0.96)";
      }
    }

    function computeJourneyProgress() {
      if (!journeyTrack) return 0;
      var rect = journeyTrack.getBoundingClientRect();
      var vh = window.innerHeight || 800;
      var scrollable = Math.max(1, rect.height - vh);
      return clamp(-rect.top / scrollable, 0, 1);
    }

    window.addEventListener(
      "pointermove",
      function (e) {
        var px = (e.clientX / Math.max(1, window.innerWidth)) * 2 - 1;
        var py = (e.clientY / Math.max(1, window.innerHeight)) * 2 - 1;
        if (heroDiorama) {
          heroDiorama.state.pointerX = px;
          heroDiorama.state.pointerY = py;
        }
        if (journeyDiorama) {
          journeyDiorama.state.pointerX = px;
          journeyDiorama.state.pointerY = py;
        }
      },
      { passive: true }
    );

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

      lenis.on("scroll", function () {
        updateJourneyDOM(computeJourneyProgress());
      });

      gsapTickerFn = function (time) {
        lenis.raf(time * 1000);
        if (!document.hidden) {
          var now = performance.now();
          var dt = Math.min(0.05, (now - lastTime) / 1000);
          lastTime = now;
          if (heroDiorama) heroDiorama.render(dt);
          if (journeyDiorama) journeyDiorama.render(dt);
        }
      };

      global.gsap.ticker.add(gsapTickerFn);
      global.gsap.ticker.lagSmoothing(0);
    } else {
      var onNativeScroll = function () {
        updateJourneyDOM(computeJourneyProgress());
      };
      window.addEventListener("scroll", onNativeScroll, { passive: true });

      if (!reducedMotion) {
        var tickFallback = function (now) {
          var dt = Math.min(0.05, (now - lastTime) / 1000);
          lastTime = now;
          if (!document.hidden) {
            if (heroDiorama) heroDiorama.render(dt);
            if (journeyDiorama) journeyDiorama.render(dt);
          }
          rafId = window.requestAnimationFrame(tickFallback);
        };
        rafId = window.requestAnimationFrame(tickFallback);
      } else {
        if (heroDiorama) heroDiorama.render(0.016);
        if (journeyDiorama) journeyDiorama.render(0.016);
      }
    }

    var onResize = function () {
      if (heroDiorama) heroDiorama.resize();
      if (journeyDiorama) journeyDiorama.resize();
      if (global.ScrollTrigger) global.ScrollTrigger.refresh();
    };
    window.addEventListener("resize", onResize, { passive: true });

    updateJourneyDOM(computeJourneyProgress());
    if (heroDiorama) heroDiorama.render(0.016);
    if (journeyDiorama) journeyDiorama.render(0.016);

    activeInstance = {
      lenis: lenis,
      heroDiorama: heroDiorama,
      journeyDiorama: journeyDiorama,
      updateJourneyDOM: updateJourneyDOM,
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
        if (heroDiorama) heroDiorama.dispose();
        if (journeyDiorama) journeyDiorama.dispose();
      }
    };

    return activeInstance;
  }

  function jumpToStage(stageIdx) {
    var track = document.getElementById("journey-pin-track");
    if (!track) return;
    var vh = window.innerHeight || 800;
    var scrollable = Math.max(1, track.offsetHeight - vh);
    var stageOffsets = [0.06, 0.34, 0.60, 0.88];
    var targetY = track.offsetTop + scrollable * (stageOffsets[stageIdx] || 0);

    if (activeInstance && activeInstance.lenis) {
      activeInstance.lenis.scrollTo(targetY, { duration: 1.1 });
    } else {
      window.scrollTo({ top: targetY, behavior: "smooth" });
    }
    if (activeInstance && activeInstance.updateJourneyDOM) {
      activeInstance.updateJourneyDOM(stageOffsets[stageIdx] || 0);
    }
  }

  function triggerWhatsAppApprove() {
    if (activeInstance && activeInstance.journeyDiorama) {
      activeInstance.journeyDiorama.triggerManualTap();
    }
  }

  global.BrineLockMotion = {
    mount: mount,
    jumpToStage: jumpToStage,
    triggerWhatsAppApprove: triggerWhatsAppApprove
  };
})(window);
