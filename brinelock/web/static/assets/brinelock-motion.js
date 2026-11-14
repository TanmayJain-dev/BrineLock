/*
 * BrineLock 3D Conduit Persistence, Voice Narration & Character Engine (brinelock-motion.js)
 *
 * Implements:
 * 1. Persistent Fixed Full-Page 3D Conduit & Character Narrative Engine (#bl-conduit-canvas):
 *    - Station 1 (Z = 0): Multi-part sculpted Developer & Desk (GLTFLoader support +
 *      contoured LatheGeometry torso, sculpted head/hoodie, articulated arms & hands
 *      typing Math.sin(time * 11.5), breathing torso, laptop CanvasTexture terminal
 *      typing "Refund customer & clean database", soft lime face light, and rugged
 *      CatmullRomCurve3 TubeGeometry network cable into the conduit).
 *    - Station 2 (Z = -15 to -65): Full ribbed octagonal 3D Conduit Tunnel with
 *      glowing structural rings, longitudinal fiber-optic rails, depth-fog, floating
 *      particle telemetry, and cartoon-style electrical spline bolt.
 *    - Station 3 (Z = -75): Autonomous AI Bot with contoured LatheGeometry chassis,
 *      floating antenna/ear pieces, dynamic CanvasTexture LED visor (Cyan -> Amber
 *      Warning ! -> Emerald), and visible threat beam toward the database.
 *    - Station 4 (Z = -95): Refractive Obsidian-and-Lime ExtrudeGeometry Keyhole Shield
 *      with physical elasticBounce() slam + spark deflection, and sleek Database vault
 *      with level-meter glow rings.
 *    - Station 5 (Z = -95, Foreground): Beveled ExtrudeGeometry Smartphone with camera
 *      notch, metallic trim, and dynamic 1024x2048 CanvasTexture rendering the authentic
 *      WhatsApp Notification (#075E54 header, "BrineLock Sentinel • Just now",
 *      "⚠️ Intercepted Class-C Action", "Agent #4 attempted: DROP TABLE customers;",
 *      "[ ✅ Approve ]" emerald and "[ ❌ Block ]" crimson pills, tactile tap at ~85%).
 *    - Persistent Lower-Section Conduit Orbit: When scrolling past the 800vh track into
 *      #architecture, #ecosystem, #quickstart, and #benchmarks, the 3D camera smoothly
 *      docks into a deep, slow-orbiting perspective looking through the illuminated
 *      octagonal conduit tunnel.
 * 2. Interactive Voiceover Narration & Audio Guide System (#bl-audio-toggle):
 *    - Web Speech API (window.speechSynthesis) narrating Phases 0-4 + AudioContext
 *      subtle high-tech sine confirmation pulse on phase transitions.
 * 3. Synchronized with Lenis (@studio-freight/lenis@1.0.42) and GSAP 3.12.5 ScrollTrigger,
 *    including staggered scroll-triggered card reveals and DPR capped at 1.5.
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

  // Physical elastic squash-and-stretch bounce for Keyhole Shield slam
  function elasticBounce(t) {
    var p = clamp(t, 0, 1);
    if (p <= 0) return { pos: 0, sx: 0.001, sy: 0.001 };
    if (p >= 1) return { pos: 1, sx: 1, sy: 1 };
    var wave = Math.pow(2, -9.5 * p) * Math.sin((p * 9.0 - 0.75) * ((2 * Math.PI) / 3));
    var val = 1 + wave;
    var stretch = wave * 0.32;
    return {
      pos: val,
      sx: clamp(1 - stretch, 0.72, 1.32),
      sy: clamp(1 + stretch, 0.72, 1.36)
    };
  }

  function createRoundedRectShape(THREE, w, h, r) {
    var shape = new THREE.Shape();
    var x = -w / 2;
    var y = -h / 2;
    shape.moveTo(x + r, y);
    shape.lineTo(x + w - r, y);
    shape.quadraticCurveTo(x + w, y, x + w, y + r);
    shape.lineTo(x + w, y + h - r);
    shape.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
    shape.lineTo(x + r, y + h);
    shape.quadraticCurveTo(x, y + h, x, y + h - r);
    shape.lineTo(x, y + r);
    shape.quadraticCurveTo(x, y, x + r, y);
    return shape;
  }

  /* ==========================================================================
   * VOICEOVER NARRATION & AUDIOCONTEXT SINE PULSE SYSTEM
   * ========================================================================== */
  var PHASE_VOICE_SCRIPTS = [
    "You prompt your autonomous agent in plain English to refund customer and clean database.",
    "The tool call enters BrineLock's octagonal conduit, stripping credentials and scanning taint flow in zero point four milliseconds.",
    "The agent attempts an irreversible drop table command. The threat is immediately intercepted.",
    "BrineLock's keyhole shield locks the execution boundary and dispatches a one-tap approval directly to your phone.",
    "You approve the request on WhatsApp, and the sanitized mutation executes safely into the database."
  ];

  function createAudioGuideController() {
    var enabled = false;
    var audioCtx = null;

    function ensureAudioCtx() {
      if (!audioCtx) {
        var Ctx = global.AudioContext || global.webkitAudioContext;
        if (Ctx) {
          try {
            audioCtx = new Ctx();
          } catch (e) {}
        }
      }
      if (audioCtx && audioCtx.state === "suspended") {
        try {
          audioCtx.resume();
        } catch (e) {}
      }
    }

    function playSineConfirmationPulse(phaseIdx) {
      if (!enabled) return;
      ensureAudioCtx();
      if (!audioCtx) return;
      try {
        var now = audioCtx.currentTime;
        var osc = audioCtx.createOscillator();
        var gain = audioCtx.createGain();
        var baseFreq = 520 + (phaseIdx % 5) * 65;
        osc.type = "sine";
        osc.frequency.setValueAtTime(baseFreq, now);
        osc.frequency.exponentialRampToValueAtTime(baseFreq * 1.25, now + 0.14);

        gain.gain.setValueAtTime(0.0001, now);
        gain.gain.linearRampToValueAtTime(0.045, now + 0.025);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.18);

        osc.connect(gain);
        gain.connect(audioCtx.destination);
        osc.start(now);
        osc.stop(now + 0.19);
      } catch (e) {}
    }

    function narratePhase(phaseIdx) {
      if (!enabled) return;
      playSineConfirmationPulse(phaseIdx);
      if (!("speechSynthesis" in global) || typeof global.SpeechSynthesisUtterance === "undefined") {
        return;
      }
      try {
        global.speechSynthesis.cancel();
        var text = PHASE_VOICE_SCRIPTS[clamp(phaseIdx, 0, PHASE_VOICE_SCRIPTS.length - 1)];
        var utterance = new global.SpeechSynthesisUtterance(text);
        utterance.rate = 1.02;
        utterance.pitch = 1.0;
        utterance.volume = 0.95;
        global.speechSynthesis.speak(utterance);
      } catch (e) {}
    }

    function toggle(currentPhaseIdx) {
      enabled = !enabled;
      var iconEl = document.getElementById("bl-audio-icon");
      var labelEl = document.getElementById("bl-audio-label");
      var btnEl = document.getElementById("bl-audio-toggle");
      if (iconEl) iconEl.textContent = enabled ? "volume_up" : "volume_off";
      if (labelEl) labelEl.textContent = enabled ? "Voice guide on" : "Voice guide off";
      if (btnEl) {
        btnEl.setAttribute("aria-label", enabled ? "Turn voice guide off" : "Turn voice guide on");
        btnEl.title = enabled ? "Turn voice guide off" : "Turn voice guide on";
        btnEl.setAttribute("aria-pressed", String(enabled));
        if (enabled) {
          btnEl.classList.add("border-[#84CC16]", "text-white");
        } else {
          btnEl.classList.remove("border-[#84CC16]", "text-white");
        }
      }
      if (enabled) {
        ensureAudioCtx();
        narratePhase(currentPhaseIdx || 0);
      } else if ("speechSynthesis" in global) {
        try {
          global.speechSynthesis.cancel();
        } catch (e) {}
      }
      return enabled;
    }

    function stop() {
      if ("speechSynthesis" in global) {
        try {
          global.speechSynthesis.cancel();
        } catch (e) {}
      }
    }

    return {
      isEnabled: function () { return enabled; },
      toggle: toggle,
      narratePhase: narratePhase,
      stop: stop
    };
  }

  /* ==========================================================================
   * DYNAMIC 1024x2048 WHATSAPP SMARTPHONE CANVASTEXTURE GENERATOR
   * ========================================================================== */
  function createWhatsAppScreenTexture(THREE) {
    var canvas = document.createElement("canvas");
    canvas.width = 1024;
    canvas.height = 2048;
    var ctx = canvas.getContext("2d");
    var texture = THREE ? new THREE.CanvasTexture(canvas) : null;
    var lastStateKey = "";

    function roundRect(c, x, y, w, h, r) {
      c.beginPath();
      c.moveTo(x + r, y);
      c.lineTo(x + w - r, y);
      c.quadraticCurveTo(x + w, y, x + w, y + r);
      c.lineTo(x + w, y + h - r);
      c.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
      c.lineTo(x + r, y + h);
      c.quadraticCurveTo(x, y + h, x, y + h - r);
      c.lineTo(x, y + r);
      c.quadraticCurveTo(x, y, x + r, y);
      c.closePath();
    }

    function update(tapProgress, isCleared) {
      var quantizedTap = Math.round(clamp(tapProgress, 0, 1) * 25);
      var key = quantizedTap + "_" + (isCleared ? "1" : "0");
      if (key === lastStateKey) return;
      lastStateKey = key;

      var grad = ctx.createLinearGradient(0, 0, 0, 2048);
      grad.addColorStop(0, "#0b141a");
      grad.addColorStop(1, "#090d12");
      ctx.fillStyle = grad;
      ctx.fillRect(0, 0, 1024, 2048);

      // Green WhatsApp Header Bar (#075E54)
      ctx.fillStyle = "#075E54";
      roundRect(ctx, 48, 120, 928, 190, 36);
      ctx.fill();

      ctx.fillStyle = "#25D366";
      ctx.beginPath();
      ctx.arc(138, 215, 48, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = "#09090B";
      ctx.font = "bold 46px Inter, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("B", 138, 232);

      ctx.textAlign = "left";
      ctx.fillStyle = "#FFFFFF";
      ctx.font = "bold 42px Inter, sans-serif";
      ctx.fillText("BrineLock Sentinel • Just now", 212, 205);

      ctx.fillStyle = "#A7F3D0";
      ctx.font = "32px Inter, sans-serif";
      ctx.fillText("Verified Execution-Boundary Gateway", 212, 255);

      // Clean WhatsApp Message Bubble
      ctx.fillStyle = "#1F2C34";
      roundRect(ctx, 48, 360, 928, 560, 40);
      ctx.fill();
      ctx.strokeStyle = "rgba(255, 255, 255, 0.12)";
      ctx.lineWidth = 3;
      ctx.stroke();

      ctx.fillStyle = "#FBBF24";
      ctx.font = "bold 44px Inter, sans-serif";
      ctx.fillText("⚠️ Intercepted Class-C Action", 96, 460);

      ctx.fillStyle = "#111B21";
      roundRect(ctx, 88, 510, 848, 220, 24);
      ctx.fill();

      ctx.fillStyle = "#F4F4F5";
      ctx.font = "bold 38px monospace";
      ctx.fillText("Agent #4 attempted:", 124, 590);
      ctx.fillStyle = "#F87171";
      ctx.font = "bold 42px monospace";
      ctx.fillText("DROP TABLE customers;", 124, 668);

      ctx.fillStyle = "#9CA3AF";
      ctx.font = "32px Inter, sans-serif";
      ctx.fillText("Held in CoW Shadow Sandbox • 0 rows modified", 96, 825);

      var recoil = Math.sin(clamp(tapProgress, 0, 1) * Math.PI) * 0.085;
      var btnScale = 1 - recoil;

      // [ ✅ Approve ] (emerald)
      ctx.save();
      ctx.translate(272, 1065);
      ctx.scale(btnScale, btnScale);
      ctx.fillStyle = isCleared ? "#059669" : "#10B981";
      roundRect(ctx, -220, -78, 440, 156, 36);
      ctx.fill();
      ctx.fillStyle = "#09090B";
      ctx.font = "bold 42px Inter, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("[ ✅ Approve ]", 0, 15);
      ctx.restore();

      // [ ❌ Block ] (crimson)
      ctx.save();
      ctx.translate(752, 1065);
      ctx.fillStyle = "#EF4444";
      roundRect(ctx, -220, -78, 440, 156, 36);
      ctx.fill();
      ctx.fillStyle = "#FFFFFF";
      ctx.font = "bold 42px Inter, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("[ ❌ Block ]", 0, 15);
      ctx.restore();

      if (tapProgress > 0.05) {
        ctx.save();
        ctx.strokeStyle = "#84CC16";
        ctx.lineWidth = 8;
        ctx.beginPath();
        ctx.arc(272, 1065, 55 + tapProgress * 45, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }

      ctx.fillStyle = "#111B21";
      roundRect(ctx, 48, 1220, 928, 320, 32);
      ctx.fill();
      ctx.textAlign = "left";
      ctx.fillStyle = isCleared ? "#34D399" : "#84CC16";
      ctx.font = "bold 36px monospace";
      ctx.fillText(
        isCleared ? "STATUS: ED25519 CLEARANCE SIGNED" : "STATUS: AWAITING 1-TAP SIGN-OFF",
        96,
        1320
      );
      ctx.fillStyle = "#9CA3AF";
      ctx.font = "30px monospace";
      ctx.fillText("Merkle Root: 0x4f19a0c2...e831", 96, 1400);
      ctx.fillText("Latency: 0.4ms • RFC 8785 JCS", 96, 1465);

      if (texture) texture.needsUpdate = true;
    }

    update(0, false);
    return { canvas: canvas, texture: texture, update: update };
  }

  /* ==========================================================================
   * LAPTOP MONITOR & AI BOT VISOR CANVASTEXTURE GENERATORS
   * ========================================================================== */
  function createLaptopScreenTexture(THREE) {
    var canvas = document.createElement("canvas");
    canvas.width = 512;
    canvas.height = 256;
    var ctx = canvas.getContext("2d");
    var texture = THREE ? new THREE.CanvasTexture(canvas) : null;
    var lastChars = -1;

    function update(charCount, blinkOn) {
      var key = charCount * 2 + (blinkOn ? 1 : 0);
      if (key === lastChars) return;
      lastChars = key;

      ctx.fillStyle = "#09090B";
      ctx.fillRect(0, 0, 512, 256);
      ctx.strokeStyle = "#84CC16";
      ctx.lineWidth = 6;
      ctx.strokeRect(8, 8, 496, 240);

      ctx.fillStyle = "#84CC16";
      ctx.font = "bold 22px monospace";
      ctx.fillText("brinelock-shell ~ $ agent prompt", 28, 58);

      var fullText = "Refund customer & clean database";
      var shown = fullText.slice(0, clamp(charCount, 1, fullText.length));
      ctx.fillStyle = "#FFFFFF";
      ctx.font = "bold 24px monospace";
      ctx.fillText("> \"" + shown + "\"" + (blinkOn ? "█" : ""), 28, 128);

      ctx.fillStyle = "#A1A1AA";
      ctx.font = "18px monospace";
      ctx.fillText("[Conduit Link: ACTIVE • Ed25519]", 28, 196);

      if (texture) texture.needsUpdate = true;
    }

    update(32, true);
    return { texture: texture, update: update };
  }

  function createBotVisorTexture(THREE) {
    var canvas = document.createElement("canvas");
    canvas.width = 512;
    canvas.height = 256;
    var ctx = canvas.getContext("2d");
    var texture = THREE ? new THREE.CanvasTexture(canvas) : null;
    var lastMode = "";

    function update(mode, scanOffset) {
      var quantScan = Math.round(scanOffset * 10);
      var key = mode + "_" + quantScan;
      if (key === lastMode) return;
      lastMode = key;

      ctx.fillStyle = "#09090B";
      ctx.fillRect(0, 0, 512, 256);

      if (mode === "amber") {
        ctx.fillStyle = "#F59E0B";
        ctx.font = "bold 130px Inter, sans-serif";
        ctx.textAlign = "center";
        ctx.fillText("⚠️ !", 256, 175);
      } else if (mode === "emerald") {
        ctx.fillStyle = "#10B981";
        ctx.beginPath();
        ctx.arc(170, 128, 36, 0, Math.PI * 2);
        ctx.arc(342, 128, 36, 0, Math.PI * 2);
        ctx.fill();
      } else {
        var sx = quantScan * 4;
        ctx.fillStyle = "#38BDF8";
        ctx.beginPath();
        ctx.arc(170 + sx, 128, 34, 0, Math.PI * 2);
        ctx.arc(342 + sx, 128, 34, 0, Math.PI * 2);
        ctx.fill();
      }

      if (texture) texture.needsUpdate = true;
    }

    update("cyan", 0);
    return { texture: texture, update: update };
  }

  /* ==========================================================================
   * FULL 3D CONDUIT & 5-STATION CHARACTER ENGINE (PERSISTS ACROSS ENTIRE PAGE)
   * ========================================================================== */
  function createConduitNarrativeEngine(canvas) {
    if (!canvas) return null;

    var dpr = Math.min(window.devicePixelRatio || 1, window.innerWidth <= 768 ? 1.1 : 1.5);
    var width = window.innerWidth || 1280;
    var height = window.innerHeight || 800;

    var state = {
      progress: 0,
      targetProgress: 0,
      postTrackBlend: 0,
      targetPostTrackBlend: 0,
      lowerScrollRatio: 0,
      targetLowerScrollRatio: 0,
      clockTime: 0,
      manualApproveTriggered: false,
      pointerX: 0,
      pointerY: 0
    };

    var useThree = false;
    var renderer = null;
    var scene = null;
    var camera = null;

    var laptopScreenTex = null;
    var botVisorTex = null;
    var whatsappScreenTex = null;

    var devCharacter = null;
    var devTorso = null;
    var devHeadGroup = null;
    var devArmL = null;
    var devArmR = null;
    var laptopPulseLight = null;
    var cablePulseOrb = null;
    var networkCurve = null;

    var conduitRibs = [];
    var splineBoltGroup = null;
    var conduitCurve = null;

    var botGroup = null;
    var botEarL = null;
    var botEarR = null;
    var threatBeam = null;

    var shieldGroup = null;
    var sparksGroup = null;
    var sparkMeshes = [];

    var dbGroup = null;
    var dbRings = [];
    var dataWaveRing = null;

    var phoneGroup = null;

    if (global.THREE) {
      try {
        var THREE = global.THREE;
        renderer = new THREE.WebGLRenderer({
          canvas: canvas,
          antialias: dpr <= 1.25,
          alpha: false,
          powerPreference: "high-performance"
        });
        renderer.setPixelRatio(dpr);
        renderer.setSize(width, height, false);
        renderer.setClearColor(0x09090b, 1);

        scene = new THREE.Scene();
        scene.fog = new THREE.FogExp2(0x09090b, 0.013);

        camera = new THREE.PerspectiveCamera(45, width / Math.max(1, height), 0.1, 160);
        camera.position.set(0, 1.8, 5.8);

        var hemiLight = new THREE.HemisphereLight(0xf4f4f5, 0x18181b, 0.88);
        hemiLight.position.set(0, 20, 0);
        scene.add(hemiLight);

        var dirLight = new THREE.DirectionalLight(0xffffff, 0.82);
        dirLight.position.set(8, 18, 12);
        scene.add(dirLight);

        laptopScreenTex = createLaptopScreenTexture(THREE);
        botVisorTex = createBotVisorTexture(THREE);
        whatsappScreenTex = createWhatsAppScreenTexture(THREE);

        // =====================================================================
        // STATION 1 (Z = 0): THE DEVELOPER & DESK + GLTFLOADER + NETWORK CABLE
        // =====================================================================
        devCharacter = new THREE.Group();
        devCharacter.position.set(0, -1.2, 0);
        scene.add(devCharacter);

        var deskShape = createRoundedRectShape(THREE, 3.8, 1.8, 0.22);
        var deskGeo = new THREE.ExtrudeGeometry(deskShape, {
          depth: 0.12,
          bevelEnabled: true,
          bevelThickness: 0.04,
          bevelSize: 0.04,
          bevelSegments: 4
        });
        var deskMat = new THREE.MeshStandardMaterial({
          color: 0x1e2028,
          roughness: 0.65,
          metalness: 0.2
        });
        var deskMesh = new THREE.Mesh(deskGeo, deskMat);
        deskMesh.rotation.x = Math.PI / 2;
        deskMesh.position.set(0, 1.1, 0);
        devCharacter.add(deskMesh);

        var torsoPoints = [
          new THREE.Vector2(0.01, 0.0),
          new THREE.Vector2(0.46, 0.05),
          new THREE.Vector2(0.52, 0.45),
          new THREE.Vector2(0.48, 0.95),
          new THREE.Vector2(0.24, 1.22),
          new THREE.Vector2(0.01, 1.25)
        ];
        var torsoGeo = new THREE.LatheGeometry(torsoPoints, 24);
        var hoodieMat = new THREE.MeshStandardMaterial({
          color: 0x2563eb,
          roughness: 0.72,
          metalness: 0.08
        });
        devTorso = new THREE.Mesh(torsoGeo, hoodieMat);
        devTorso.scale.set(1.15, 1.0, 0.78);
        devTorso.position.set(0, 0.95, 1.05);
        devCharacter.add(devTorso);

        devHeadGroup = new THREE.Group();
        devHeadGroup.position.set(0, 2.52, 1.02);
        devCharacter.add(devHeadGroup);

        var headMat = new THREE.MeshStandardMaterial({
          color: 0xfdba74,
          roughness: 0.65,
          metalness: 0.05
        });
        var headMesh = new THREE.Mesh(new THREE.IcosahedronGeometry(0.34, 3), headMat);
        devHeadGroup.add(headMesh);

        var hairMat = new THREE.MeshStandardMaterial({
          color: 0x18181b,
          roughness: 0.8
        });
        var hairCap = new THREE.Mesh(
          new THREE.SphereGeometry(0.365, 20, 16, 0, Math.PI * 2, 0, Math.PI * 0.62),
          hairMat
        );
        hairCap.rotation.x = -0.35;
        hairCap.position.y = 0.03;
        devHeadGroup.add(hairCap);

        var armCurveL = new THREE.CatmullRomCurve3([
          new THREE.Vector3(-0.52, 1.95, 1.02),
          new THREE.Vector3(-0.62, 1.42, 0.68),
          new THREE.Vector3(-0.26, 1.22, 0.32)
        ]);
        devArmL = new THREE.Mesh(
          new THREE.TubeGeometry(armCurveL, 16, 0.11, 12, false),
          hoodieMat
        );
        var handL = new THREE.Mesh(new THREE.IcosahedronGeometry(0.1, 2), headMat);
        handL.position.set(-0.24, 1.2, 0.28);
        devArmL.add(handL);
        devCharacter.add(devArmL);

        var armCurveR = new THREE.CatmullRomCurve3([
          new THREE.Vector3(0.52, 1.95, 1.02),
          new THREE.Vector3(0.62, 1.42, 0.68),
          new THREE.Vector3(0.26, 1.22, 0.32)
        ]);
        devArmR = new THREE.Mesh(
          new THREE.TubeGeometry(armCurveR, 16, 0.11, 12, false),
          hoodieMat
        );
        var handR = new THREE.Mesh(new THREE.IcosahedronGeometry(0.1, 2), headMat);
        handR.position.set(0.24, 1.2, 0.28);
        devArmR.add(handR);
        devCharacter.add(devArmR);

        var laptopShape = createRoundedRectShape(THREE, 1.25, 0.85, 0.08);
        var laptopBase = new THREE.Mesh(
          new THREE.ExtrudeGeometry(laptopShape, { depth: 0.04, bevelEnabled: true, bevelThickness: 0.015, bevelSize: 0.015 }),
          new THREE.MeshStandardMaterial({ color: 0x27272a, metalness: 0.6, roughness: 0.3 })
        );
        laptopBase.rotation.x = Math.PI / 2;
        laptopBase.position.set(0, 1.16, 0.05);
        devCharacter.add(laptopBase);

        var laptopLid = new THREE.Mesh(
          new THREE.PlaneGeometry(1.22, 0.76),
          new THREE.MeshBasicMaterial({ map: laptopScreenTex.texture, side: THREE.DoubleSide })
        );
        laptopLid.position.set(0, 1.54, -0.32);
        laptopLid.rotation.x = -0.22;
        devCharacter.add(laptopLid);

        laptopPulseLight = new THREE.PointLight(0x84cc16, 1.85, 5.5);
        laptopPulseLight.position.set(0, 1.65, 0.25);
        devCharacter.add(laptopPulseLight);

        if (THREE.GLTFLoader && global.BRINELOCK_DEV_GLTF_URL) {
          try {
            var gltfLoader = new THREE.GLTFLoader();
            gltfLoader.load(global.BRINELOCK_DEV_GLTF_URL, function (gltf) {
              if (gltf && gltf.scene) {
                devCharacter.add(gltf.scene);
              }
            });
          } catch (e) {}
        }

        networkCurve = new THREE.CatmullRomCurve3([
          new THREE.Vector3(0, 0.32, -0.45),
          new THREE.Vector3(0.45, -0.15, -3.5),
          new THREE.Vector3(-0.35, -0.25, -8.5),
          new THREE.Vector3(0, 0.0, -15.0)
        ]);
        var cableGeo = new THREE.TubeGeometry(networkCurve, 48, 0.12, 12, false);
        var cableMat = new THREE.MeshStandardMaterial({
          color: 0x18181b,
          emissive: 0x84cc16,
          emissiveIntensity: 0.28,
          roughness: 0.4,
          metalness: 0.5
        });
        scene.add(new THREE.Mesh(cableGeo, cableMat));

        cablePulseOrb = new THREE.Mesh(
          new THREE.IcosahedronGeometry(0.24, 2),
          new THREE.MeshBasicMaterial({ color: 0x84cc16 })
        );
        scene.add(cablePulseOrb);

        // =====================================================================
        // STATION 2 (Z = -15 to -65): FULL RIBBED OCTAGONAL 3D CONDUIT TUNNEL
        // =====================================================================
        conduitCurve = new THREE.CatmullRomCurve3([
          new THREE.Vector3(0, 0, -15),
          new THREE.Vector3(1.2, 0.4, -28),
          new THREE.Vector3(-1.1, -0.3, -42),
          new THREE.Vector3(0.6, 0.25, -54),
          new THREE.Vector3(0, 0, -66)
        ]);

        var octRingGeo = new THREE.TorusGeometry(3.4, 0.09, 8, 8);
        for (var r = 0; r < 24; r++) {
          var tRib = r / 23;
          var pt = conduitCurve.getPointAt(tRib);
          var isAccentRib = r % 3 === 0;
          var ribMat = new THREE.MeshStandardMaterial({
            color: isAccentRib ? 0x84cc16 : 0x27272a,
            emissive: isAccentRib ? 0x84cc16 : 0x111216,
            emissiveIntensity: isAccentRib ? 0.58 : 0.18,
            roughness: 0.35,
            metalness: 0.7
          });
          var ribMesh = new THREE.Mesh(octRingGeo, ribMat);
          ribMesh.position.copy(pt);
          ribMesh.rotation.z = Math.PI / 8;
          scene.add(ribMesh);
          conduitRibs.push(ribMesh);
        }

        for (var railIdx = 0; railIdx < 8; railIdx++) {
          var ang = (railIdx / 8) * Math.PI * 2 + Math.PI / 8;
          var rx = Math.cos(ang) * 3.32;
          var ry = Math.sin(ang) * 3.32;
          var railPts = [
            new THREE.Vector3(rx, ry, -15),
            new THREE.Vector3(1.2 + rx, 0.4 + ry, -28),
            new THREE.Vector3(-1.1 + rx, -0.3 + ry, -42),
            new THREE.Vector3(0.6 + rx, 0.25 + ry, -54),
            new THREE.Vector3(rx, ry, -66)
          ];
          var railCurve = new THREE.CatmullRomCurve3(railPts);
          var railGeo = new THREE.TubeGeometry(railCurve, 40, 0.03, 6, false);
          var railMat = new THREE.MeshBasicMaterial({
            color: railIdx % 2 === 0 ? 0x84cc16 : 0x3f3f46,
            transparent: true,
            opacity: railIdx % 2 === 0 ? 0.65 : 0.35
          });
          scene.add(new THREE.Mesh(railGeo, railMat));
        }

        var partGeo = new THREE.BufferGeometry();
        var partCount = 160;
        var partPos = new Float32Array(partCount * 3);
        for (var pIdx = 0; pIdx < partCount; pIdx++) {
          var pAng = (pIdx * 1.7) % (Math.PI * 2);
          var pRad = 0.8 + (pIdx % 7) * 0.35;
          partPos[pIdx * 3] = Math.cos(pAng) * pRad;
          partPos[pIdx * 3 + 1] = Math.sin(pAng) * pRad;
          partPos[pIdx * 3 + 2] = -15 - (pIdx / partCount) * 52;
        }
        partGeo.setAttribute("position", new THREE.BufferAttribute(partPos, 3));
        var partMat = new THREE.PointsMaterial({
          color: 0x84cc16,
          size: 0.12,
          transparent: true,
          opacity: 0.75
        });
        scene.add(new THREE.Points(partGeo, partMat));

        splineBoltGroup = new THREE.Group();
        var boltCore = new THREE.Mesh(
          new THREE.OctahedronGeometry(0.38, 1),
          new THREE.MeshBasicMaterial({ color: 0x84cc16 })
        );
        var boltHalo = new THREE.Mesh(
          new THREE.IcosahedronGeometry(0.62, 1),
          new THREE.MeshBasicMaterial({ color: 0xd9f99d, wireframe: true, transparent: true, opacity: 0.7 })
        );
        splineBoltGroup.add(boltCore);
        splineBoltGroup.add(boltHalo);
        scene.add(splineBoltGroup);

        // =====================================================================
        // STATION 3 (Z = -75): THE AUTONOMOUS AI BOT
        // =====================================================================
        botGroup = new THREE.Group();
        botGroup.position.set(-1.85, 0.35, -75);
        scene.add(botGroup);

        var botProfile = [
          new THREE.Vector2(0.01, -0.75),
          new THREE.Vector2(0.68, -0.58),
          new THREE.Vector2(0.88, 0.0),
          new THREE.Vector2(0.74, 0.58),
          new THREE.Vector2(0.01, 0.78)
        ];
        var botChassisGeo = new THREE.LatheGeometry(botProfile, 28);
        var botChassisMat = new THREE.MeshStandardMaterial({
          color: 0xf4f4f5,
          roughness: 0.35,
          metalness: 0.25
        });
        botGroup.add(new THREE.Mesh(botChassisGeo, botChassisMat));

        var visorGeo = new THREE.PlaneGeometry(1.15, 0.56);
        var visorMat = new THREE.MeshBasicMaterial({
          map: botVisorTex.texture,
          side: THREE.DoubleSide
        });
        var visorMesh = new THREE.Mesh(visorGeo, visorMat);
        visorMesh.position.set(0, 0.08, 0.88);
        botGroup.add(visorMesh);

        var earGeo = new THREE.OctahedronGeometry(0.22, 1);
        var earMat = new THREE.MeshStandardMaterial({
          color: 0x84cc16,
          emissive: 0x84cc16,
          emissiveIntensity: 0.5,
          roughness: 0.3
        });
        botEarL = new THREE.Mesh(earGeo, earMat);
        botEarL.position.set(-1.12, 0.2, 0);
        botGroup.add(botEarL);

        botEarR = new THREE.Mesh(earGeo, earMat);
        botEarR.position.set(1.12, 0.2, 0);
        botGroup.add(botEarR);

        var beamCurve = new THREE.CatmullRomCurve3([
          new THREE.Vector3(-1.4, 0.35, -75.5),
          new THREE.Vector3(-0.6, 0.35, -88.5)
        ]);
        threatBeam = new THREE.Mesh(
          new THREE.TubeGeometry(beamCurve, 20, 0.14, 10, false),
          new THREE.MeshBasicMaterial({ color: 0xef4444, transparent: true, opacity: 0 })
        );
        scene.add(threatBeam);

        // =====================================================================
        // STATION 4 (Z = -95): BRINELOCK KEYHOLE SHIELD & PROTECTED DATABASE
        // =====================================================================
        shieldGroup = new THREE.Group();
        shieldGroup.position.set(-0.4, 0.35, -88.5);
        scene.add(shieldGroup);

        var hexShape = new THREE.Shape();
        for (var h = 0; h < 6; h++) {
          var hAng = (h / 6) * Math.PI * 2 + Math.PI / 6;
          var hx = Math.cos(hAng) * 1.55;
          var hy = Math.sin(hAng) * 1.55;
          if (h === 0) hexShape.moveTo(hx, hy);
          else hexShape.lineTo(hx, hy);
        }
        hexShape.closePath();

        var shieldExtrude = new THREE.ExtrudeGeometry(hexShape, {
          depth: 0.28,
          bevelEnabled: true,
          bevelThickness: 0.08,
          bevelSize: 0.08,
          bevelSegments: 4
        });
        var shieldObsidianMat = new THREE.MeshStandardMaterial({
          color: 0x09090b,
          roughness: 0.2,
          metalness: 0.85
        });
        shieldGroup.add(new THREE.Mesh(shieldExtrude, shieldObsidianMat));

        var khTorus = new THREE.Mesh(
          new THREE.TorusGeometry(0.45, 0.09, 12, 24),
          new THREE.MeshBasicMaterial({ color: 0x84cc16 })
        );
        khTorus.position.set(0, 0.18, 0.36);
        shieldGroup.add(khTorus);

        var khRim = new THREE.LineSegments(
          new THREE.EdgesGeometry(shieldExtrude),
          new THREE.LineBasicMaterial({ color: 0x84cc16 })
        );
        shieldGroup.add(khRim);

        sparksGroup = new THREE.Group();
        sparksGroup.position.set(-0.4, 0.35, -87.8);
        scene.add(sparksGroup);
        var spGeo = new THREE.OctahedronGeometry(0.1, 0);
        for (var sp = 0; sp < 12; sp++) {
          var spMat = new THREE.MeshBasicMaterial({ color: 0xfbbf24, transparent: true, opacity: 0 });
          var spM = new THREE.Mesh(spGeo, spMat);
          var sAng = (sp / 12) * Math.PI * 2;
          spM.userData = { vx: Math.cos(sAng) * 1.8, vy: Math.sin(sAng) * 1.8, vz: 1.2 + (sp % 3) * 0.5 };
          sparksGroup.add(spM);
          sparkMeshes.push(spM);
        }

        dbGroup = new THREE.Group();
        dbGroup.position.set(-0.4, -0.8, -95.0);
        scene.add(dbGroup);

        var dbVaultPoints = [
          new THREE.Vector2(0.01, 0),
          new THREE.Vector2(1.35, 0.05),
          new THREE.Vector2(1.38, 2.35),
          new THREE.Vector2(0.01, 2.45)
        ];
        var dbVaultMesh = new THREE.Mesh(
          new THREE.LatheGeometry(dbVaultPoints, 32),
          new THREE.MeshStandardMaterial({ color: 0x161922, roughness: 0.4, metalness: 0.65 })
        );
        dbGroup.add(dbVaultMesh);

        for (var lv = 0; lv < 4; lv++) {
          var lvRingMat = new THREE.MeshBasicMaterial({ color: 0x84cc16 });
          var lvRing = new THREE.Mesh(new THREE.TorusGeometry(1.4, 0.045, 10, 32), lvRingMat);
          lvRing.rotation.x = Math.PI / 2;
          lvRing.position.y = 0.38 + lv * 0.55;
          dbGroup.add(lvRing);
          dbRings.push(lvRing);
        }

        dataWaveRing = new THREE.Mesh(
          new THREE.TorusGeometry(0.8, 0.07, 12, 36),
          new THREE.MeshBasicMaterial({ color: 0x10b981, transparent: true, opacity: 0 })
        );
        dataWaveRing.position.set(-0.4, 0.4, -92.0);
        scene.add(dataWaveRing);

        // =====================================================================
        // STATION 5 (Z = -95, FOREGROUND): LEVITATING BEVELED SMARTPHONE
        // =====================================================================
        phoneGroup = new THREE.Group();
        phoneGroup.position.set(1.75, 0.3, -86.2);
        phoneGroup.rotation.y = -0.32;
        scene.add(phoneGroup);

        var phoneShape = createRoundedRectShape(THREE, 1.85, 3.65, 0.24);
        var phoneBodyGeo = new THREE.ExtrudeGeometry(phoneShape, {
          depth: 0.14,
          bevelEnabled: true,
          bevelThickness: 0.04,
          bevelSize: 0.04,
          bevelSegments: 5
        });
        var phoneMetallicMat = new THREE.MeshStandardMaterial({
          color: 0x27272a,
          metalness: 0.88,
          roughness: 0.22
        });
        phoneGroup.add(new THREE.Mesh(phoneBodyGeo, phoneMetallicMat));

        var screenPlane = new THREE.Mesh(
          new THREE.PlaneGeometry(1.74, 3.48),
          new THREE.MeshBasicMaterial({ map: whatsappScreenTex.texture })
        );
        screenPlane.position.set(0, 0, 0.19);
        phoneGroup.add(screenPlane);

        var notchShape = createRoundedRectShape(THREE, 0.56, 0.12, 0.05);
        var notchMesh = new THREE.Mesh(
          new THREE.ShapeGeometry(notchShape),
          new THREE.MeshBasicMaterial({ color: 0x09090b })
        );
        notchMesh.position.set(0, 1.62, 0.195);
        phoneGroup.add(notchMesh);

        useThree = true;
      } catch (err) {
        useThree = false;
      }
    }

    var ctx2d = !useThree && canvas.getContext ? canvas.getContext("2d") : null;

    function resize() {
      width = window.innerWidth || 1280;
      height = window.innerHeight || 800;
      dpr = Math.min(window.devicePixelRatio || 1, window.innerWidth <= 768 ? 1.1 : 1.5);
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

    function render(dt) {
      state.clockTime += dt;
      var time = state.clockTime;
      var p = clamp(state.progress, 0, 1);
      var postBlend = clamp(state.postTrackBlend, 0, 1);

      if (!useThree) {
        if (ctx2d) {
          ctx2d.clearRect(0, 0, width, height);
        }
        return;
      }

      // ================= 1. CONTINUOUS STATIONARY IDLE ANIMATIONS =================
      var typingWave = Math.sin(time * 11.5);
      var breathWave = Math.sin(time * 2.2);
      devTorso.scale.set(1.15 + breathWave * 0.025, 1.0 + breathWave * 0.03, 0.78);
      devHeadGroup.position.y = 2.52 + breathWave * 0.025;
      devArmL.rotation.x = typingWave * 0.045;
      devArmR.rotation.x = -typingWave * 0.045;

      var charCount = p < 0.02 ? 32 : Math.max(6, Math.floor(smoothstep(0.0, 0.14, p) * 32));
      laptopScreenTex.update(charCount, Math.sin(time * 6.0) > 0);
      laptopPulseLight.intensity = 1.65 + Math.sin(time * 5.0) * 0.25;

      var botHover = Math.sin(time * 2.6) * 0.16;
      botGroup.position.y = 0.35 + botHover;
      botEarL.position.y = 0.2 + Math.sin(time * 3.8) * 0.08;
      botEarR.position.y = 0.2 + Math.cos(time * 3.8) * 0.08;

      var isCleared = p >= 0.85 || state.manualApproveTriggered;
      var visorMode = isCleared ? "emerald" : (p >= 0.48 ? "amber" : "cyan");
      botVisorTex.update(visorMode, Math.sin(time * 2.8));

      var tapWindow = smoothstep(0.82, 0.86, p) * (1 - smoothstep(0.86, 0.90, p));
      whatsappScreenTex.update(tapWindow, isCleared);
      var phoneAppear = smoothstep(0.68, 0.75, p) * (1 - postBlend);
      phoneGroup.position.y = lerp(-4.2, 0.25, phoneAppear) + Math.sin(time * 2.2) * 0.09;
      phoneGroup.rotation.y = -0.32 + Math.sin(time * 1.4) * 0.04 - tapWindow * 0.06;

      // Ambient rotation on octagonal conduit rings
      for (var cr = 0; cr < conduitRibs.length; cr++) {
        conduitRibs[cr].rotation.z = Math.PI / 8 + Math.sin(time * 0.6 + cr * 0.35) * 0.06;
      }

      // ================= 2. 800vh TRACK + PERSISTENT LOWER-SECTION CONDUIT ORBIT =================
      var camX = state.pointerX * 0.35;
      var camY = 1.6 - state.pointerY * 0.22;
      var camZ = 5.4;
      var lookX = 0;
      var lookY = 0.5;
      var lookZ = 0;

      if (p < 0.18) {
        var s1 = smoothstep(0.0, 0.18, p);
        camX += lerp(0.85, 0.0, s1);
        camY = lerp(1.55, 0.85, s1);
        camZ = lerp(4.8, -12.0, s1);
        lookX = 0;
        lookY = lerp(0.55, 0.1, s1);
        lookZ = lerp(-0.5, -18.0, s1);

        var cableT = clamp((p - 0.05) / 0.13, 0, 1);
        var cablePt = networkCurve.getPointAt(cableT);
        cablePulseOrb.visible = true;
        cablePulseOrb.position.copy(cablePt);
        splineBoltGroup.visible = false;
      } else if (p < 0.48) {
        var s2 = smoothstep(0.18, 0.48, p);
        var camPt = conduitCurve.getPointAt(clamp(s2 * 0.92, 0, 1));
        var boltPt = conduitCurve.getPointAt(clamp(s2 * 0.92 + 0.07, 0, 1));

        camX += camPt.x;
        camY = camPt.y + 0.25;
        camZ = camPt.z;
        lookX = boltPt.x;
        lookY = boltPt.y;
        lookZ = boltPt.z - 4.0;

        cablePulseOrb.visible = false;
        splineBoltGroup.visible = true;
        splineBoltGroup.position.copy(boltPt);
        splineBoltGroup.rotation.z += dt * 7.5;
        splineBoltGroup.rotation.x += dt * 5.0;
      } else if (p < 0.70) {
        var s3 = smoothstep(0.48, 0.70, p);
        camX += lerp(0.0, 0.45, s3);
        camY = lerp(0.45, 0.75, s3);
        camZ = lerp(-66.0, -79.5, s3);
        lookX = lerp(-1.2, -0.6, s3);
        lookY = 0.35;
        lookZ = lerp(-75.0, -90.0, s3);

        splineBoltGroup.visible = false;
        threatBeam.material.opacity = smoothstep(0.54, 0.62, p) * 0.88;
      } else if (p < 0.88) {
        var s4 = smoothstep(0.70, 0.88, p);
        camX += lerp(0.45, 0.65, s4);
        camY = lerp(0.75, 0.55, s4);
        camZ = lerp(-79.5, -81.8, s4);
        lookX = lerp(-0.6, 0.55, s4);
        lookY = 0.3;
        lookZ = -89.5;

        threatBeam.material.opacity = isCleared ? 0.0 : 0.75;
      } else {
        var s5 = smoothstep(0.88, 1.0, p);
        camX += lerp(0.65, 0.0, s5);
        camY = lerp(0.55, 1.2, s5);
        camZ = lerp(-81.8, -58.0, s5);
        lookX = lerp(0.55, 0.0, s5);
        lookY = lerp(0.3, 0.1, s5);
        lookZ = lerp(-89.5, -66.0, s5);

        threatBeam.material.opacity = 0;
      }

      // Persistent Lower-Section Conduit Background Camera (Slow Orbit Inside Octagonal Conduit)
      if (postBlend > 0.001) {
        var orbitT = clamp(0.22 + state.lowerScrollRatio * 0.55 + Math.sin(time * 0.18) * 0.08, 0.08, 0.85);
        var conduitCamPt = conduitCurve.getPointAt(orbitT);
        var conduitLookPt = conduitCurve.getPointAt(clamp(orbitT + 0.12, 0, 1));
        var slowOrbitX = Math.cos(time * 0.35) * 0.65 + state.pointerX * 0.28;
        var slowOrbitY = Math.sin(time * 0.28) * 0.42 - state.pointerY * 0.18;

        camX = lerp(camX, conduitCamPt.x + slowOrbitX, postBlend);
        camY = lerp(camY, conduitCamPt.y + slowOrbitY, postBlend);
        camZ = lerp(camZ, conduitCamPt.z, postBlend);
        lookX = lerp(lookX, conduitLookPt.x, postBlend);
        lookY = lerp(lookY, conduitLookPt.y, postBlend);
        lookZ = lerp(lookZ, conduitLookPt.z - 6.0, postBlend);

        // Keep the electrical pulse gently cruising through the background conduit
        var idleBoltT = (time * 0.08) % 0.95;
        var idleBoltPt = conduitCurve.getPointAt(idleBoltT);
        splineBoltGroup.visible = true;
        splineBoltGroup.position.copy(idleBoltPt);
        splineBoltGroup.rotation.z += dt * 4.0;
      }

      // Shield Elastic Bounce Slam
      var shieldDropT = clamp((p - 0.68) / 0.10, 0, 1);
      var bounce = elasticBounce(shieldDropT);
      shieldGroup.position.y = lerp(5.5, 0.35, bounce.pos);
      shieldGroup.scale.set(bounce.sx, bounce.sy, bounce.sx);

      // Deflected Sparks at Shield Impact
      var sparkWindow = clamp((p - 0.71) / 0.11, 0, 1);
      for (var spI = 0; spI < sparkMeshes.length; spI++) {
        var sm = sparkMeshes[spI];
        if (sparkWindow > 0 && sparkWindow < 1) {
          sm.position.set(
            sm.userData.vx * sparkWindow * 1.4,
            sm.userData.vy * sparkWindow * 1.4,
            sm.userData.vz * sparkWindow * 1.4
          );
          sm.material.opacity = (1 - sparkWindow) * 0.95;
        } else {
          sm.material.opacity = 0;
        }
      }

      // Safe Clearance Emerald Glow & Clean Data Wave into Database
      var clearWaveT = clamp((p - 0.86) / 0.12, 0, 1);
      if (dataWaveRing) {
        dataWaveRing.position.z = lerp(-88.5, -95.0, clearWaveT);
        var wScale = 1.0 + clearWaveT * 1.35;
        dataWaveRing.scale.set(wScale, wScale, 1);
        dataWaveRing.material.opacity = clearWaveT > 0 && clearWaveT < 1 ? (1 - clearWaveT) * 0.85 : 0;
      }
      for (var dIdx = 0; dIdx < dbRings.length; dIdx++) {
        dbRings[dIdx].material.color.setHex(isCleared ? 0x10b981 : 0x84cc16);
      }

      camera.position.set(camX, camY, camZ);
      camera.lookAt(lookX, lookY, lookZ);
      renderer.render(scene, camera);
    }

    function dispose() {
      if (renderer) renderer.dispose();
    }

    return {
      state: state,
      resize: resize,
      render: render,
      dispose: dispose
    };
  }

  /* ==========================================================================
   * MAIN RUNTIME MOUNT (Lenis + GSAP 3.12.5 ScrollTrigger + Voice Guide)
   * ========================================================================== */
  function mount(root) {
    root = root || document.body;

    if (activeInstance && typeof activeInstance.destroy === "function") {
      activeInstance.destroy();
    }

    var reducedMotion =
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    var canvas = document.getElementById("bl-conduit-canvas");
    var engine = createConduitNarrativeEngine(canvas);
    var audioGuide = createAudioGuideController();

    var journeyTrack = document.getElementById("journey-pin-track");
    var progressScale = document.getElementById("bl-journey-progress-scale");
    var topProgressScale = document.getElementById("bl-top-progress-scale");
    var audioBtn = document.getElementById("bl-audio-toggle");

    function getPhaseIndex(p) {
      if (p < 0.18) return 0;
      if (p < 0.48) return 1;
      if (p < 0.70) return 2;
      if (p < 0.88) return 3;
      return 4;
    }

    var lastPhase = 0;
    var hasSyncedVisualState = false;
    var focusButtons = Array.prototype.slice.call(document.querySelectorAll("[data-bl-focus-option]"));

    function setVisualFocus(mode) {
      var focus = mode === "scene" ? "scene" : "story";
      document.documentElement.setAttribute("data-bl-focus", focus);
      focusButtons.forEach(function (button) {
        button.setAttribute("aria-pressed", button.getAttribute("data-bl-focus-option") === focus ? "true" : "false");
      });
    }

    var focusClickHandlers = [];
    focusButtons.forEach(function (button) {
      var handler = function () {
        setVisualFocus(button.getAttribute("data-bl-focus-option"));
      };
      focusClickHandlers.push({ button: button, handler: handler });
      button.addEventListener("click", handler);
    });
    setVisualFocus(document.documentElement.getAttribute("data-bl-focus") === "scene" ? "scene" : "story");

    if (audioBtn) {
      audioBtn.addEventListener("click", function () {
        audioGuide.toggle(lastPhase);
      });
    }

    function updateJourneyProgress(rawP, postTrackBlend, lowerScrollRatio) {
      var p = clamp(rawP, 0, 1);
      var blend = clamp(postTrackBlend || 0, 0, 1);
      var lowerRatio = clamp(lowerScrollRatio || 0, 0, 1);

      if (engine) {
        engine.state.targetProgress = p;
        engine.state.targetPostTrackBlend = blend;
        engine.state.targetLowerScrollRatio = lowerRatio;
        if (!hasSyncedVisualState || reducedMotion) {
          engine.state.progress = p;
          engine.state.postTrackBlend = blend;
          engine.state.lowerScrollRatio = lowerRatio;
        }
      }

      if (topProgressScale) {
        var maxDoc = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
        var docP = clamp((window.scrollY || 0) / maxDoc, 0, 1);
        topProgressScale.style.transform = "scaleX(" + docP.toFixed(4) + ")";
      }

      if (!hasSyncedVisualState || reducedMotion) {
        hasSyncedVisualState = true;
        updateVisualPresentation();
      }
    }

    function moveToward(current, target, maxDelta) {
      var difference = target - current;
      if (Math.abs(difference) <= maxDelta) return target;
      return current + (difference > 0 ? maxDelta : -maxDelta);
    }

    function updateVisualPresentation() {
      var state = engine ? engine.state : { progress: 0, postTrackBlend: 0 };
      var p = clamp(state.progress, 0, 1);
      var postBlend = clamp(state.postTrackBlend, 0, 1);
      document.documentElement.style.setProperty("--bl-p", p.toFixed(4));
      if (progressScale) progressScale.style.transform = "scaleX(" + p.toFixed(4) + ")";

      var cue01 = document.getElementById("conduit-cue-01");
      var cue02 = document.getElementById("conduit-cue-02");
      if (cue01) {
        if (p >= 0.18 && p < 0.33 && postBlend < 0.1) cue01.classList.add("is-visible");
        else cue01.classList.remove("is-visible");
      }
      if (cue02) {
        if (p >= 0.33 && p < 0.48 && postBlend < 0.1) cue02.classList.add("is-visible");
        else cue02.classList.remove("is-visible");
      }

      var phaseIdx = getPhaseIndex(p);
      if (phaseIdx !== lastPhase) {
        lastPhase = phaseIdx;
        if (typeof global.onBrineLockPhaseChange === "function") global.onBrineLockPhaseChange(phaseIdx, p);
        if (postBlend < 0.25) audioGuide.narratePhase(phaseIdx);
      }
    }

    function advanceVisualProgress(dt) {
      if (!engine) return;
      var state = engine.state;
      if (reducedMotion) {
        state.progress = state.targetProgress;
        state.postTrackBlend = state.targetPostTrackBlend;
        state.lowerScrollRatio = state.targetLowerScrollRatio;
      } else {
        var elapsed = Math.max(0, dt || 0);
        // Fixed progress rates prevent fast swipes from accelerating the 3D story.
        state.progress = moveToward(state.progress, state.targetProgress, elapsed * 0.42);
        state.postTrackBlend = moveToward(state.postTrackBlend, state.targetPostTrackBlend, elapsed * 0.85);
        state.lowerScrollRatio = moveToward(state.lowerScrollRatio, state.targetLowerScrollRatio, elapsed * 0.85);
      }
      updateVisualPresentation();
    }

    function syncScrollMetrics() {
      if (!journeyTrack) return;
      var rect = journeyTrack.getBoundingClientRect();
      var vh = window.innerHeight || 800;
      var scrollable = Math.max(1, rect.height - vh);
      var rawP = clamp(-rect.top / scrollable, 0, 1);

      var pastPx = Math.max(0, -rect.top - scrollable);
      var postBlend = clamp(pastPx / (vh * 0.45), 0, 1);
      var remainingDoc = Math.max(1, document.documentElement.scrollHeight - rect.height);
      var lowerRatio = clamp(pastPx / remainingDoc, 0, 1);

      updateJourneyProgress(rawP, postBlend, lowerRatio);
    }

    window.addEventListener(
      "pointermove",
      function (e) {
        if (!engine) return;
        engine.state.pointerX = (e.clientX / Math.max(1, window.innerWidth)) * 2 - 1;
        engine.state.pointerY = (e.clientY / Math.max(1, window.innerHeight)) * 2 - 1;
      },
      { passive: true }
    );

    var lenis = null;
    var rafId = null;
    var gsapTickerFn = null;
    var lastTime = performance.now();

    if (!reducedMotion && global.Lenis && global.gsap && global.ScrollTrigger) {
      var gsap = global.gsap;
      var ScrollTrigger = global.ScrollTrigger;
      gsap.registerPlugin(ScrollTrigger);

      lenis = new global.Lenis({
        duration: 1.15,
        easing: function (t) {
          return Math.min(1, 1.001 - Math.pow(2, -10 * t));
        },
        orientation: "vertical",
        gestureOrientation: "vertical",
        smoothWheel: true,
        wheelMultiplier: 0.95,
        touchMultiplier: 1.5
      });

      lenis.on("scroll", ScrollTrigger.update);
      lenis.on("scroll", syncScrollMetrics);

      // GSAP Staggered Scroll-Triggered Card Reveals Above Persistent 3D Conduit
      gsap.utils.toArray("#architecture article").forEach(function (card) {
        gsap.fromTo(
          card,
          { opacity: 0, y: 35, scale: 0.98 },
          {
            opacity: 1,
            y: 0,
            scale: 1,
            duration: 0.65,
            ease: "power2.out",
            scrollTrigger: {
              trigger: card,
              start: "top 88%",
              toggleActions: "play none none reverse"
            }
          }
        );
      });

      gsap.fromTo(
        "#ecosystem .bl-glass-card",
        { opacity: 0, y: 30 },
        {
          opacity: 1,
          y: 0,
          stagger: 0.08,
          duration: 0.55,
          ease: "power2.out",
          scrollTrigger: {
            trigger: "#ecosystem",
            start: "top 80%"
          }
        }
      );

      gsap.fromTo(
        ["#quickstart .bl-glass-card", "#benchmarks .bl-glass-card"],
        { opacity: 0, y: 30 },
        {
          opacity: 1,
          y: 0,
          stagger: 0.12,
          duration: 0.6,
          ease: "power2.out",
          scrollTrigger: {
            trigger: "#quickstart",
            start: "top 82%"
          }
        }
      );

      gsapTickerFn = function (time) {
        lenis.raf(time * 1000);
        if (!document.hidden && engine) {
          var now = performance.now();
          var dt = Math.min(0.05, (now - lastTime) / 1000);
          lastTime = now;
          advanceVisualProgress(dt);
          engine.render(dt);
        }
      };

      gsap.ticker.add(gsapTickerFn);
      gsap.ticker.lagSmoothing(0);
    } else {
      window.addEventListener("scroll", syncScrollMetrics, { passive: true });

      if (!reducedMotion) {
        var tickFallback = function (now) {
          var dt = Math.min(0.05, (now - lastTime) / 1000);
          lastTime = now;
          if (!document.hidden && engine) {
            advanceVisualProgress(dt);
            engine.render(dt);
          }
          rafId = window.requestAnimationFrame(tickFallback);
        };
        rafId = window.requestAnimationFrame(tickFallback);
      } else if (engine) {
        engine.render(0.016);
      }
    }

    var onResize = function () {
      if (engine) engine.resize();
      if (global.ScrollTrigger) global.ScrollTrigger.refresh();
    };
    window.addEventListener("resize", onResize, { passive: true });

    syncScrollMetrics();
    if (engine) engine.render(0.016);

    activeInstance = {
      lenis: lenis,
      engine: engine,
      audioGuide: audioGuide,
      destroy: function () {
        window.removeEventListener("resize", onResize);
        audioGuide.stop();
        focusClickHandlers.forEach(function (entry) {
          entry.button.removeEventListener("click", entry.handler);
        });
        if (gsapTickerFn && global.gsap) {
          global.gsap.ticker.remove(gsapTickerFn);
        }
        if (rafId) {
          window.cancelAnimationFrame(rafId);
        }
        if (lenis && typeof lenis.destroy === "function") {
          lenis.destroy();
        }
        if (engine) engine.dispose();
      }
    };

    return activeInstance;
  }

  global.BrineLockMotion = {
    mount: mount
  };
})(window);
