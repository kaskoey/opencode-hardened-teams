---
name: web-gamedev
description: "Browser 2D/3D game architecture for Vite, React, TypeScript, Three.js, R3F, Phaser, and WebGL/Canvas (fixed timestep, zero-GC loops, PBR/RoomEnvironment, local Draco, full dispose, input/audio). Use when building, optimizing, or debugging web games or 3D scenes. Do NOT use for standard non-game websites, backend APIs, or OS/server tasks."
---

# Web Game Development (Vite + React + Three.js / Phaser / WebGL)

Use this skill whenever designing, building, refactoring, or reviewing browser games.

## 1. Architecture: Decouple Engine from React UI
- **Never run the 60-FPS game loop through React `useState` / `useReducer`.**
- Keep mutable per-frame game state (positions, velocities, timers, entities, particles, camera transforms) inside plain TypeScript classes/modules (`src/engine/` or `src/game/`) or refs.
- React should render **only** HUD, menus, dialogs, inventory/deck overlays, and settings — subscribed to coarse, throttled, or event-driven UI snapshots (e.g. HP/score/phase changed), not every animation frame.
- Keep game rules deterministic and pure where possible so core mechanics can be unit-tested with Vitest without a DOM/WebGL context.

## 2. Game Loop & Timing Stability
- **Always clamp delta time:** `const dt = Math.min((now - last) / 1000, 0.05)` (prevents physics explosions or tunneling after tab switching or frame hitches).
- For physics, collisions, or deterministic simulation, use a **fixed-timestep accumulator** (e.g. `1 / 60` s) with a max sub-step cap per frame.
- Pause or gracefully suspend timers/audio when `document.hidden` becomes `true` (`visibilitychange`), unless the game explicitly needs background timers.
- **Bind detached browser Web APIs to `globalThis`:** Never store `this.raf = globalThis.requestAnimationFrame` and invoke `this.raf(cb)` — in real browsers this throws `TypeError: Illegal invocation` even when Node unit-test mocks pass! Always wrap `(cb) => globalThis.requestAnimationFrame(cb)` / `(id) => globalThis.cancelAnimationFrame(id)` or invoke via `.call(globalThis, ...)`.

## 3. WebGL / Three.js / Canvas Resource Hygiene
- **Zero memory leaks on unmount or scene switch:** Always clean up:
  - `cancelAnimationFrame(rafId)`
  - `geometry.dispose()`, `material.dispose()` (handle material arrays **and** despawned enemy/particle meshes!), `texture.dispose()`, `renderTarget.dispose()`, **`RoomEnvironment.dispose()`**, `OrbitControls.dispose()`, `renderer.dispose()`
  - Named DOM listeners (`keydown`, `keyup`, `pointer*`, `resize`, `visibilitychange`, HUD button handlers — never leak anonymous listeners!) and `ResizeObserver.disconnect()`
- **Cap Device Pixel Ratio:** Use `Math.min(window.devicePixelRatio || 1, 2)` on `WebGLRenderer.setPixelRatio(...)` or 2D canvas backing stores to avoid GPU meltdown on Retina displays (unless an intentional retro low-res target like 320×240 is used).
- **Avoid per-frame allocations** inside `tick()` / `update()` / `render()` / `useFrame()`: reuse `THREE.Vector3`, `THREE.Matrix4`, `THREE.Quaternion`, `Set`s, and Spatial-Grid bucket arrays outside the hot loop (never `new Set()` or `[]` per tick/frame!).
- Prefer `InstancedMesh`, texture atlases, and shared materials when rendering many similar objects.

## 4. 3D Models (glTF/GLB), PBR Lighting & Shaders
- **Compressed Assets (`DRACOLoader` / `KTX2Loader`):** Attach `DRACOLoader` whenever loading compressed `.glb`/`.gltf` models — ALWAYS point `setDecoderPath()` to **local** decoder files in `public/draco/` (NEVER an external CDN like `gstatic.com` or `jsdelivr`!). Dispose the `DRACOLoader` when done.
- **Auto-Fit & Grounding via `THREE.Box3`:** External 3D models often arrive at 0.01× or 100× scale or off-center. Compute `new THREE.Box3().setFromObject(model)`, scale uniformly to a known `targetHeight` (e.g., 1.8 units), center `x`/`z` at `0`, and align `min.y` to `0` so characters/props stand on the floor and stay framed inside camera frustum (`near`/`far`).
- **Color Management & Anti-Black-PBR:** Configure `renderer.outputColorSpace = THREE.SRGBColorSpace` and `renderer.toneMapping = THREE.ACESFilmicToneMapping`. Always provide scene lighting (`HemisphereLight` + `DirectionalLight`) **plus** an environment map (`PMREMGenerator` + `RoomEnvironment` or a local HDRI/EXR) — without an environment map, metallic PBR materials render pitch-black!
- **Skinned Meshes & Animations:** NEVER clone rigged/animated glTF scenes with `.clone(true)` — use `SkeletonUtils.clone(gltf.scene)` from `three/examples/jsm/utils/SkeletonUtils.js`. Advance `AnimationMixer.update(dt)` with clamped `dt` and call `mixer.stopAllAction()` + `mixer.uncacheRoot(root)` on unmount.
- **Full Recursive Disposal:** On unload, `traverse()` the model/scene and dispose every `geometry`, every material (including `Array.isArray(obj.material)`), and every texture map (`map`, `normalMap`, `roughnessMap`, `metalnessMap`, `emissiveMap`, `aoMap`, `alphaMap`, `envMap`) deduplicated via a `Set`.

## 5. Phaser-Specific Guardrails
- Keep scene lifecycle clean: allocate in `create()`, unsubscribe custom listeners / destroy timers & tweens on `shutdown` / `destroy` events.
- Separate Phaser scenes (`src/game/scenes/`) from React overlay components via a thin typed event bus or store; never call React setters every `update(time, delta)` frame.
- Use `Scale.FIT` or `Scale.RESIZE` intentionally and test window resizing.

## 6. Input, Audio & Browser Policies
- **Web Audio, Storage & Pointer Lock:** Initialize/resume `AudioContext` and request Pointer Lock strictly inside a user gesture handler (`pointerdown`/`click`/`keydown`). Always provide a mute toggle, **verify every created SFX helper is actually wired into gameplay**, wrap `localStorage` access in `try/catch`, and respect `prefers-reduced-motion`.
- **WCAG 2.2 AA + 2.5.3 HUD:** Use semantic `<button type="button">` (`>= 44×44 px`), ensure `aria-label` contains the visible button text, NEVER put `aria-label` on role-less `<div>`s, define `:focus-visible`, and provide keyboard navigation/shortcuts for interactive grids.
- **Sticky keys:** Clear held key states on window `blur` and `visibilitychange` so characters do not keep running forever after `Alt+Tab` / `Cmd+Tab`.
- Call `preventDefault()` only on game keys (e.g. Space, Arrow keys) while the game canvas has focus — never hijack browser shortcuts or text inputs.

## 7. Asset, Build & Privacy Hygiene (Strict GDPR / DSGVO)
- **ZERO third-party CDNs:** Never load scripts, import-maps, libraries, fonts, or Draco decoders from external CDNs (`fonts.googleapis.com`, `cdn.jsdelivr.net`, `unpkg.com`, `cdnjs.cloudflare.com`, `esm.sh`, `gstatic.com`). Under German GDPR, transmitting visitor IPs to third-party CDNs without consent is non-compliant. Bundle all dependencies via `npm`/Vite or serve static assets locally from `public/` / `src/assets/`.
- Keep assets reasonably sized (compressed WebP/PNG/GLB/OGG/MP3) and handle preload/error states gracefully.

## 8. Verification Loop
1. Run `npx tsc --noEmit` / `npm run build` (and `npm test` if tests exist).
2. For Web/WebGL games, when **Chrome DevTools MCP** is available (spin up a temporary local static/dev server capturing its PID: `python3 -m http.server 0 & SERVER_PID=$!`, and **ALWAYS run `kill $SERVER_PID` before finishing** so no orphan server remains!), smoke-test the live page in the real browser:
   - Check Console for JS, `TypeError: Illegal invocation`, WebGL, shader compilation, or missing-asset errors.
   - Check Network requests to verify **0 external third-party CDN requests** (Zero-CDN DSGVO).
   - Verify canvas sizing (`> 0×0`), live rendered frames, 3D model visibility/scale/lighting (no pitch-black PBR or clipped camera), and HUD overlap/WCAG targets (`>= 44×44`).
   - Verify no unhandled errors occur on resize or scene restart/unmount.
