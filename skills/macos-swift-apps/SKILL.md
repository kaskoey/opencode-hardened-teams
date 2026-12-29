---
name: macos-swift-apps
description: "Native macOS SwiftPM, AppKit, SwiftUI, menu-bar apps, plugins, ImageIO/AVFoundation, subprocesses, and ad-hoc codesigning. Use when building, debugging, packaging, or auditing native macOS Swift packages/apps/plugins (e.g., OmniFile/DynamicLake, TippBuddy/SchreibBuddy). Do NOT use for web/React/TS, Python, Docker, or Linux tasks."
---

# Native macOS SwiftPM, AppKit & SwiftUI Apps

## 1. Check Toolchain & Language Mode FIRST
- Read `Package.swift` BEFORE editing: check `swift-tools-version`, `platforms` (e.g., `.macOS(.v14)`), and `.swiftLanguageMode(.v5)` vs Swift 6 strict concurrency. Never break existing language mode or introduce macOS 15+-only APIs into a `.macOS(.v14)` target without `#available`.
- Verify with real builds/tests (`swift build`, `swift test`, or the repo's `./scripts/build_app.sh` if present) — never assume code compiles from static inspection alone.

## 2. AppKit, SwiftUI & Concurrency Traps
- **`@MainActor` UI discipline:** All AppKit (`NSWindow`, `NSPanel`, `NSStatusItem`, `NSOpenPanel`, `NSPasteboard`) and `@Published`/`@Observable` state mutations MUST execute on `@MainActor`. Never block the main actor with image/PDF/media I/O or `Process.waitUntilExit()`.
- **Retain & leak hygiene:** Keep a strong reference to `NSStatusItem` (local var -> icon disappears immediately). Always remove `NSEvent.addGlobalMonitorForEvents` / `addLocalMonitorForEvents` monitors, `NotificationCenter` block observers, and `Timer`s on teardown; capture `[weak self]` in closures.
- **Zero-dependency & bundle resource paths:** In SwiftPM executables packaged into `.app` or `.dynamiclakeplugin` bundles, check `Bundle.main` vs `Bundle.module` paths carefully (moving a binary into `Contents/MacOS/` changes relative bundle lookup).

## 3. Privacy, ImageIO & Subprocess Safety
- **ImageIO `kCFNull` corrupt-file trap:** NEVER pass metadata dictionaries containing `kCFNull` values to `CGImageDestinationAddImageFromSource` / `CGImageDestinationAddImage` without verifying non-corrupt output — on macOS, passing `kCFNull` incorrectly can silently write broken 20-byte image files. Always strip/re-encode cleanly and verify output byte size & re-read metadata fail-closed.
- **Safe `Process` execution (zero shell injection):** NEVER build shell command strings (`sh -c "... \(userInput)"`) for external CLIs (`yt-dlp`, `ffmpeg`, `codesign`). Set `process.executableURL` to the resolved binary and pass arguments via `process.arguments = [...]`.
- **Avoid `Pipe` deadlock:** When capturing `stdout`/`stderr` from a `Process`, read pipes asynchronously (or concurrently via `readabilityHandler` / background tasks) BEFORE calling `waitUntilExit()` — waiting first deadlocks once output exceeds the 64 KB OS pipe buffer.
- **Destructive file replacement:** Write to a temp file in the destination directory, verify integrity first, and replace original files only with explicit user intent (`FileManager.default.replaceItemAt`).

## 4. Packaging, Codesigning & Verification
- Check existing build/bundle scripts (`scripts/build_app.sh`, `Info.plist`, `entitlements`) before editing packaging; never hand-edit `.build/` or `dist/`.
- Verify packaged `.app` / plugin bundles with `codesign --verify --deep --strict <bundle>` (if signed) and CLI/unit smoke tests (`swift test`).
