# BrineLock Design Tokens & Visual Language Specification

> **Source of Truth:** Extracted directly from `brinelock/web/templates/landing.html` and the brand identity assets.
> **Target Audience:** BrineLock Mission-Control Console (`/dashboard`), Web Components, and Design Systems.

---

## 1. Palette & Surface Hierarchy

The visual identity is anchored around the **Midnight-Lime Enclave** theme: an ultra-dark obsidian foundation (`#09090B`) paired with high-voltage radioactive lime accents (`#84CC16`), crisp zinc borders (`#27272A`), and semantic cryptographic status indicators.

### 1.1 Core Brand Colors

| Token Name | Hex Value | Usage & Meaning |
| :--- | :--- | :--- |
| `--color-bg-base` | `#09090B` | Deepest background canvas (Midnight Obsidian) |
| `--color-surface-card` | `#121215` | Elevated container, panel, and card background |
| `--color-surface-elevated` | `#18181B` | Secondary elevated surface (toolbars, subcards, header) |
| `--color-surface-hover` | `#27272A` | Interactive row and button hover state |
| `--color-border-subtle` | `#27272A` | Standard structural borders (Zinc 800) |
| `--color-border-muted` | `#3F3F46` | Emphasized borders, hover borders (Zinc 700) |
| `--color-border-glow` | `rgba(132, 204, 22, 0.25)` | Focused card glow and active selection ring |
| `--color-primary` | `#84CC16` | Radioactive Lime 500 – Primary brand CTA, active tabs |
| `--color-primary-hover` | `#A3E635` | Lime 400 – Hover state for primary buttons |
| `--color-primary-muted` | `rgba(132, 204, 22, 0.12)` | Tinted pill, badge, and table header background |
| `--color-on-primary` | `#09090B` | High-contrast dark ink on lime buttons |

### 1.2 Text & Content Contrast

| Token Name | Hex Value | WCAG Contrast on `#09090B` | Usage |
| :--- | :--- | :--- | :--- |
| `--color-text-primary` | `#FFFFFF` | 21.0:1 (AAA) | Page headers, key metric values, titles |
| `--color-text-body` | `#E4E4E7` | 14.8:1 (AAA) | Standard paragraph body, form labels |
| `--color-text-secondary`| `#A1A1AA` | 7.4:1 (AAA) | Descriptions, subtitles, inactive tabs |
| `--color-text-muted` | `#71717A` | 4.6:1 (AA) | Timestamp metadata, secondary icons |
| `--color-text-accent` | `#A3E635` | 10.2:1 (AAA) | Code highlights, highlighted statuses |

### 1.3 Semantic Risk & Policy Tiers

BrineLock enforces 4 statutory enforcement levels. Each level has a dedicated semantic token set (background tint, border, text, and Material Symbols icon):

```
R0 [Auto-Permit]         --> Emerald / Mint    (check_circle)
R1 [Copy-on-Write / SAGA]--> Purple / Violet   (history)
R2 [Hold Queue / Undo]   --> Amber / Gold      (hourglass_top)
R3 [Statutory Clearance] --> Red-Orange / Gold (notification_important)
Blocked [Forbidden Path] --> Crimson / Rose    (block)
```

| Enforcement Tier | Background Tint | Border | Foreground Text | Icon | Meaning |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **R0 Auto-Permit** | `rgba(16, 185, 129, 0.12)` | `rgba(16, 185, 129, 0.30)` | `#34D399` (Emerald 400) | `check_circle` | Deterministic safe tool, zero latency |
| **R1 SAGA Reversible** | `rgba(168, 85, 247, 0.12)` | `rgba(168, 85, 247, 0.30)` | `#C084FC` (Purple 400) | `history` | Live dry-run with 1-click compensation |
| **R2 Hold Queue** | `rgba(245, 158, 11, 0.12)` | `rgba(245, 158, 11, 0.30)` | `#FBBF24` (Amber 400) | `hourglass_top` | Paused in undo window for N seconds |
| **R3 Human Clearance** | `rgba(245, 158, 11, 0.18)` | `rgba(245, 158, 11, 0.45)` | `#FDE047` (Yellow 300) | `gavel` | Action halted awaiting mobile / console sign-off |
| **Strictly Blocked** | `rgba(244, 63, 94, 0.14)` | `rgba(244, 63, 94, 0.35)` | `#FB7185` (Rose 400) | `block` | Forbidden boundary or prompt-injection vector |

---

## 2. Typography Scale

Fonts are self-hosted or served via Google Fonts CDN:
- **Headline / Display:** `'Plus Jakarta Sans', sans-serif`
- **Body / Interface:** `'Inter', sans-serif`
- **Monospace / Cryptography:** `'JetBrains Mono', monospace`
- **Labels / Badges:** `'Public Sans', sans-serif`

| Scale Role | Font Family | Size | Weight | Line Height | Tracking |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Display 2XL** | Plus Jakarta Sans | `2.25rem` (36px) | 800 (Bold) | `1.15` | `-0.025em` |
| **Display XL** | Plus Jakarta Sans | `1.5rem` (24px) | 700 (Bold) | `1.2` | `-0.02em` |
| **Heading LG** | Plus Jakarta Sans | `1.125rem` (18px)| 700 (Bold) | `1.3` | `-0.015em` |
| **Heading MD** | Plus Jakarta Sans | `0.875rem` (14px)| 600 (Semibold)| `1.4` | `0` |
| **Body Regular** | Inter | `0.875rem` (14px)| 400 (Regular)| `1.5` | `0` |
| **Body Small** | Inter | `0.75rem` (12px) | 400 (Regular)| `1.45` | `0` |
| **Label Pill** | Public Sans | `0.6875rem` (11px)| 700 (Bold) | `1.2` | `+0.06em` |
| **Mono Hash / Token**| JetBrains Mono | `0.75rem` (12px) | 500 (Medium)| `1.4` | `0` (Tabular) |
| **Mono Micro** | JetBrains Mono | `0.625rem` (10px)| 600 (Semibold)| `1.3` | `+0.04em` |

---

## 3. Elevation, Glassmorphism & Atmospheric Depth

1. **Ambient Canopy Glow:**
   ```css
   background-image: radial-gradient(ellipse 80% 50% at 50% -20%, rgba(132, 204, 22, 0.08), rgba(9, 9, 11, 0));
   ```
2. **Glassmorphism Panels:**
   ```css
   background: rgba(18, 18, 21, 0.82);
   backdrop-filter: blur(12px);
   border: 1px solid rgba(255, 255, 255, 0.08);
   box-shadow: 0 4px 20px -2px rgba(0, 0, 0, 0.5);
   ```
3. **Card Suspensions & Subtle Shadows:**
   ```css
   box-shadow: 0 1px 2px 0 rgba(0, 0, 0, 0.35), 0 4px 12px 0 rgba(0, 0, 0, 0.25);
   ```

---

## 4. Component Primitives

### 4.1 Buttons
- **Primary:** `bg-[#84CC16] text-[#09090B] font-bold hover:bg-[#A3E635] shadow-xs active:scale-[0.98]`
- **Secondary (Dark Outline):** `bg-zinc-900 border border-zinc-700 text-zinc-200 hover:bg-zinc-800 hover:border-zinc-500`
- **Ghost Action:** `bg-transparent text-zinc-400 hover:text-white hover:bg-zinc-800/60`
- **Danger:** `bg-rose-950/40 border border-rose-800/60 text-rose-300 hover:bg-rose-900/60`

### 4.2 Interactive Tabs
- **Container:** Border-bottom `border-zinc-800`
- **Inactive Tab:** `text-zinc-400 hover:text-zinc-200 border-b-2 border-transparent transition-colors`
- **Active Tab:** `text-[#84CC16] font-bold border-b-2 border-[#84CC16] pb-3`

### 4.3 Input & Select Controls
- **Surface:** `bg-zinc-950/80 border border-zinc-800 text-zinc-100 placeholder:text-zinc-600`
- **Focus:** `focus:border-[#84CC16] focus:ring-1 focus:ring-[#84CC16] outline-none`

### 4.4 Code & Diff Highlights
- **Terminal Pre Box:** `bg-[#0B0D13] border border-zinc-800 rounded-xl font-mono text-zinc-300`
- **Diff Addition (`diff-add`):** `bg-emerald-950/50 text-emerald-300 border-l-2 border-emerald-500 px-2 py-0.5`
- **Diff Deletion (`diff-rem`):** `bg-rose-950/50 text-rose-300 border-l-2 border-rose-500 px-2 py-0.5`

---

## 5. Accessibility & Motion Rules

- **Contrast:** Every text pairing exceeds WCAG 2.2 AA (minimum 4.5:1 for body, 3:1 for large display and UI borders).
- **Reduced Motion:** When `@media (prefers-reduced-motion: reduce)` matches, transitions default to `none` or instant opacity fades.
- **Focus Indicators:** Visible 2px outline using `--color-primary` with 2px offset on all interactive keyboard controls.
