/* Capiba PWA — Motor de Recoloração 3D da Marca por Esquema UF & Modo Claro/Escuro
 * Preserva integralmente o relevo 3D, vidro fosco do "C", brilho metálico da onda
 * e especularidade/cáustica da esfera a partir de /logo-192.png (CSP data: segura).
 */

const LOGO_SRC = new URL("../logo-192.png", import.meta.url).href;
const renderCache = new Map();
let basePixelsPromise = null;
let renderSeq = 0;

function smoothstep(edge0, edge1, x) {
  const t = Math.max(0, Math.min(1, (x - edge0) / (edge1 - edge0)));
  return t * t * (3 - 2 * t);
}

function rgbToHsl(r, g, b) {
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const l = (max + min) / 2;
  if (max === min) {
    return [0, 0, l];
  }
  const d = max - min;
  const s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
  let h;
  if (max === r) {
    h = (g - b) / d + (g < b ? 6 : 0);
  } else if (max === g) {
    h = (b - r) / d + 2;
  } else {
    h = (r - g) / d + 4;
  }
  return [h * 60, s, l];
}

function hueToRgb(p, q, t) {
  let tt = t;
  if (tt < 0) tt += 1;
  if (tt > 1) tt -= 1;
  if (tt < 1 / 6) return p + (q - p) * 6 * tt;
  if (tt < 1 / 2) return q;
  if (tt < 2 / 3) return p + (q - p) * (2 / 3 - tt) * 6;
  return p;
}

function hslToRgb(hDeg, s, l) {
  const h = (((hDeg % 360) + 360) % 360) / 360;
  if (s <= 0) {
    const v = Math.max(0, Math.min(1, l));
    return [v, v, v];
  }
  const q = l < 0.5 ? l * (1 + s) : l + s - l * s;
  const p = 2 * l - q;
  return [hueToRgb(p, q, h + 1 / 3), hueToRgb(p, q, h), hueToRgb(p, q, h - 1 / 3)];
}

function parseCssColorToHsl(raw, fallbackHex) {
  const val = String(raw || "").trim() || fallbackHex;
  const hexMatch = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(val);
  if (hexMatch) {
    let hex = hexMatch[1];
    if (hex.length === 3) {
      hex = hex
        .split("")
        .map((c) => c + c)
        .join("");
    }
    const r = parseInt(hex.slice(0, 2), 16) / 255;
    const g = parseInt(hex.slice(2, 4), 16) / 255;
    const b = parseInt(hex.slice(4, 6), 16) / 255;
    return rgbToHsl(r, g, b);
  }
  const rgbMatch = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/i.exec(val);
  if (rgbMatch) {
    return rgbToHsl(
      Number(rgbMatch[1]) / 255,
      Number(rgbMatch[2]) / 255,
      Number(rgbMatch[3]) / 255
    );
  }
  return parseCssColorToHsl(fallbackHex, "#0B5D4B");
}

function loadBaseLogoPixels() {
  if (basePixelsPromise) return basePixelsPromise;
  basePixelsPromise = new Promise((resolve, reject) => {
    const img = new Image();
    img.decoding = "async";
    img.onload = () => {
      try {
        const w = img.naturalWidth || 192;
        const h = img.naturalHeight || 192;
        const canvas = document.createElement("canvas");
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext("2d", { willReadFrequently: true });
        if (!ctx) {
          reject(new Error("Canvas 2D indisponível"));
          return;
        }
        ctx.drawImage(img, 0, 0, w, h);
        const imageData = ctx.getImageData(0, 0, w, h);
        resolve({ width: w, height: h, data: imageData.data });
      } catch (err) {
        reject(err);
      }
    };
    img.onerror = () => reject(new Error(`Falha ao carregar ${LOGO_SRC}`));
    img.src = LOGO_SRC;
  }).catch((err) => {
    basePixelsPromise = null;
    throw err;
  });
  return basePixelsPromise;
}

function buildCircularFaviconUrl(sourceCanvas) {
  const size = 64;
  const half = size / 2;
  const radius = half - 1;
  const c = document.createElement("canvas");
  c.width = size;
  c.height = size;
  const ctx = c.getContext("2d");
  if (!ctx) return null;

  ctx.beginPath();
  ctx.arc(half, half, radius, 0, Math.PI * 2);
  ctx.closePath();
  ctx.clip();
  ctx.drawImage(sourceCanvas, 0, 0, size, size);

  ctx.strokeStyle = "rgba(255, 255, 255, 0.28)";
  ctx.lineWidth = 1.25;
  ctx.stroke();
  return c.toDataURL("image/png");
}

function renderRecoloredLogoSet(base, theme) {
  const { width: w, height: h, data: src } = base;
  const [pH, pS, pL] = parseCssColorToHsl(theme.primary, "#0B5D4B");
  const [pdH, pdS] = parseCssColorToHsl(theme.primaryDark, "#074134");
  const [wH, wS, wL] = parseCssColorToHsl(theme.wave, "#F0B429");
  const [dH, dS, dL] = parseCssColorToHsl(theme.dot, "#E07A3F");
  const isDark = theme.isDark;

  const canvas = document.createElement("canvas");
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;

  const outData = ctx.createImageData(w, h);
  const dst = outData.data;
  const R = 0.492;

  for (let y = 0; y < h; y += 1) {
    const ny = y / h;
    const dy = ny - 0.5;
    for (let x = 0; x < w; x += 1) {
      const nx = x / w;
      const dx = nx - 0.5;
      const dist = Math.hypot(dx, dy);
      const sphereMask = 1 - smoothstep(R - 0.015, R + 0.005, dist);
      const idx = (y * w + x) * 4;

      if (sphereMask <= 0.001) {
        dst[idx] = 0;
        dst[idx + 1] = 0;
        dst[idx + 2] = 0;
        dst[idx + 3] = 0;
        continue;
      }

      const r0 = src[idx] / 255;
      const g0 = src[idx + 1] / 255;
      const b0 = src[idx + 2] / 255;
      const a0 = src[idx + 3] / 255;

      const [hDeg, s, l] = rgbToHsl(r0, g0, b0);

      // Esfera interna e sua cáustica imediatamente abaixo, recortadas acima da onda
      const odx = (nx - 0.506) / 0.116;
      const ody = (ny - 0.408) / 0.104;
      const oDist = Math.hypot(odx, ody);
      const aboveWave = 1 - smoothstep(0.485, 0.515, ny);
      const inOrb = (1 - smoothstep(0.84, 1.08, oDist)) * aboveWave;

      let warmH = 0;
      if (hDeg <= 75) {
        warmH = 1 - smoothstep(62, 82, hDeg);
      } else if (hDeg >= 335) {
        warmH = smoothstep(330, 348, hDeg);
      }

      const bgH = smoothstep(84, 112, hDeg) * (1 - smoothstep(192, 212, hDeg));

      let wOrb = warmH * inOrb * smoothstep(0.12, 0.28, s) * smoothstep(0.18, 0.34, l);
      let wWave = warmH * (1 - inOrb) * smoothstep(0.14, 0.3, s) * smoothstep(0.12, 0.26, l);
      let wBg = bgH * smoothstep(0.12, 0.28, s) * (1 - smoothstep(0.56, 0.72, l));
      const wDarkBg = (1 - smoothstep(0.12, 0.28, l)) * (1 - wWave) * (1 - wOrb);
      wBg = Math.min(1, Math.max(wBg, wDarkBg));

      const total = wOrb + wWave + wBg;
      if (total > 1) {
        wOrb /= total;
        wWave /= total;
        wBg /= total;
      }

      const wGlassC = Math.max(0, 1 - wBg - wWave - wOrb);
      const fgStrength = Math.min(1, wOrb + wWave + wGlassC);

      let nr = r0;
      let ng = g0;
      let nb = b0;

      // Iluminação física de esfera de vidro translúcida 3D colorida pelo esquema
      const rn = Math.min(1, dist / R);
      const nz = Math.sqrt(Math.max(0, 1 - rn * rn));
      const lightDot = Math.max(0, dx * 0.55 - dy * 0.65 + nz * 0.78);
      const fresnel = (1 - nz) ** 2.4;

      const specD = Math.hypot((dx + 0.14) / 0.24, (dy + 0.22) / 0.14);
      const specHi = Math.max(0, 1 - smoothstep(0, 1, specD)) ** 2.5;
      const causticD = Math.hypot((dx - 0.15) / 0.28, (dy - 0.2) / 0.2);
      const caustic = (1 - smoothstep(0, 1, causticD)) * 0.22;

      const th = pS >= pdS ? pH : pdH;
      const ts = Math.max(0.08, Math.min(0.95, (pS * 0.82 + pdS * 0.18) * (0.95 + 0.12 * fresnel)));
      let baseL = (0.11 + 0.26 * lightDot + caustic * 0.18) * (isDark ? 0.9 : 1.06);
      if (pL < 0.18) {
        baseL = 0.09 + 0.2 * lightDot;
      }
      const [sr, sg, sb] = hslToRgb(th, ts, Math.min(0.75, Math.max(0.05, baseL)));

      if (wBg > 0.001) {
        const shadowK = 0.52 + 0.48 * smoothstep(0.03, 0.26, l);
        const br = sr * shadowK;
        const bg = sg * shadowK;
        const bb = sb * shadowK;
        nr = nr * (1 - wBg) + br * wBg;
        ng = ng * (1 - wBg) + bg * wBg;
        nb = nb * (1 - wBg) + bb * wBg;
      }

      if (wWave > 0.001) {
        const specDesat = 1 - smoothstep(0.76, 0.96, l) * 0.65;
        const wts = Math.max(0.18, Math.min(0.98, wS * (0.75 + 0.32 * s) * specDesat));
        const wtl = Math.max(0, Math.min(1, l * (0.84 + 0.3 * wL)));
        const [wr, wg, wb] = hslToRgb(wH, wts, wtl);
        nr = nr * (1 - wWave) + wr * wWave;
        ng = ng * (1 - wWave) + wg * wWave;
        nb = nb * (1 - wWave) + wb * wWave;
      }

      if (wOrb > 0.001) {
        const specDesat = 1 - smoothstep(0.74, 0.94, l) * 0.72;
        const dts = Math.max(0.2, Math.min(0.98, dS * (0.8 + 0.26 * s) * specDesat));
        const dtl = Math.max(0, Math.min(1, l * (0.84 + 0.28 * dL)));
        const [dr, dg, db] = hslToRgb(dH, dts, dtl);
        nr = nr * (1 - wOrb) + dr * wOrb;
        ng = ng * (1 - wOrb) + dg * wOrb;
        nb = nb * (1 - wOrb) + db * wOrb;
      }

      const rimBand = smoothstep(0.84, 0.97, rn) * (isDark ? 0.34 : 0.38);
      const glint = specHi * 0.34 * (1 - fgStrength * 0.65);
      nr = Math.min(1, nr + glint + rimBand * 0.78);
      ng = Math.min(1, ng + glint + rimBand * 0.82);
      nb = Math.min(1, nb + glint + rimBand * 0.9);

      const glassAlpha = 0.64 + 0.28 * fresnel + specHi * 0.2;
      const alpha = Math.min(1, glassAlpha * (1 - fgStrength) + fgStrength) * sphereMask * a0;

      dst[idx] = Math.max(0, Math.min(255, Math.round(nr * 255)));
      dst[idx + 1] = Math.max(0, Math.min(255, Math.round(ng * 255)));
      dst[idx + 2] = Math.max(0, Math.min(255, Math.round(nb * 255)));
      dst[idx + 3] = Math.max(0, Math.min(255, Math.round(alpha * 255)));
    }
  }

  ctx.putImageData(outData, 0, 0);
  const logoUrl = canvas.toDataURL("image/png");
  const faviconUrl = buildCircularFaviconUrl(canvas) || logoUrl;
  return { logoUrl, faviconUrl };
}

function applyRenderedLogos({ logoUrl, faviconUrl }) {
  document.querySelectorAll("img[data-themed-logo]").forEach((img) => {
    const pic = img.closest("picture");
    if (pic) {
      pic.querySelectorAll("source").forEach((srcEl) => {
        srcEl.setAttribute("srcset", logoUrl);
        srcEl.setAttribute("type", "image/png");
      });
    }
    img.setAttribute("src", logoUrl);
  });

  const iconLink = document.querySelector('link[rel="icon"]');
  if (iconLink && faviconUrl) {
    iconLink.setAttribute("type", "image/png");
    iconLink.setAttribute("href", faviconUrl);
  }
}

export async function updateThemedBrandLogos() {
  const styles = window.getComputedStyle(document.documentElement);
  const primary = styles.getPropertyValue("--primary")?.trim() || "#0B5D4B";
  const primaryDark = styles.getPropertyValue("--primary-dark")?.trim() || "#074134";
  const wave = styles.getPropertyValue("--icon-wave")?.trim() || "#F0B429";
  const dot = styles.getPropertyValue("--icon-dot")?.trim() || "#E07A3F";
  const isDark = document.documentElement.dataset.theme === "dark";

  const cacheKey = `${primary}|${primaryDark}|${wave}|${dot}|${isDark ? "dark" : "light"}`;
  const seq = ++renderSeq;

  const cached = renderCache.get(cacheKey);
  if (cached) {
    applyRenderedLogos(cached);
    return cached;
  }

  try {
    const base = await loadBaseLogoPixels();
    if (seq !== renderSeq) return null;
    const rendered = renderRecoloredLogoSet(base, {
      primary,
      primaryDark,
      wave,
      dot,
      isDark
    });
    if (!rendered || seq !== renderSeq) return null;
    if (renderCache.size >= 40) {
      const oldestKey = renderCache.keys().next().value;
      if (oldestKey) renderCache.delete(oldestKey);
    }
    renderCache.set(cacheKey, rendered);
    applyRenderedLogos(rendered);
    return rendered;
  } catch {
    return null;
  }
}
